package studio

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/quality"
)

const (
	readinessPass                 = "pass"
	readinessPending              = "pending"
	readinessWarn                 = "warn"
	readinessBlock                = "block"
	readinessUnknown              = "unknown"
	readinessNoData               = "no_data"
	readinessNotApplicable        = "not_applicable"
	readinessPendingCommitRecheck = "pending_commit_recheck"
)

const readinessNotice = "就绪清单仅为只读内存摘要，不等于自动发布授权；真正发布仍由实时门禁在提交锁内重新校验"

// ReadinessItem is one safe, aggregate-only entry of the read-only auto-safe
// readiness checklist. It never carries node names, URLs, exit hashes or
// credentials.
type ReadinessItem struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Status          string `json:"status"`
	Detail          string `json:"detail"`
	CurrentWindows  int    `json:"current_windows,omitempty"`
	RequiredWindows int    `json:"required_windows,omitempty"`
	NextRunAt       string `json:"next_run_at,omitempty"`
}

// AutoSafeReadiness is the read-only summary exposed by
// GET /api/studio/auto-safe/readiness. It is computed strictly from in-memory
// snapshots and never triggers probes, candidate rebuilds, network or writes.
type AutoSafeReadiness struct {
	GeneratedAt            string          `json:"generated_at"`
	ReadOnly               bool            `json:"read_only"`
	SummaryOnly            bool            `json:"summary_only"`
	AuthorizesPublish      bool            `json:"authorizes_publish"`
	Notice                 string          `json:"notice"`
	PublishMode            string          `json:"publish_mode"`
	AutoPaused             bool            `json:"auto_paused"`
	AutoPauseReason        string          `json:"auto_pause_reason,omitempty"`
	EvidenceTier           string          `json:"evidence_tier"`
	RawEvidenceTier        string          `json:"raw_evidence_tier,omitempty"`
	EvidenceTierConfirmed  bool            `json:"evidence_tier_confirmed"`
	EvidenceCapabilityNote string          `json:"evidence_capability_note"`
	Timezone               string          `json:"timezone,omitempty"`
	ScheduleMode           string          `json:"schedule_mode"`
	Items                  []ReadinessItem `json:"items"`
	StatusCounts           map[string]int  `json:"status_counts"`
}

// AutoSafeReadiness computes the 8-item readiness checklist using only
// authorized in-memory snapshots (state, quality policy/runs/scores and the
// cached candidate report/subscription summary). It performs no disk write,
// outbound network call, probe, quality run trigger or candidate rebuild.
func (s *Service) AutoSafeReadiness() AutoSafeReadiness {
	now := s.autoCheckTime()
	out := AutoSafeReadiness{
		GeneratedAt:       now.Format(time.RFC3339),
		ReadOnly:          true,
		SummaryOnly:       true,
		AuthorizesPublish: false,
		Notice:            readinessNotice,
		StatusCounts:      map[string]int{},
	}
	st, _ := s.state.Snapshot()
	out.AutoPaused = st.AutoPaused
	out.AutoPauseReason = st.AutoPauseReason

	var pol quality.Policy
	var decision autoPublishPolicyDecision
	var scoresMap map[string]quality.NodeScore
	var hasReport bool
	var reportErrors int
	var certMode string
	var insecureTLS bool
	if s.quality != nil && s.quality.Store() != nil {
		pol, _, _ = s.quality.Store().PolicyRuns()
		decision = evaluateAutoPublishPolicy(pol)
		scoresMap = s.quality.Store().ScoresMap()
	} else {
		decision = autoPublishPolicyDecision{Reason: "quality_unavailable", Tier: "", CapabilityNote: "质量评测模块不可用"}
	}
	s.mu.RLock()
	if s.last != nil {
		hasReport = true
		certMode = s.last.CertMode
		insecureTLS = s.last.InsecureTLS
		reportErrors = len(s.last.GroupDiffs)
	}
	s.mu.RUnlock()
	out.PublishMode = pol.PublishMode
	out.EvidenceTier = decision.Tier
	out.RawEvidenceTier = decision.RawTier
	out.EvidenceTierConfirmed = decision.TierConfirmed
	out.EvidenceCapabilityNote = decision.CapabilityNote
	out.Timezone = strings.TrimSpace(pol.Timezone)
	out.ScheduleMode = pol.ScheduleMode

	subTotal, subEnabled, subNodes := 0, 0, 0
	if s.subs != nil {
		sum := s.subs.Summary()
		subTotal = sum.TotalSources
		subEnabled = sum.EnabledSources
		subNodes = sum.TotalNodes
	}

	prepared := quality.PrepareEvidencePolicy(pol)
	if len(scoresMap) > 0 {
		for name, sc := range scoresMap {
			cp := sc
			prepared.RefreshEvidence(&cp, now)
			scoresMap[name] = cp
		}
	}
	_, _, bestAssessment, hasBest := selectReadinessCandidate(scoresMap, now)

	items := make([]ReadinessItem, 0, 8)
	add := func(it ReadinessItem) {
		items = append(items, it)
		out.StatusCounts[it.Status]++
	}

	// 1. Publish mode and AutoPaused.
	switch {
	case st.AutoPaused:
		detail := "自动发布已暂停"
		if strings.TrimSpace(st.AutoPauseReason) != "" {
			detail += "：" + st.AutoPauseReason
		}
		add(ReadinessItem{ID: "mode_auto_pause", Title: "发布模式与自动暂停", Status: readinessBlock, Detail: detail})
	case pol.PublishMode != "auto_safe":
		add(ReadinessItem{ID: "mode_auto_pause", Title: "发布模式与自动暂停", Status: readinessWarn, Detail: fmt.Sprintf("当前发布模式为 %s（仅手动发布，未启用自动发布）", normalizeReadinessMode(pol.PublishMode))})
	default:
		add(ReadinessItem{ID: "mode_auto_pause", Title: "发布模式与自动暂停", Status: readinessPass, Detail: "自动发布模式 auto_safe 已启用，且未处于自动暂停"})
	}

	// 2. Evidence tier and honest capability note.
	switch {
	case decision.Reason == "evidence_tier_unknown":
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessBlock, Detail: fmt.Sprintf("未知证据等级 %q：禁止自动发布，且不会静默降级", decision.RawTier)})
	case decision.RawTier == quality.EvidenceTierBuiltinReachability && !pol.EvidenceTierConfirmed:
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessBlock, Detail: "builtin_reachability 尚未由管理员显式确认弱证据说明；仅证明 5 项服务匿名可达，不代表登录、模型调用或流式响应（StreamDone 恒为 false），确认前禁止自动发布"})
	case decision.RawTier == quality.EvidenceTierBuiltinReachability && pol.EvidenceTierConfirmed:
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessWarn, Detail: decision.CapabilityNote + "（管理员已显式确认弱证据说明）"})
	case decision.RawTier == "":
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessWarn, Detail: "未显式配置 evidence_tier，按旧策略保持严格 monitor_streaming 语义；" + decision.CapabilityNote})
	case decision.Tier == quality.EvidenceTierMonitorStreaming:
		if pol.Enabled {
			add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessPass, Detail: decision.CapabilityNote})
		} else {
			add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessWarn, Detail: "质量评测未启用；" + decision.CapabilityNote})
		}
	default:
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessBlock, Detail: "证据等级不可用：" + decision.Reason})
	}

	// 3. Subscriptions and candidate/L3 summary (aggregate counts only).
	if s.subs == nil && !hasReport {
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessNoData, Detail: "暂无订阅与候选快照"})
	} else if subNodes == 0 || subEnabled == 0 {
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessWarn, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个", subTotal, subEnabled, subNodes)})
	} else if !hasReport {
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessNoData, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；尚无候选报告快照", subTotal, subEnabled, subNodes)})
	} else {
		detail := fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；候选摘要差异组 %d 个", subTotal, subEnabled, subNodes, reportErrors)
		if certMode != "" {
			detail += fmt.Sprintf("；L3 证书模式 %s", certMode)
		}
		if insecureTLS {
			detail += "（存在 insecure 证书模式）"
		}
		st3 := readinessPass
		if reportErrors > 0 || insecureTLS {
			st3 = readinessWarn
		}
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: st3, Detail: detail})
	}

	// 4. Schedule and 72h phase compatibility in the resolved policy timezone.
	switch {
	case !decision.LocationValid():
		add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessBlock, Detail: fmt.Sprintf("时区不可用于自动发布：%s", decision.LocationWarning)})
	case !pol.Enabled:
		add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessWarn, Detail: "质量评测未启用，无法满足 72h 调度验证"})
	case pol.ScheduleMode == "manual":
		add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessNotApplicable, Detail: "手动评测调度不适用 72h 自动窗口轮次校验"})
	default:
		warnings := quality.ValidateScheduleReachability(pol, now)
		nextStr := ""
		if next, ok := quality.NextScheduledRun(pol, now); ok {
			nextStr = next.Format(time.RFC3339)
		}
		if len(warnings) > 0 {
			add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessBlock, Detail: strings.Join(warnings, "；")})
		} else {
			add(ReadinessItem{
				ID:        "schedule_72h",
				Title:     "调度与 72h 相位兼容",
				Status:    readinessPass,
				Detail:    fmt.Sprintf("调度 %s 可在 72h 内形成 3 个间隔不少于 30 分钟的连续窗口并覆盖晚高峰（策略时区 %s）", pol.ScheduleMode, decision.Timezone),
				NextRunAt: nextStr,
			})
		}
	}

	// 5. Best candidate x/3 windows. The exact same candidate is used for
	// item 6 (evening peak) below; no second selection is performed.
	switch {
	case !hasBest:
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessNoData, Detail: "无可用候选评分快照", RequiredWindows: 3})
	case bestAssessment.Windows >= 3:
		detail := fmt.Sprintf("最佳候选已积累 %d/3 个连续业务窗口（30 分钟间隔、72 小时有效期）", bestAssessment.Windows)
		if bestAssessment.Ready {
			detail += "，业务验证通过"
		} else if bestAssessment.Reason != "" {
			detail += "；" + bestAssessment.Reason
		}
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessPass, Detail: detail, CurrentWindows: bestAssessment.Windows, RequiredWindows: 3})
	default:
		detail := fmt.Sprintf("最佳候选仅积累 %d/3 个连续业务窗口", bestAssessment.Windows)
		if bestAssessment.Reason != "" {
			detail += "；" + bestAssessment.Reason
		}
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessPending, Detail: detail, CurrentWindows: bestAssessment.Windows, RequiredWindows: 3})
	}

	// 6. Evening peak status for the same best candidate as item 5.
	switch {
	case !hasBest:
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessNoData, Detail: "无可用候选评分快照"})
	case !decision.LocationValid():
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessBlock, Detail: "策略时区无效或未显式设置，无法验证 19:30-23:30 晚高峰窗口"})
	case bestAssessment.Peak && bestAssessment.Windows >= 3:
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessPass, Detail: fmt.Sprintf("最佳候选的连续业务窗口包含策略时区（%s）19:30-23:30 晚高峰样本", decision.Timezone)})
	case bestAssessment.Peak:
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessPending, Detail: "最佳候选已含晚高峰样本，但连续窗口数尚不足 3 个"})
	default:
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessPending, Detail: fmt.Sprintf("最佳候选尚未包含策略时区（%s）19:30-23:30 晚高峰样本", decision.Timezone)})
	}

	// 7. Publish blackout status. Final authorization always re-checks the
	// blackout window inside the commit lock, so outside-blackout is shown as a
	// pending commit recheck rather than as an authorization.
	if decision.Location == nil {
		add(ReadinessItem{ID: "publish_blackout", Title: "发布禁区状态", Status: readinessBlock, Detail: "策略时区无效，无法判断发布禁区窗口"})
	} else if quality.InBlackoutWindow(now.In(decision.Location), pol.BlackoutWindows) {
		add(ReadinessItem{ID: "publish_blackout", Title: "发布禁区状态", Status: readinessWarn, Detail: "当前位于发布禁区窗口；自动发布将被推迟（不会绕过禁区）"})
	} else {
		add(ReadinessItem{ID: "publish_blackout", Title: "发布禁区状态", Status: readinessPendingCommitRecheck, Detail: "当前不在发布禁区；最终提交前仍会在提交锁内以最新时钟重新校验禁区窗口"})
	}

	// 8. Optional daepulse-monitor status, inferred strictly from in-memory
	// samples. Readiness never probes or touches the monitor socket/file.
	switch {
	case decision.Reason == "evidence_tier_unknown":
		add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessUnknown, Detail: "证据等级未知，无法判断对 daepulse-monitor 的依赖"})
	case decision.Tier == quality.EvidenceTierBuiltinReachability:
		add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessNotApplicable, Detail: "builtin_reachability 仅使用内置 5 项匿名可达性探测；daepulse-monitor 为可选组件"})
	default:
		current, history := readinessMonitorSamples(scoresMap, now)
		switch {
		case current > 0:
			add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessPass, Detail: fmt.Sprintf("内存中存在 %d 个节点的当前 monitor_streaming 样本；monitor_streaming 必需 daepulse-monitor（本接口仅基于内存样本推断，不探测）", current)})
		case history > 0:
			add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessWarn, Detail: "内存中仅有历史 monitor_streaming 窗口，当前轮缺少新样本；monitor_streaming 必需 daepulse-monitor（本接口不探测）"})
		case len(scoresMap) == 0:
			add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessNoData, Detail: "无评分快照，无法从内存确认 daepulse-monitor；monitor_streaming 必需该组件（本接口不探测）"})
		default:
			add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessWarn, Detail: "内存中未见 monitor_streaming 样本；monitor_streaming 必需 daepulse-monitor（本接口不探测）"})
		}
	}

	// Raw node names are resolved internally only and never leave readiness.
	out.Items = items
	return out
}

func (d autoPublishPolicyDecision) LocationValid() bool {
	if d.Location == nil {
		return false
	}
	if d.Reason == "timezone_unset_legacy" || d.Reason == "timezone_invalid" {
		return false
	}
	return true
}

func normalizeReadinessMode(mode string) string {
	m := strings.TrimSpace(mode)
	if m == "" {
		return "manual"
	}
	return m
}

func readinessMonitorSamples(scores map[string]quality.NodeScore, now time.Time) (current, history int) {
	if len(scores) == 0 {
		return 0, 0
	}
	nowUnix := now.Unix()
	for _, sc := range scores {
		windows := sc.Business["ai_service"]
		hasCurrent := false
		hasRecent := false
		for _, w := range windows {
			if w.EvidenceTier != quality.EvidenceTierMonitorStreaming || w.ProbeRules != quality.BusinessProbeRules {
				continue
			}
			if w.At > 0 && w.At <= nowUnix && nowUnix-w.At <= 72*3600 {
				hasRecent = true
			}
		}
		if sc.CurrentBusinessObserved && sc.EvidenceTier == quality.EvidenceTierMonitorStreaming && hasRecent {
			hasCurrent = true
		}
		if hasCurrent {
			current++
		} else if hasRecent {
			history++
		}
	}
	return current, history
}

func selectReadinessCandidate(scores map[string]quality.NodeScore, now time.Time) (string, quality.NodeScore, quality.Assessment, bool) {
	if len(scores) == 0 {
		return "", quality.NodeScore{}, quality.Assessment{}, false
	}
	names := make([]string, 0, len(scores))
	for name := range scores {
		names = append(names, name)
	}
	slices.Sort(names)
	bestName := ""
	var best quality.NodeScore
	var bestAss quality.Assessment
	has := false
	for _, name := range names {
		sc := scores[name]
		ass := sc.Evidence["ai_service"]
		if !has || betterReadinessCandidate(ass, sc, bestAss, best) {
			bestName, best, bestAss, has = name, sc, ass, true
		}
	}
	return bestName, best, bestAss, has
}

func betterReadinessCandidate(aAss quality.Assessment, a quality.NodeScore, bAss quality.Assessment, b quality.NodeScore) bool {
	if aAss.Ready != bAss.Ready {
		return aAss.Ready
	}
	if aAss.Windows != bAss.Windows {
		return aAss.Windows > bAss.Windows
	}
	if aAss.Peak != bAss.Peak {
		return aAss.Peak
	}
	if aAss.P95 != bAss.P95 {
		// P95=0 means no valid samples; treat as worse than a measured value.
		if aAss.P95 == 0 {
			return false
		}
		if bAss.P95 == 0 {
			return true
		}
		return aAss.P95 < bAss.P95
	}
	if a.AIStreak != b.AIStreak {
		return a.AIStreak > b.AIStreak
	}
	if a.AIReady != b.AIReady {
		return a.AIReady
	}
	return a.Name < b.Name
}
