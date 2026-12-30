package studio

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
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

var readinessKnownPauseReasons = map[string]string{
	"manual-hold":                   "manual_hold",
	"manual_hold":                   "manual_hold",
	"auto_paused":                   "auto_paused",
	"timezone_unset_legacy":         "timezone_unset_legacy",
	"timezone_invalid":              "timezone_invalid",
	"evidence_tier_unknown":         "evidence_tier_unknown",
	"evidence_tier_not_publishable": "evidence_tier_not_publishable",
	"auto_deferred_blackout":        "auto_deferred_blackout",
	"policy_version_changed":        "policy_version_changed",
	"evidence_changed":              "evidence_changed",
	"source_snapshot_changed":       "source_snapshot_changed",
	"auto_state_changed":            "auto_state_changed",
}

// safeReadinessPauseReason maps arbitrary persisted state text to an allowlisted
// reason code. Raw AutoPauseReason can contain deploy errors, URLs or paths and
// must never be echoed to viewers.
func safeReadinessPauseReason(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if code, ok := readinessKnownPauseReasons[trimmed]; ok {
		return code
	}
	return "auto_paused"
}

func safeReadinessRawTier(raw string) string {
	switch strings.TrimSpace(raw) {
	case "":
		return ""
	case quality.EvidenceTierMonitorStreaming:
		return quality.EvidenceTierMonitorStreaming
	case quality.EvidenceTierBuiltinReachability:
		return quality.EvidenceTierBuiltinReachability
	default:
		return "unknown"
	}
}

func safeReadinessResolvedTier(decision autoPublishPolicyDecision) string {
	if decision.TierReason == "evidence_tier_unknown" {
		return "unknown"
	}
	switch decision.Tier {
	case quality.EvidenceTierMonitorStreaming, quality.EvidenceTierBuiltinReachability:
		return decision.Tier
	default:
		return "unknown"
	}
}

func safeReadinessTimezone(decision autoPublishPolicyDecision) string {
	switch decision.TimezoneReason {
	case "timezone_unset_legacy":
		return "legacy_unset"
	case "timezone_invalid":
		return "invalid"
	}
	if decision.Location != nil && decision.LocationValid() {
		return "valid"
	}
	return "unknown"
}

func safeReadinessPublishMode(mode string) string {
	if strings.TrimSpace(mode) == "auto_safe" {
		return "auto_safe"
	}
	return "manual"
}

func safeReadinessScheduleMode(mode string) string {
	switch strings.TrimSpace(mode) {
	case "manual", "interval", "weekly":
		return strings.TrimSpace(mode)
	default:
		return "unknown"
	}
}

func safeReadinessCertMode(mode string) string {
	switch strings.TrimSpace(mode) {
	case "":
		return ""
	case TrojanCertModeStrict:
		return TrojanCertModeStrict
	case TrojanCertModeInsecure:
		return TrojanCertModeInsecure
	case TrojanCertModePin:
		return TrojanCertModePin
	default:
		return "unknown"
	}
}

func readinessCapabilityNote(decision autoPublishPolicyDecision, qualityAvailable bool) string {
	if !qualityAvailable {
		return "质量评测模块不可用"
	}
	switch safeReadinessResolvedTier(decision) {
	case quality.EvidenceTierBuiltinReachability:
		return quality.EvidenceCapabilityNote(quality.EvidenceTierBuiltinReachability)
	case quality.EvidenceTierMonitorStreaming:
		return quality.EvidenceCapabilityNote(quality.EvidenceTierMonitorStreaming)
	default:
		return "未知证据等级：禁止自动发布，且不会静默降级"
	}
}

type readinessEvidence struct {
	mapped          map[string]quality.NodeScore
	candidates      map[string]quality.NodeScore
	liveOK          bool
	subsOK          bool
	proofReady      bool
	proofMode       string
	proofInsecure   bool
	candidateReason string
}

// readinessProofMode aggregates only real in-process certificate proof modes
// derived from the current live config and subscription snapshot generation.
func readinessProofMode(proof map[string]string) (mode string, insecure bool, count int) {
	hasStrict, hasInsecure, hasPin, hasOther := false, false, false, false
	for _, raw := range proof {
		switch strings.TrimSpace(raw) {
		case TrojanCertModeStrict:
			hasStrict = true
			count++
		case TrojanCertModeInsecure:
			hasInsecure = true
			count++
		case TrojanCertModePin:
			hasPin = true
			count++
		default:
			hasOther = true
			count++
		}
	}
	if count == 0 {
		return "", false, 0
	}
	if hasInsecure {
		return TrojanCertModeInsecure, true, count
	}
	if hasStrict && !hasPin && !hasOther {
		return TrojanCertModeStrict, false, count
	}
	if hasPin && !hasStrict && !hasOther {
		return TrojanCertModePin, false, count
	}
	return "unknown", false, count
}

// readinessInputs retains the build inputs used for read-only verification.
// The viewer applies the same
// identity/binding, freshness, certificate-proof and active/candidate
// membership rules as mappedScores/managedCandidate. Anything unverifiable
// yields no candidates and is reported as no_data/unknown, never pass.
type readinessInputs struct {
	at       time.Time
	live     string
	source   subscriptions.Snapshot
	members  []quality.LiveMemberInfo
	known    bool
	cert     trojanCertState
	proofRun string
}

// Only the build path may populate this cache. Never call providers on viewer reads.
func (s *Service) rememberReadiness(live string, groups map[string][]quality.LiveMemberInfo, cert trojanCertState, now time.Time) {
	if s.subs == nil || s.quality == nil {
		return
	}
	members, known := groups["ai_service"]
	in := &readinessInputs{at: now, live: live, source: s.subs.CachedSnapshot(), members: slices.Clone(members), known: known, cert: cert}
	if cert.SourceSnap.Generation == in.source.Generation {
		in.proofRun = cert.ProofRun
	}
	s.mu.Lock()
	s.readiness = in
	s.mu.Unlock()
}

func (s *Service) collectReadinessEvidence(in *readinessInputs, scores map[string]quality.NodeScore, pol quality.Policy, now time.Time, runs []quality.QualityRun, historyBinding string, unknownTier bool) readinessEvidence {
	ev := readinessEvidence{
		mapped:     map[string]quality.NodeScore{},
		candidates: map[string]quality.NodeScore{},
	}
	if s.quality == nil || s.quality.Store() == nil {
		ev.candidateReason = "quality_unavailable"
		return ev
	}
	if in == nil || in.at.After(now) || now.Sub(in.at) > time.Minute {
		ev.candidateReason = "identity_unverifiable"
		return ev
	}
	live, nodes, certState := in.live, in.source.MergedNodes, in.cert
	ev.liveOK, ev.subsOK = live != "", true
	if len(runs) == 0 || runs[0].Status != "succeeded" || in.proofRun == "" || runs[0].ID != in.proofRun {
		certState.ProofReady = false
		certState.Proof = nil
	}
	if ev.liveOK {
		if certState.ProofReady {
			mode, insecure, count := readinessProofMode(certState.Proof)
			if count > 0 {
				ev.proofReady = true
				ev.proofMode = mode
				ev.proofInsecure = insecure
			}
		}
	}
	if unknownTier {
		ev.candidateReason = "unknown_tier"
		return ev
	}
	if !ev.liveOK || !ev.subsOK || len(nodes) == 0 {
		ev.candidateReason = "identity_unverifiable"
		return ev
	}
	runOK := len(runs) > 0 && runs[0].Status == "succeeded" && strings.TrimSpace(runs[0].ID) != ""
	mapped := mapSnapshotScores(s.quality.Store(), live, nodes, now, 24*time.Hour, true, runOK, pol, runs, scores)
	eligible := func(sc quality.NodeScore) bool {
		if !sc.Alive || sc.Binding == "" || sc.HistoryBinding == "" || sc.HistoryBinding != historyBinding {
			return false
		}
		mode, proven := provenCurrentCertMode(certState, &sc)
		if !proven {
			return false
		}
		if mode != "" {
			priorMode := strings.TrimSpace(sc.CertMode)
			priorSource := strings.TrimSpace(sc.CertModeSource)
			if priorMode == "" || priorSource == "" || priorMode != mode {
				return false
			}
		}
		return true
	}
	if !runOK {
		// Keep only verified identity/binding scores for historical monitor
		// diagnostics; current candidates and current windows stay empty.
		for _, sc := range mapped {
			if eligible(sc) {
				ev.mapped[sc.Name] = sc
			}
		}
		ev.candidateReason = "no_succeeded_run"
		return ev
	}
	mappedByAlias := map[string]quality.NodeScore{}
	for _, sc := range mapped {
		mappedByAlias[sc.Name] = sc
		if eligible(sc) {
			ev.mapped[sc.Name] = sc
		}
	}
	if !in.known {
		ev.candidateReason = "runtime_membership_unavailable"
		return ev
	}
	var members []string
	active, exits := map[string]bool{}, map[string]bool{}
	for _, member := range in.members {
		members = append(members, member.Name)
		active[member.Name] = true
		if sc, ok := mappedByAlias[member.Name]; ok {
			exits[sc.ExitHash] = true
		} else if !slices.Contains(pol.PinnedAINodes, member.Name) {
			ev.candidateReason = "runtime_member_unmapped"
			return ev
		}
	}
	retained := quality.RetainedAIASNs(members, mappedByAlias, pol)
	for name, sc := range ev.mapped {
		if retained[sc.ASN] > 0 || sc.AIRepeat == "failed" || sc.AIRepeat == "unconfirmed" {
			continue
		}
		if active[name] || exits[sc.ExitHash] || sc.ExitHash == "" || !sc.AIReady || sc.CountryCF == "" || sc.CountryCF != sc.CountryIPInfo || sc.ASN == "" || slices.Contains(pol.ExcludedAICountries, sc.CountryCF) || sc.GroupScores["ai_service"] <= 0 || (sc.Evidence["ai_service"].Ready && !sc.BusinessReady) {
			continue
		}
		ev.candidates[name] = sc
	}
	if len(ev.candidates) == 0 && ev.candidateReason == "" {
		ev.candidateReason = "no_eligible_candidate"
	}
	return ev
}

// AutoSafeReadiness computes the 8-item readiness checklist using only
// authorized in-memory snapshots (state, quality policy/runs/scores, current
// subscription generation and cached build inputs). It performs no disk write,
// outbound network call, probe, quality run trigger or candidate rebuild.
func (s *Service) AutoSafeReadiness() AutoSafeReadiness {
	out := AutoSafeReadiness{

		ReadOnly:          true,
		SummaryOnly:       true,
		AuthorizesPublish: false,
		Notice:            readinessNotice,
		StatusCounts:      map[string]int{},
	}
	s.mu.RLock()
	in := s.readiness
	hasReport := s.last != nil
	var reportCertMode, generated string
	if hasReport {
		reportCertMode = safeReadinessCertMode(s.last.CertMode)
		generated = s.last.GeneratedAt
	}
	s.mu.RUnlock()
	st, _ := s.state.Snapshot()
	out.AutoPaused = st.AutoPaused
	out.AutoPauseReason = safeReadinessPauseReason(st.AutoPauseReason)
	if st.AutoPaused && out.AutoPauseReason == "" {
		out.AutoPauseReason = "auto_paused"
	}

	var pol quality.Policy
	var decision autoPublishPolicyDecision
	var scoresMap map[string]quality.NodeScore
	var runs []quality.QualityRun
	var historyBinding string
	qualityAvailable := false
	if s.quality != nil && s.quality.Store() != nil {
		pol, runs, scoresMap, historyBinding = s.quality.Store().EvidenceSnapshot()
		decision = evaluateAutoPublishPolicy(pol)
		qualityAvailable = true
	} else {
		decision = autoPublishPolicyDecision{
			Reason:         "quality_unavailable",
			Tier:           "unknown",
			CapabilityNote: "质量评测模块不可用",
		}
	}
	out.PublishMode = safeReadinessPublishMode(pol.PublishMode)
	out.ScheduleMode = safeReadinessScheduleMode(pol.ScheduleMode)
	out.EvidenceTier = safeReadinessResolvedTier(decision)
	out.RawEvidenceTier = safeReadinessRawTier(decision.RawTier)
	out.EvidenceTierConfirmed = decision.TierConfirmed
	out.EvidenceCapabilityNote = readinessCapabilityNote(decision, qualityAvailable)
	out.Timezone = safeReadinessTimezone(decision)

	snapshotIssue := ""
	subTotal, subEnabled, subNodes := 0, 0, 0
	if s.subs != nil {
		sum, generation := s.subs.SummaryWithGeneration()
		if in != nil && in.source.Generation != generation {
			snapshotIssue = "订阅来源已变更，等待重新构建候选快照"
			in = nil
		}
		subTotal = sum.TotalSources
		subEnabled = sum.EnabledSources
		subNodes = sum.TotalNodes
	}

	now := s.autoCheckTime()
	if qualityAvailable && snapshotIssue == "" {
		switch {
		case in == nil:
			snapshotIssue = "尚无候选构建快照，等待候选构建完成"
		case in.at.After(now):
			snapshotIssue = "候选构建快照时间异常，等待重新构建"
		case now.Sub(in.at) > time.Minute:
			snapshotIssue = "候选构建快照已过期（超过 1 分钟），等待重新构建"
		}
	}
	out.GeneratedAt = now.Format(time.RFC3339)
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(generated))
	reportExpired := hasReport && (err != nil || at.After(now) || now.Sub(at) > time.Minute)
	unknownTier := qualityAvailable && decision.TierReason == "evidence_tier_unknown"
	prepared := quality.PrepareEvidencePolicy(pol)
	runSucceeded := false
	currentRunID := ""
	if len(runs) > 0 && runs[0].Status == "succeeded" && strings.TrimSpace(runs[0].ID) != "" {
		runSucceeded = true
		currentRunID = runs[0].ID
	}
	ev := readinessEvidence{mapped: map[string]quality.NodeScore{}, candidates: map[string]quality.NodeScore{}}
	if qualityAvailable {
		ev = s.collectReadinessEvidence(in, scoresMap, pol, now, runs, historyBinding, unknownTier)
	}
	_, _, bestAssessment, hasBest := selectReadinessCandidate(ev.candidates, now)

	items := make([]ReadinessItem, 0, 8)
	add := func(it ReadinessItem) {
		items = append(items, it)
		out.StatusCounts[it.Status]++
	}

	// 1. Publish mode and AutoPaused. The raw pause reason is never echoed.
	pauseCode := safeReadinessPauseReason(st.AutoPauseReason)
	switch {
	case st.AutoPaused:
		detail := "自动发布已暂停"
		if pauseCode != "" {
			detail += "（原因码：" + pauseCode + "）"
		}
		add(ReadinessItem{ID: "mode_auto_pause", Title: "发布模式与自动暂停", Status: readinessBlock, Detail: detail})
	case out.PublishMode != "auto_safe":
		add(ReadinessItem{ID: "mode_auto_pause", Title: "发布模式与自动暂停", Status: readinessWarn, Detail: fmt.Sprintf("当前发布模式为 %s（仅手动发布，未启用自动发布）", out.PublishMode)})
	default:
		add(ReadinessItem{ID: "mode_auto_pause", Title: "发布模式与自动暂停", Status: readinessPass, Detail: "自动发布模式 auto_safe 已启用，且未处于自动暂停"})
	}

	// 2. Evidence tier and honest capability note. Evaluated independently from
	// timezone validity so one error never masks the other.
	safeRawTier := safeReadinessRawTier(decision.RawTier)
	switch {
	case !qualityAvailable:
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessBlock, Detail: "质量评测模块不可用，无法验证证据等级"})
	case decision.TierReason == "evidence_tier_unknown":
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessBlock, Detail: "未知证据等级：禁止自动发布，且不会静默降级（原始值已隐去）"})
	case safeRawTier == quality.EvidenceTierBuiltinReachability && !pol.EvidenceTierConfirmed:
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessBlock, Detail: "builtin_reachability 尚未由管理员显式确认弱证据说明；仅证明 5 项服务匿名可达，不代表登录、模型调用或流式响应（StreamDone 恒为 false），确认前禁止自动发布"})
	case safeRawTier == quality.EvidenceTierBuiltinReachability && pol.EvidenceTierConfirmed:
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessWarn, Detail: out.EvidenceCapabilityNote + "（管理员已显式确认弱证据说明）"})
	case decision.RawTier == "":
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessWarn, Detail: "未显式配置 evidence_tier，按旧策略保持严格 monitor_streaming 语义；" + out.EvidenceCapabilityNote})
	case out.EvidenceTier == quality.EvidenceTierMonitorStreaming:
		if pol.Enabled {
			add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessPass, Detail: out.EvidenceCapabilityNote})
		} else {
			add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessWarn, Detail: "质量评测未启用；" + out.EvidenceCapabilityNote})
		}
	default:
		add(ReadinessItem{ID: "evidence_tier", Title: "证据等级与能力说明", Status: readinessBlock, Detail: "证据等级不可用（原因码：evidence_tier_unknown）"})
	}

	// 3. Subscriptions and real in-process L3 certificate proof. A cached
	// CandidateReport CertMode summary (especially an expired one) is never
	// sufficient proof by itself. Missing/unverifiable proof is no_data/unknown.
	switch {
	case snapshotIssue != "":
		detail := snapshotIssue
		if hasReport && reportCertMode == "unknown" {
			detail += "；缓存证书模式不可识别"
		}
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessUnknown, Detail: detail})
	case !qualityAvailable && s.subs == nil && !hasReport:
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessNoData, Detail: "暂无订阅与候选快照"})
	case s.subs == nil && !hasReport:
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessNoData, Detail: "暂无订阅与候选快照"})
	case s.subs != nil && (subNodes == 0 || subEnabled == 0):
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessWarn, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个", subTotal, subEnabled, subNodes)})
	case ev.proofReady && ev.proofMode != "" && ev.proofMode != "unknown":
		detail := fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；实时 L3 证书模式 %s", subTotal, subEnabled, subNodes, ev.proofMode)
		if ev.proofInsecure {
			detail += "（存在 insecure 证书模式）"
		}
		st3 := readinessPass
		if ev.proofMode == TrojanCertModeInsecure || ev.proofInsecure || ev.proofMode == TrojanCertModePin {
			st3 = readinessWarn
		}
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: st3, Detail: detail})
	case ev.proofReady && ev.proofMode == "unknown":
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessUnknown, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；实时 L3 证书模式证据不可识别", subTotal, subEnabled, subNodes)})
	case hasReport && reportExpired:
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessUnknown, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；候选报告快照已过期，缺少可验证的实时 L3 证书证明（不采用过期或缓存证书摘要）", subTotal, subEnabled, subNodes)})
	case hasReport && reportCertMode == "":
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessNoData, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；缺少可验证的实时 L3 证书模式证据", subTotal, subEnabled, subNodes)})
	case hasReport && reportCertMode == "unknown":
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessUnknown, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；L3 证书模式证据不可识别，且缺少可验证的实时证书证明", subTotal, subEnabled, subNodes)})
	case hasReport:
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessUnknown, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；仅有缓存候选报告证书摘要，缺少可验证的实时 L3 证书证明", subTotal, subEnabled, subNodes)})
	default:
		add(ReadinessItem{ID: "subscriptions_candidates_l3", Title: "订阅与候选/L3 摘要", Status: readinessNoData, Detail: fmt.Sprintf("订阅源 %d 个（启用 %d 个），候选节点 %d 个；尚无候选报告快照或可验证的实时 L3 证书证明", subTotal, subEnabled, subNodes)})
	}

	// 4. Schedule and 72h phase compatibility in the resolved policy timezone.
	schedMode := safeReadinessScheduleMode(pol.ScheduleMode)
	switch {
	case !qualityAvailable:
		add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessNoData, Detail: "质量评测模块不可用，无法验证 72h 调度"})
	case decision.TimezoneReason == "timezone_unset_legacy":
		add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessBlock, Detail: "策略时区未显式设置（legacy），自动发布已阻塞"})
	case decision.TimezoneReason == "timezone_invalid":
		add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessBlock, Detail: "策略时区无效或不可用，自动发布已阻塞"})
	case !pol.Enabled:
		add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessWarn, Detail: "质量评测未启用，无法满足 72h 调度验证"})
	case schedMode == "manual":
		add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessNotApplicable, Detail: "手动评测调度不适用 72h 自动窗口轮次校验"})
	default:
		warnings := quality.ValidateScheduleReachability(pol, now)
		nextStr := ""
		if next, ok := quality.NextScheduledRun(pol, now); ok {
			nextStr = next.Format(time.RFC3339)
		}
		if len(warnings) > 0 {
			// Schedule diagnostics can include policy text; expose only a stable
			// safe reason code in the public readiness response.
			add(ReadinessItem{ID: "schedule_72h", Title: "调度与 72h 相位兼容", Status: readinessBlock, Detail: "调度无法在 72h 内满足 3 个连续窗口及晚高峰相位要求（原因码：schedule_not_reachable）"})
		} else {
			add(ReadinessItem{
				ID:        "schedule_72h",
				Title:     "调度与 72h 相位兼容",
				Status:    readinessPass,
				Detail:    fmt.Sprintf("调度 %s 可在 72h 内形成 3 个间隔不少于 30 分钟的连续窗口并覆盖晚高峰（策略时区已通过校验）", schedMode),
				NextRunAt: nextStr,
			})
		}
	}

	// 5. Best candidate x/3 windows. The exact same candidate is used for
	// item 6 (evening peak) below; no second selection is performed.
	switch {
	case !qualityAvailable:
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessNoData, Detail: "质量评测模块不可用", RequiredWindows: 3})
	case unknownTier:
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessNoData, Detail: "证据等级未知：不计算候选业务窗口进度，且不会静默降级为 monitor_streaming", RequiredWindows: 3})
	case snapshotIssue != "":
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessUnknown, Detail: snapshotIssue, RequiredWindows: 3})
	case !hasBest:
		detail := "无可用候选评分快照"
		switch {
		case ev.candidateReason == "identity_unverifiable":
			detail = "无法只读核对当前订阅唯一身份、凭据绑定与线上配置，不计算候选业务窗口"
		case ev.candidateReason == "runtime_membership_unavailable":
			detail = "无法核对当前线上分组成员，无法区分在用成员与候选，不计算候选业务窗口"
		case ev.candidateReason == "runtime_member_unmapped":
			detail = "当前线上分组存在缺少当前批次唯一映射的成员，无法按真实候选资格计算业务窗口"
		case ev.candidateReason == "no_eligible_candidate":
			detail = "当前轮无可用的活跃候选评分（存活、绑定、当前轮次、来源或证书证明未通过）"
		case !runSucceeded:
			detail = "最近一次评测未成功或尚无成功评测，当前无可用候选"
		case len(scoresMap) == 0:
			detail = "当前无评分快照"
		default:
			detail = "当前轮无可用的活跃候选评分（存活、绑定、当前轮次或来源校验未通过）"
		}
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessNoData, Detail: detail, RequiredWindows: 3})
	case bestAssessment.Windows == 0:
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessNoData, Detail: "最佳候选已评分但当前没有有效业务窗口（需 30 分钟内新样本且来源可验证）", CurrentWindows: 0, RequiredWindows: 3})
	case bestAssessment.Windows >= 3:
		detail := fmt.Sprintf("最佳候选已积累 %d/3 个有效连续业务窗口（30 分钟间隔、72 小时有效期）", bestAssessment.Windows)
		st5 := readinessPass
		switch {
		case bestAssessment.Ready:
			detail += "，业务验证通过"
		case !bestAssessment.Peak:
			detail += "，尚缺晚高峰样本"
		default:
			st5 = readinessWarn
			detail += "，窗口数达标但业务验证未通过"
		}
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: st5, Detail: detail, CurrentWindows: bestAssessment.Windows, RequiredWindows: 3})
	default:
		add(ReadinessItem{ID: "best_candidate_windows", Title: "最佳候选业务窗口", Status: readinessPending, Detail: fmt.Sprintf("最佳候选仅积累 %d/3 个有效连续业务窗口", bestAssessment.Windows), CurrentWindows: bestAssessment.Windows, RequiredWindows: 3})
	}

	// 6. Evening peak status for the same best candidate as item 5.
	switch {
	case snapshotIssue != "":
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessUnknown, Detail: snapshotIssue})
	case !qualityAvailable || !hasBest:
		detail := "无可用候选评分快照"
		if qualityAvailable && unknownTier {
			detail = "证据等级未知：不计算候选晚高峰窗口"
		}
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessNoData, Detail: detail})
	case decision.TimezoneReason == "timezone_unset_legacy" || decision.TimezoneReason == "timezone_invalid":
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessBlock, Detail: "策略时区无效或未显式设置，无法验证 19:30-23:30 晚高峰窗口"})
	case bestAssessment.Windows == 0:
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessNoData, Detail: "最佳候选当前没有有效业务窗口，无法确认晚高峰样本"})
	case bestAssessment.Peak && bestAssessment.Windows >= 3:
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessPass, Detail: "最佳候选的连续业务窗口包含策略时区 19:30-23:30 晚高峰样本"})
	case bestAssessment.Peak:
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessPending, Detail: "最佳候选已含晚高峰样本，但有效连续窗口数尚不足 3 个"})
	default:
		add(ReadinessItem{ID: "evening_peak", Title: "晚高峰窗口状态", Status: readinessPending, Detail: "最佳候选尚未包含策略时区 19:30-23:30 晚高峰样本"})
	}

	// 7. Publish blackout status. Final authorization always re-checks the
	// blackout window inside the commit lock, so outside-blackout is shown as a
	// pending commit recheck rather than as an authorization.
	switch {
	case !qualityAvailable:
		add(ReadinessItem{ID: "publish_blackout", Title: "发布禁区状态", Status: readinessNoData, Detail: "质量评测模块不可用，无法判断发布禁区窗口"})
	case decision.Location == nil || decision.TimezoneReason != "":
		add(ReadinessItem{ID: "publish_blackout", Title: "发布禁区状态", Status: readinessBlock, Detail: "策略时区无效或未显式设置，无法判断发布禁区窗口"})
	case quality.InBlackoutWindow(now.In(decision.Location), pol.BlackoutWindows):
		add(ReadinessItem{ID: "publish_blackout", Title: "发布禁区状态", Status: readinessWarn, Detail: "当前位于发布禁区窗口；自动发布将被推迟（不会绕过禁区）"})
	default:
		add(ReadinessItem{ID: "publish_blackout", Title: "发布禁区状态", Status: readinessPendingCommitRecheck, Detail: "当前不在发布禁区；最终提交前仍会在提交锁内以最新时钟重新校验禁区窗口"})
	}

	// 8. Optional daepulse-monitor status, inferred strictly from in-memory
	// samples. Readiness never probes or touches the monitor socket/file.
	tierReason := decision.TierReason
	switch {
	case !qualityAvailable:
		add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessNoData, Detail: "质量评测模块不可用，无法从内存确认 daepulse-monitor"})
	case tierReason == "evidence_tier_unknown":
		add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessUnknown, Detail: "证据等级未知，无法判断对 daepulse-monitor 的依赖"})
	case safeReadinessResolvedTier(decision) == quality.EvidenceTierBuiltinReachability:
		add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessNotApplicable, Detail: "builtin_reachability 仅使用内置 5 项匿名可达性探测；daepulse-monitor 为可选组件"})
	case snapshotIssue != "":
		add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessUnknown, Detail: snapshotIssue})
	case safeReadinessResolvedTier(decision) == quality.EvidenceTierMonitorStreaming:
		current, history := readinessMonitorSamples(ev.mapped, prepared, now, historyBinding, currentRunID, runSucceeded)
		switch {
		case current > 0:
			add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessPass, Detail: fmt.Sprintf("内存中存在 %d 个节点的当前轮 monitor_streaming 有效样本（30 分钟内）；monitor_streaming 必需 daepulse-monitor（本接口仅基于内存样本推断，不探测）", current)})
		case history > 0:
			add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessWarn, Detail: "内存中仅有历史 monitor_streaming 窗口，当前轮缺少 30 分钟内的有效新样本；monitor_streaming 必需 daepulse-monitor（本接口不探测）"})
		case len(scoresMap) == 0:
			add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessNoData, Detail: "无评分快照，无法从内存确认 daepulse-monitor；monitor_streaming 必需该组件（本接口不探测）"})
		default:
			add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessNoData, Detail: "内存中未见当前轮有效 monitor_streaming 样本；monitor_streaming 必需 daepulse-monitor（本接口不探测）"})
		}
	default:
		add(ReadinessItem{ID: "monitor_status", Title: "daepulse-monitor 状态", Status: readinessUnknown, Detail: "证据等级不可识别，无法判断对 daepulse-monitor 的依赖"})
	}

	// Raw node names are resolved internally only and never leave readiness.
	out.Items = items
	return out
}

func (d autoPublishPolicyDecision) LocationValid() bool {
	if d.Location == nil {
		return false
	}
	if d.TimezoneReason == "timezone_unset_legacy" || d.TimezoneReason == "timezone_invalid" {
		return false
	}
	return true
}

func readinessMonitorSamples(scores map[string]quality.NodeScore, prepared quality.PreparedEvidencePolicy, now time.Time, token, runID string, runSucceeded bool) (current, history int) {
	if len(scores) == 0 || token == "" {
		return 0, 0
	}
	nowUnix := now.Unix()
	for _, sc := range scores {
		if !sc.Alive || sc.Binding == "" || sc.HistoryBinding == "" || sc.HistoryBinding != token {
			continue
		}
		hasHistory := false
		for _, w := range sc.Business["ai_service"] {
			if w.EvidenceTier != quality.EvidenceTierMonitorStreaming || w.ProbeRules != quality.BusinessProbeRules {
				continue
			}
			if w.At <= 0 || w.At > nowUnix || nowUnix-w.At > 72*3600 {
				continue
			}
			if !prepared.WindowProvenanceOK(w, sc.Binding) {
				continue
			}
			hasHistory = true
			break
		}
		if !hasHistory {
			continue
		}
		if runSucceeded && runID != "" && sc.RunID == runID && sc.CurrentBusinessObserved {
			cp := sc
			prepared.RefreshEvidence(&cp, now)
			if cp.Evidence["ai_service"].Windows > 0 {
				current++
				continue
			}
		}
		history++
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
