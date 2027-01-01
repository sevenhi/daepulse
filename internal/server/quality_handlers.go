package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/quality"
)

func (s *Server) ensureQuality(w http.ResponseWriter) bool {
	if s.quality == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "节点评测模块未初始化"})
		return false
	}
	return true
}

func (s *Server) handleQualityStatus(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.quality.Status())
}

func (s *Server) handleQualityCoreStatus(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.quality.Installer().Status())
}

func (s *Server) handleQualityCoreInstall(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	if s.quality.Status().Running {
		writeJSON(w, http.StatusConflict, map[string]any{"detail": "评测任务运行中，请先停止任务后再切换或更新内核"})
		return
	}
	var req quality.InstallCoreRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	if req.CoreType == "" {
		req.CoreType = "sing-box"
	}
	// Run asynchronously when downloading so UI can poll progress smoothly; local bind is instant.
	if req.Mode == "local" {
		if err := s.quality.Installer().Install(r.Context(), req); err != nil {
			s.store.RecordAudit("quality.core.install", req.CoreType, "error", r.RemoteAddr, map[string]any{"mode": req.Mode, "error": err.Error()})
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
			return
		}
		s.quality.NotifyPolicyChanged()
		s.store.RecordAudit("quality.core.install", req.CoreType, "ok", r.RemoteAddr, map[string]any{"mode": "local", "enabled": req.EnableQuality})
		writeJSON(w, http.StatusOK, s.quality.Installer().Status())
		return
	}

	// Download mode: kick off in background and return 202 immediately
	cs := s.quality.Installer().Status()
	if cs.Installing {
		writeJSON(w, http.StatusConflict, map[string]any{"detail": "内核安装任务正在进行中"})
		return
	}
	s.store.RecordAudit("quality.core.install", req.CoreType, "started", r.RemoteAddr, map[string]any{"mode": "download", "mirror": req.Mirror})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := s.quality.Installer().Install(ctx, req); err == nil {
			s.quality.NotifyPolicyChanged()
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"detail": "已开始下载并校验评测内核", "status": "installing"})
}

func (s *Server) handleQualityCoreSwitch(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	if s.quality.Status().Running {
		writeJSON(w, http.StatusConflict, map[string]any{"detail": "评测任务运行中，请先停止任务后再切换内核"})
		return
	}
	var req struct {
		CoreType string `json:"core_type"`
		Path     string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	if err := s.quality.Installer().SwitchCore(req.CoreType, req.Path); err != nil {
		s.store.RecordAudit("quality.core.switch", req.CoreType, "error", r.RemoteAddr, map[string]any{"error": err.Error()})
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	s.quality.NotifyPolicyChanged()
	s.store.RecordAudit("quality.core.switch", req.CoreType, "ok", r.RemoteAddr, map[string]any{})
	writeJSON(w, http.StatusOK, s.quality.Installer().Status())
}

func (s *Server) handleQualityDisable(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	if err := s.quality.Disable(); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("quality.disable", "policy", "ok", r.RemoteAddr, map[string]any{})
	writeJSON(w, http.StatusOK, s.quality.Status())
}

func (s *Server) handleQualityGetPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.quality.PublicPolicy())
}

type updateQualityPolicyReq struct {
	ExpectedAuthRevision       *uint64   `json:"expected_auth_revision"`
	ExpectedTier               *string   `json:"expected_evidence_tier"`
	ExpectedGeneration         *uint64   `json:"expected_evidence_generation"`
	Enabled                    *bool     `json:"enabled"`
	SubStoreURL                *string   `json:"substore_url"`
	DownloadMirror             *string   `json:"download_mirror"`
	DownloadProxy              *string   `json:"download_proxy"`
	BypassDSCP                 *int      `json:"bypass_dscp"`
	BatchSize                  *int      `json:"batch_size"`
	ScheduleMode               *string   `json:"schedule_mode"`
	ScheduleWeekdays           *[]int    `json:"schedule_weekdays"`
	ScheduleTimeHHMM           *string   `json:"schedule_time_hhmm"`
	ScheduleIntervalH          *int      `json:"schedule_interval_h"`
	ScheduleAnchorHHMM         *string   `json:"schedule_anchor_hhmm"`
	Timezone                   *string   `json:"timezone"`
	EvidenceTier               *string   `json:"evidence_tier"`
	ConfirmBuiltinReachability *bool     `json:"confirm_builtin_reachability"`
	BlackoutWindows            *[]string `json:"blackout_windows"`
	PublishMode                *string   `json:"publish_mode"`
	ExcludedAICountries        *[]string `json:"excluded_ai_countries"`
	PinnedAINodes              *[]string `json:"pinned_ai_nodes"`
	MinScoreDelta              *float64  `json:"min_score_delta"`
	ReplaceAfterFails          *int      `json:"replace_after_fails"`
	EnableSpeedTest            *bool     `json:"enable_speed_test"`
}

func (s *Server) handleQualityPutPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	var req updateQualityPolicyReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	tierProvided := req.EvidenceTier != nil
	var rejectDetail string
	errPolicyUpdateRejected := errors.New("policy update rejected")
	reject := func(detail string) error {
		rejectDetail = detail
		return errPolicyUpdateRejected
	}
	conflict := errors.New("policy changed, refresh before confirming")
	pol, err := s.quality.Store().UpdatePolicy(func(pol *quality.Policy) error {
		// Check authorization against the locked pre-update state, including
		// explicit tier selections and legacy mode changes. Never infer consent
		// from a prior generation, even if the tier has since changed back.
		targetTier := strings.TrimSpace(pol.EvidenceTier)
		if req.EvidenceTier != nil {
			targetTier = strings.TrimSpace(*req.EvidenceTier)
		}
		confirming := req.ConfirmBuiltinReachability != nil && *req.ConfirmBuiltinReachability
		enabling := req.PublishMode != nil && strings.TrimSpace(*req.PublishMode) == "auto_safe"
		builtin := targetTier == quality.EvidenceTierBuiltinReachability
		if confirming || (builtin && (tierProvided || enabling)) || req.ExpectedTier != nil || req.ExpectedGeneration != nil || req.ExpectedAuthRevision != nil {
			if req.ExpectedAuthRevision == nil || *req.ExpectedAuthRevision != pol.AuthRevision || req.ExpectedTier == nil || req.ExpectedGeneration == nil || *req.ExpectedTier != strings.TrimSpace(pol.EvidenceTier) || *req.ExpectedGeneration != pol.EvidenceGeneration || (confirming && !builtin) {
				return conflict
			}
		}
		oldRawTier := strings.TrimSpace(pol.EvidenceTier)
		oldConfirmed := pol.EvidenceTierConfirmed
		oldPublishMode := pol.PublishMode
		if req.Enabled != nil {
			pol.Enabled = *req.Enabled
		}
		if req.SubStoreURL != nil {
			v := strings.TrimSpace(*req.SubStoreURL)
			if v != "" && !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
				return reject("订阅地址必须以 http:// 或 https:// 开头")
			}
			pol.SubStoreURL = v
		}
		if req.DownloadMirror != nil {
			pol.DownloadMirror = strings.TrimSpace(*req.DownloadMirror)
		}
		if req.DownloadProxy != nil {
			pol.DownloadProxy = strings.TrimSpace(*req.DownloadProxy)
		}
		if req.BypassDSCP != nil {
			pol.BypassDSCP = *req.BypassDSCP
		}
		if req.BatchSize != nil {
			pol.BatchSize = *req.BatchSize
		}
		if req.ScheduleMode != nil {
			pol.ScheduleMode = strings.TrimSpace(*req.ScheduleMode)
		}
		if req.ScheduleWeekdays != nil {
			pol.ScheduleWeekdays = *req.ScheduleWeekdays
		}
		if req.ScheduleTimeHHMM != nil {
			pol.ScheduleTimeHHMM = strings.TrimSpace(*req.ScheduleTimeHHMM)
		}
		if req.ScheduleIntervalH != nil {
			pol.ScheduleIntervalH = *req.ScheduleIntervalH
		}
		if req.ScheduleAnchorHHMM != nil {
			pol.ScheduleAnchorHHMM = strings.TrimSpace(*req.ScheduleAnchorHHMM)
		}
		if req.Timezone != nil {
			pol.Timezone = strings.TrimSpace(*req.Timezone)
		}
		if req.EvidenceTier != nil {
			pol.EvidenceTier = strings.TrimSpace(*req.EvidenceTier)
		}
		if req.BlackoutWindows != nil {
			pol.BlackoutWindows = *req.BlackoutWindows
		}
		if req.PublishMode != nil {
			pol.PublishMode = strings.TrimSpace(*req.PublishMode)
		}
		if req.ExcludedAICountries != nil {
			pol.ExcludedAICountries = *req.ExcludedAICountries
		}
		if req.PinnedAINodes != nil {
			pol.PinnedAINodes = *req.PinnedAINodes
		}
		if req.MinScoreDelta != nil {
			pol.MinScoreDelta = *req.MinScoreDelta
		}
		if req.ReplaceAfterFails != nil {
			pol.ReplaceAfterFails = *req.ReplaceAfterFails
		}
		if req.EnableSpeedTest != nil {
			pol.EnableSpeedTest = *req.EnableSpeedTest
		}
		// Timezone is validated against the merged policy inside the store lock.
		// Empty timezone remains the explicit legacy-local fallback.
		if tz := strings.TrimSpace(pol.Timezone); tz != "" {
			if res := quality.ResolvePolicyLocation(*pol); !res.Valid {
				return reject(fmt.Sprintf("无效的时区（timezone）: %s", tz))
			}
		}
		// Evidence tier is an explicit, fail-closed choice. Unknown tiers are
		// rejected; builtin_reachability (which only proves anonymous reachability
		// and always records StreamDone=false) requires an explicit admin
		// acknowledgement in the request that selects, saves or enables it for
		// auto_safe. Ordinary updates never backfill confirmation, downgrade a
		// policy, switch publish_mode or clear AutoPaused.
		newRawTier := strings.TrimSpace(pol.EvidenceTier)
		switch newRawTier {
		case "", quality.EvidenceTierMonitorStreaming, quality.EvidenceTierBuiltinReachability:
		default:
			if tierProvided {
				return reject("不支持的证据等级（evidence_tier），仅支持 monitor_streaming 或 builtin_reachability")
			}
			// An already-persisted unknown tier (for example from a newer version)
			// must be preserved verbatim by unrelated updates such as schedule-only
			// saves. It remains fail-closed: auto-publish stays blocked until an
			// admin explicitly selects a supported tier.
		}
		confirmBuiltin := req.ConfirmBuiltinReachability != nil && *req.ConfirmBuiltinReachability
		if req.ConfirmBuiltinReachability != nil && !*req.ConfirmBuiltinReachability && newRawTier == quality.EvidenceTierBuiltinReachability {
			return reject("选择 builtin_reachability 必须勾选确认：该等级仅证明 5 项服务匿名可达（StreamDone 恒为 false），不代表登录、模型调用或流式响应")
		}
		if newRawTier == quality.EvidenceTierBuiltinReachability {
			newSelect := oldRawTier != quality.EvidenceTierBuiltinReachability || req.EvidenceTier != nil && !oldConfirmed
			enableAutoSafe := pol.PublishMode == "auto_safe" &&
				(!oldConfirmed || oldRawTier != quality.EvidenceTierBuiltinReachability || oldPublishMode != "auto_safe")
			if (newSelect || enableAutoSafe) && !confirmBuiltin {
				return reject("选择或启用 builtin_reachability 自动发布需要显式确认字段 confirm_builtin_reachability=true（仅证明匿名可达，StreamDone 恒为 false）")
			}
			if confirmBuiltin {
				pol.EvidenceTierConfirmed = true
			} else if oldRawTier != quality.EvidenceTierBuiltinReachability {
				pol.EvidenceTierConfirmed = false
			}
		} else {
			pol.EvidenceTierConfirmed = false
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, conflict) {
			writeJSON(w, http.StatusConflict, map[string]any{"detail": conflict.Error()})
			return
		}
		if errors.Is(err, errPolicyUpdateRejected) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": rejectDetail})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error()})
		return
	}
	s.quality.NotifyPolicyChanged()
	if s.studio != nil {
		s.studio.InvalidateCache()
	}
	s.store.RecordAudit("quality.policy.update", "policy", "ok", r.RemoteAddr, map[string]any{
		"enabled":                  pol.Enabled,
		"schedule_mode":            pol.ScheduleMode,
		"publish_mode":             pol.PublishMode,
		"substore_set":             pol.SubStoreURL != "",
		"evidence_tier":            pol.EvidenceTier,
		"evidence_tier_confirmed":  pol.EvidenceTierConfirmed,
		"evidence_capability_note": quality.EvidenceCapabilityNote(pol.EvidenceTier),
	})
	writeJSON(w, http.StatusOK, s.quality.PublicPolicy())
}

func (s *Server) handleQualityScores(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	country := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("country")))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	aliveOnly := r.URL.Query().Get("alive_only") == "1" || r.URL.Query().Get("alive_only") == "true"
	liveOnly := r.URL.Query().Get("live_only") == "1" || r.URL.Query().Get("live_only") == "true"

	all := s.quality.Store().Scores()
	if s.studio != nil {
		s.studio.LabelScores(r.Context(), all)
	}
	windows := map[string]int{}
	if s.telemetry != nil {
		windows = s.telemetry.HouseholdWindows()
	}
	out := make([]quality.NodeScore, 0, len(all))
	for _, n := range all {
		if aliveOnly && !n.Alive {
			continue
		}
		if liveOnly && len(n.InLiveGroups) == 0 {
			continue
		}
		if country != "" && n.CountryCF != country && n.CountryIPInfo != country {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(n.Name), q) && !strings.Contains(strings.ToLower(n.ASN), q) && !strings.Contains(strings.ToLower(n.Provider), q) {
			continue
		}
		if group == "ai_service" && !n.AIReady {
			continue
		}
		if group == "streaming" && !n.StreamReady {
			continue
		}
		out = append(out, n)
	}
	sortKey := group
	if sortKey == "" {
		sortKey = "proxy"
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alive != out[j].Alive {
			return out[i].Alive
		}
		si := out[i].GroupScores[sortKey]
		sj := out[j].GroupScores[sortKey]
		if si != sj {
			return si > sj
		}
		return out[i].P50MS < out[j].P50MS
	})
	writeJSON(w, http.StatusOK, map[string]any{"total": len(out), "nodes": out, "household_windows": windows})
}

func (s *Server) handleQualityRuns(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": s.quality.Store().RunIndex()})
}

func (s *Server) handleQualityGetRun(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	run, err := s.quality.Store().GetRun(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"detail": "未找到对应评测记录"})
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleQualityStartRun(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	run, err := s.quality.TriggerRun("manual")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("quality.run.start", run.ID, "started", r.RemoteAddr, map[string]any{"trigger": "manual"})
	writeJSON(w, http.StatusAccepted, run)
}

func (s *Server) handleQualityCancelRun(w http.ResponseWriter, r *http.Request) {
	if !s.ensureQuality(w) {
		return
	}
	id := r.PathValue("id")
	if err := s.quality.CancelRun(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("quality.run.cancel", id, "ok", r.RemoteAddr, map[string]any{})
	writeJSON(w, http.StatusOK, map[string]any{"detail": "已请求取消任务"})
}

// RequestManualEvaluation is for local operators only. It never changes policy.
func (s *Server) RequestManualEvaluation() error {
	// Track under manualWg BEFORE checking writersClosed so DrainWriters waits
	// for any in-flight SIGUSR1/manual audit write and no new write can start
	// after writersClosed flips.
	s.manualMu.Lock()
	defer s.manualMu.Unlock()
	s.writersMu.Lock()
	drained := s.writersClosed
	if !drained {
		s.manualWg.Add(1)
	}
	s.writersMu.Unlock()
	if drained {
		return fmt.Errorf("quality manual evaluation blocked: writers drained")
	}
	defer s.manualWg.Done()
	if s.quality == nil || s.quality.Store().Policy().PublishMode != "manual" {
		return fmt.Errorf("manual management required")
	}
	run, err := s.quality.TriggerRun("manual")
	if err != nil {
		return err
	}
	s.store.RecordAudit("quality.run.start", run.ID, "started", "local", map[string]any{"trigger": "manual", "source": "signal"})
	return nil
}
