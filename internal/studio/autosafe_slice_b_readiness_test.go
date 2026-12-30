package studio

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
)

func sliceBReadinessWindows(pol quality.Policy, binding string, times []time.Time) []quality.BusinessWindow {
	tier, definition, tag := quality.BusinessProvenance(pol, binding)
	rules := quality.ProbeRulesForTier(tier)
	out := make([]quality.BusinessWindow, 0, len(times))
	for _, ts := range times {
		out = append(out, quality.BusinessWindow{
			At: ts.Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900,
			Schema: quality.BusinessWindowSchema, EvidenceTier: tier, ProbeRules: rules,
			WindowDefinition: definition, BindingTag: tag,
		})
	}
	return out
}

func sliceBReadinessScore(pol quality.Policy, name, binding, token string, now time.Time, times []time.Time) quality.NodeScore {
	s := quality.NodeScore{
		Name: name, Proto: "anytls", Binding: binding, HistoryBinding: token,
		EvidenceTier: quality.EvidenceTierMonitorStreaming, CurrentBusinessObserved: true,
		LastCheckedAt: now.Format(time.RFC3339), Alive: true, CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", ExitHash: name,
		AIReady: true, StreamReady: true, AIStreak: 3, AIRepeat: "passed",
		GroupScores: map[string]float64{"ai_service": 90},
		Business:    quality.BusinessHistory{"ai_service": sliceBReadinessWindows(pol, binding, times)},
	}
	s.RefreshEvidenceWithPolicy(now, pol)
	return s
}

func sliceBReadinessItem(t *testing.T, r AutoSafeReadiness, id string) ReadinessItem {
	t.Helper()
	for _, it := range r.Items {
		if it.ID == id {
			return it
		}
	}
	t.Fatalf("readiness item %q missing from %+v", id, r.Items)
	return ReadinessItem{}
}

func TestSliceBReadinessEightItemsStatusesSummaryOnlyAndRedaction(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.ScheduleMode = "interval"
		p.ScheduleIntervalH = 6
		p.ScheduleAnchorHHMM = "02:30"
		p.Timezone = "Asia/Shanghai"
		p.BlackoutWindows = []string{}
		p.EvidenceTier = quality.EvidenceTierBuiltinReachability
		p.EvidenceTierConfirmed = true
	})
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	now := time.Date(2026, 12, 26, 3, 30, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	svc.autoNow = func() time.Time { return now }

	r := svc.AutoSafeReadiness()
	if !r.ReadOnly || !r.SummaryOnly || r.AuthorizesPublish || !strings.Contains(r.Notice, "不等于自动发布授权") {
		t.Fatalf("readiness header dishonest: %+v", r)
	}
	if len(r.Items) != 8 {
		t.Fatalf("expected 8 items, got %d: %+v", len(r.Items), r.Items)
	}
	wantIDs := []string{
		"mode_auto_pause", "evidence_tier", "subscriptions_candidates_l3", "schedule_72h",
		"best_candidate_windows", "evening_peak", "publish_blackout", "monitor_status",
	}
	for i, id := range wantIDs {
		if r.Items[i].ID != id {
			t.Fatalf("item %d id=%q want=%q", i, r.Items[i].ID, id)
		}
	}
	validStatus := map[string]bool{
		readinessPass: true, readinessPending: true, readinessWarn: true, readinessBlock: true,
		readinessUnknown: true, readinessNoData: true, readinessNotApplicable: true, readinessPendingCommitRecheck: true,
	}
	total := 0
	for st, n := range r.StatusCounts {
		if !validStatus[st] {
			t.Fatalf("unknown readiness status %q", st)
		}
		total += n
	}
	if total != 8 {
		t.Fatalf("status_counts total=%d want 8: %v", total, r.StatusCounts)
	}
	if it := sliceBReadinessItem(t, r, "mode_auto_pause"); it.Status != readinessPass {
		t.Fatalf("auto_safe unpaused mode status=%q detail=%s", it.Status, it.Detail)
	}
	if it := sliceBReadinessItem(t, r, "evidence_tier"); it.Status != readinessWarn || !strings.Contains(it.Detail, "StreamDone 恒为 false") || !strings.Contains(it.Detail, "仅证明 5 项服务的匿名可达性") {
		t.Fatalf("builtin evidence item must warn with honest disclosure: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "schedule_72h"); it.Status != readinessPass || it.NextRunAt == "" {
		t.Fatalf("interval 6h anchor 02:30 should pass 72h schedule: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "publish_blackout"); it.Status != readinessPendingCommitRecheck {
		t.Fatalf("outside blackout must be pending_commit_recheck, not authorization: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessNotApplicable {
		t.Fatalf("builtin tier monitor must be optional/not_applicable: %+v", it)
	}

	// Inject cached candidate report with raw names as a redaction probe; the
	// readiness output must only expose aggregated counts and cert mode.
	svc.mu.Lock()
	svc.last = &CandidateReport{
		GeneratedAt: now.Format(time.RFC3339),
		CertMode:    TrojanCertModeStrict,
		GroupDiffs:  []GroupDiff{{Group: "ai_service", Added: []string{"SECRET_NODE_NAME"}, Reason: "SECRET_EXIT_HASH https://secret.example/path?token=SECRET_TOKEN"}},
		Recommendations: []quality.GroupRecommendation{{
			Group: "ai_service", Proposed: []string{"SECRET_NODE_NAME"}, Added: []string{"SECRET_NODE_NAME"}, Reason: "SECRET_REASON",
		}},
	}
	svc.mu.Unlock()
	raw, err := json.Marshal(svc.AutoSafeReadiness())
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"SECRET_NODE_NAME", "SECRET_EXIT_HASH", "secret.example", "SECRET_TOKEN", "SECRET_REASON"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("readiness leaked raw/secret token %q: %s", forbidden, raw)
		}
	}
	if !strings.Contains(string(raw), `"read_only":true`) || !strings.Contains(string(raw), `"authorizes_publish":false`) {
		t.Fatalf("readiness flags missing: %s", raw)
	}

	// Pause state is reported and not cleared by readiness.
	if err := svc.State().Update(func(st *StudioState) { st.AutoPaused = true; st.AutoPauseReason = "manual-hold" }); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "mode_auto_pause"); it.Status != readinessBlock || !strings.Contains(it.Detail, "manual-hold") {
		t.Fatalf("paused mode item wrong: %+v", it)
	}
	if st := svc.State().Get(); !st.AutoPaused || st.AutoPauseReason != "manual-hold" {
		t.Fatalf("readiness must not clear AutoPaused: %+v", st)
	}
}

func TestSliceBReadinessTierUnknownGateParityAndMonitorStatuses(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	now := time.Date(2026, 12, 26, 3, 30, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	svc.autoNow = func() time.Time { return now }

	// Unconfirmed builtin: readiness blocks and the real gate blocks with parity.
	pol := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.ScheduleMode = "interval"
		p.ScheduleIntervalH = 6
		p.ScheduleAnchorHHMM = "02:30"
		p.Timezone = "Asia/Shanghai"
		p.BlackoutWindows = []string{}
		p.EvidenceTier = quality.EvidenceTierBuiltinReachability
		p.EvidenceTierConfirmed = false
	})
	r := svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "evidence_tier"); it.Status != readinessBlock || !strings.Contains(it.Detail, "尚未由管理员显式确认") {
		t.Fatalf("unconfirmed builtin readiness item wrong: %+v", it)
	}
	if reason := svc.autoPublishGate(pol); reason != "evidence_tier_not_publishable" {
		t.Fatalf("gate reason=%q must agree with readiness block", reason)
	}

	// Unknown tier blocks both readiness and gate; monitor item is unknown.
	unknown := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.Timezone = "Asia/Shanghai"
		p.BlackoutWindows = []string{}
		p.EvidenceTier = "mystery_tier"
	})
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "evidence_tier"); it.Status != readinessBlock || !strings.Contains(it.Detail, "未知证据等级") {
		t.Fatalf("unknown tier item wrong: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessUnknown {
		t.Fatalf("unknown tier monitor item=%+v", it)
	}
	if reason := svc.autoPublishGate(unknown); reason != "evidence_tier_unknown" {
		t.Fatalf("unknown gate reason=%q", reason)
	}

	// Monitor tier with no scores -> no_data; with samples -> pass.
	mon := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.ScheduleMode = "interval"
		p.ScheduleIntervalH = 6
		p.ScheduleAnchorHHMM = "02:30"
		p.Timezone = "Asia/Shanghai"
		p.BlackoutWindows = []string{}
		p.EvidenceTier = quality.EvidenceTierMonitorStreaming
	})
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessNoData {
		t.Fatalf("monitor tier without scores monitor item=%+v", it)
	}
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData || it.RequiredWindows != 3 {
		t.Fatalf("no scores best candidate item=%+v", it)
	}

	token := qm.Store().HistoryBinding()
	bindingA := strings.Repeat("a", 64)
	bindingB := strings.Repeat("b", 64)
	// Candidate A: three consecutive non-peak windows (valid count, missing peak).
	timesA := []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now}
	scoreA := sliceBReadinessScore(mon, "candidate-A-secret", bindingA, token, now, timesA)
	// Candidate B: two windows including a previous-day peak, fewer total
	// windows than A. It must NOT be spliced with A's windows to satisfy peak.
	prevPeak := now.Add(-15 * time.Hour) // previous day 20:30 Asia/Shanghai
	scoreB := sliceBReadinessScore(mon, "candidate-B-secret", bindingB, token, now, []time.Time{prevPeak, now})
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{"candidate-A-secret": scoreA, "candidate-B-secret": scoreB}); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessPass {
		t.Fatalf("monitor samples present must pass monitor item: %+v", it)
	}
	it5 := sliceBReadinessItem(t, r, "best_candidate_windows")
	if it5.Status != readinessPass || it5.CurrentWindows != 3 || it5.RequiredWindows != 3 {
		t.Fatalf("best candidate should be candidate A with 3/3 windows: %+v", it5)
	}
	it6 := sliceBReadinessItem(t, r, "evening_peak")
	if it6.Status != readinessPending {
		t.Fatalf("same candidate A has no peak, so evening peak must be pending (no cross-candidate splice): %+v", it6)
	}
	raw, _ := json.Marshal(r)
	for _, forbidden := range []string{"candidate-A-secret", "candidate-B-secret", bindingA, bindingB} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("readiness leaked candidate identity/binding %q: %s", forbidden, raw)
		}
	}

	// Monitor-absent current round keeps historical windows visible but warns.
	scoreA.CurrentBusinessObserved = false
	scoreB.CurrentBusinessObserved = false
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{"candidate-A-secret": scoreA, "candidate-B-secret": scoreB}); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessWarn || !strings.Contains(it.Detail, "仅有历史") {
		t.Fatalf("historical-only monitor samples must warn: %+v", it)
	}
}

func TestSliceBReadinessBlackoutAndLegacyTimezoneHonesty(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	now := time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC) // 19:30 Asia/Shanghai
	svc.now = func() time.Time { return now }
	svc.autoNow = func() time.Time { return now }
	sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.ScheduleMode = "interval"
		p.ScheduleIntervalH = 6
		p.ScheduleAnchorHHMM = "02:30"
		p.Timezone = "Asia/Shanghai"
		p.BlackoutWindows = []string{"19:30-23:30"}
		p.EvidenceTier = quality.EvidenceTierMonitorStreaming
	})
	r := svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "publish_blackout"); it.Status != readinessWarn || !strings.Contains(it.Detail, "当前位于发布禁区") {
		t.Fatalf("blackout item wrong: %+v", it)
	}

	legacy := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.Timezone = ""
		p.EvidenceTier = ""
		p.BlackoutWindows = []string{}
	})
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "schedule_72h"); it.Status != readinessBlock {
		t.Fatalf("legacy unset timezone must block schedule item: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "publish_blackout"); it.Status != readinessBlock {
		t.Fatalf("legacy unset timezone must block blackout item: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evidence_tier"); it.Status != readinessWarn || !strings.Contains(it.Detail, "monitor_streaming") {
		t.Fatalf("legacy missing tier must stay monitor_streaming warning: %+v", it)
	}
	if reason := svc.autoPublishGate(legacy); reason != "timezone_unset_legacy" {
		t.Fatalf("legacy gate reason=%q", reason)
	}
}
