package studio

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/sevenhi/daepulse/internal/dae"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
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

type sliceBReadinessFixture struct {
	sm       *subscriptions.Manager
	dep      *sliceADeployer
	sourceID string
	order    []string
	uris     map[string]string
	bindings map[string]string
	pol      quality.Policy
	active   []string
}

// newSliceBReadinessFixture builds a realistic read-only environment: cached
// subscription nodes with unique identities, matching live config aliases, a
// pinned protected active member and source/candidate credential bindings.
func newSliceBReadinessFixture(t *testing.T, dir string, qm *quality.Manager, names []string, active []string, mutate func(*quality.Policy)) *sliceBReadinessFixture {
	t.Helper()
	sm, err := subscriptions.NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.SetConfigMode(subscriptions.ConfigModeExistingLayered); err != nil {
		t.Fatal(err)
	}
	uris := make([]string, len(names))
	uriByName := map[string]string{}
	for i, name := range names {
		uris[i] = fmt.Sprintf("anytls://test@192.0.2.%d:443#%s", 20+i, name)
		uriByName[name] = uris[i]
	}
	sourceID := ""
	if len(uris) > 0 {
		src, err := sm.Create(context.Background(), subscriptions.CreateRequest{
			Type: subscriptions.SourceTypeManual, RawURIs: strings.Join(uris, "\n"),
		})
		if err != nil {
			t.Fatal(err)
		}
		sourceID = src.ID
	}
	nodes, err := sm.CachedNodes()
	if err != nil {
		t.Fatal(err)
	}
	bindings := map[string]string{}
	for _, n := range nodes {
		bindings[n.Name] = qm.Store().Binding(quality.FeedNode{
			SourceID: n.SourceID, URI: n.OriginalURI, Proto: n.Proto,
			Server: n.Server, Port: n.Port, Raw: n.ClashMap,
		})
	}
	for _, name := range names {
		if bindings[name] == "" {
			t.Fatalf("fixture missing binding for %q (have %+v)", name, bindings)
		}
	}
	var b strings.Builder
	b.WriteString("node {\n    protected: 'anytls://x@192.0.2.250:443'\n")
	for i, name := range names {
		fmt.Fprintf(&b, "    %s: '%s'\n", name, uris[i])
	}
	b.WriteString("}\n")
	live := b.String()
	pol := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		if mutate != nil {
			mutate(p)
		}
		pinned := false
		for _, pn := range p.PinnedAINodes {
			if pn == "protected" {
				pinned = true
				break
			}
		}
		if !pinned {
			p.PinnedAINodes = append(p.PinnedAINodes, "protected")
		}
	})
	activeMembers := []quality.LiveMemberInfo{{Name: "protected"}}
	for _, name := range active {
		activeMembers = append(activeMembers, quality.LiveMemberInfo{Name: name})
	}
	qm.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
		return map[string][]quality.LiveMemberInfo{"ai_service": append([]quality.LiveMemberInfo(nil), activeMembers...)}
	})
	return &sliceBReadinessFixture{
		sm: sm, dep: newSliceADeployer(live), sourceID: sourceID, order: append([]string(nil), names...),
		uris: uriByName, bindings: bindings, pol: pol, active: append([]string(nil), active...),
	}
}

func (fx *sliceBReadinessFixture) rawURIs() string {
	out := make([]string, 0, len(fx.order))
	for _, name := range fx.order {
		out = append(out, fx.uris[name])
	}
	return strings.Join(out, "\n")
}

// replaceNodeURI updates the subscription node and live config with the same
// alias name but a new URI (for example changed credentials).
func (fx *sliceBReadinessFixture) replaceNodeURI(t *testing.T, name, uri string) {
	t.Helper()
	old := fx.uris[name]
	fx.uris[name] = uri
	joined := fx.rawURIs()
	if _, err := fx.sm.Update(context.Background(), fx.sourceID, subscriptions.UpdateRequest{RawURIs: &joined}); err != nil {
		t.Fatal(err)
	}
	fx.dep.mu.Lock()
	fx.dep.live = strings.Replace(fx.dep.live, "'"+old+"'", "'"+uri+"'", 1)
	fx.dep.mu.Unlock()
}

func (fx *sliceBReadinessFixture) service(t *testing.T, qm *quality.Manager, dir string, now time.Time) *Service {
	t.Helper()
	svc := NewService(config.StudioConfig{DeployMode: "local"}, fx.sm, qm, nil, dir)
	svc.SetDeployer(fx.dep)
	svc.now = func() time.Time { return now }
	svc.autoNow = func() time.Time { return now }
	svc.rememberReadiness(fx.dep.live, qm.LiveGroupMembers(), svc.trojanCertState(fx.dep.live), now)
	return svc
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
	if it := sliceBReadinessItem(t, r, "mode_auto_pause"); it.Status != readinessBlock || !strings.Contains(it.Detail, "manual_hold") || strings.Contains(it.Detail, "manual-hold") {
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
	fx := newSliceBReadinessFixture(t, dir, qm, []string{"candidate-A-secret", "candidate-B-secret"}, nil, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.ScheduleMode = "interval"
		p.ScheduleIntervalH = 6
		p.ScheduleAnchorHHMM = "02:30"
		p.Timezone = "Asia/Shanghai"
		p.BlackoutWindows = []string{}
		p.EvidenceTier = quality.EvidenceTierMonitorStreaming
	})
	mon := fx.pol
	svc = fx.service(t, qm, dir, now)
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessNoData {
		t.Fatalf("monitor tier without scores monitor item=%+v", it)
	}
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData || it.RequiredWindows != 3 {
		t.Fatalf("no scores best candidate item=%+v", it)
	}

	token := qm.Store().HistoryBinding()
	run := quality.QualityRun{ID: "readiness-run-1", Status: "succeeded", Trigger: "schedule"}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	bindingA := fx.bindings["candidate-A-secret"]
	bindingB := fx.bindings["candidate-B-secret"]
	// Candidate A: three consecutive non-peak windows (valid count, missing peak).
	timesA := []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now}
	scoreA := sliceBReadinessScore(mon, "candidate-A-secret", bindingA, token, now, timesA)
	scoreA.RunID = run.ID
	// Candidate B: two windows including a previous-day peak, fewer total
	// windows than A. It must NOT be spliced with A's windows to satisfy peak.
	prevPeak := now.Add(-15 * time.Hour) // previous day 20:30 Asia/Shanghai
	scoreB := sliceBReadinessScore(mon, "candidate-B-secret", bindingB, token, now, []time.Time{prevPeak, now})
	scoreB.RunID = run.ID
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

func TestSliceBReadinessRedactionAllowlist(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := qm.Store().Policy()
	pol.Enabled = true
	pol.PublishMode = "auto_safe"
	pol.ScheduleMode = "interval"
	pol.ScheduleIntervalH = 6
	pol.ScheduleAnchorHHMM = "02:30"
	pol.Timezone = "https://sentinel.invalid/secret?token=CREDENTIAL_SENTINEL"
	pol.EvidenceTier = "NODE_SENTINEL /etc/secret/path CREDENTIAL_SENTINEL"
	pol.EvidenceTierConfirmed = false
	if err := qm.Store().SavePolicy(pol); err != nil {
		t.Fatal(err)
	}
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	now := time.Date(2026, 12, 26, 3, 30, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	svc.autoNow = func() time.Time { return now }
	if err := svc.State().Update(func(st *StudioState) {
		st.AutoPaused = true
		st.AutoPauseReason = "https://sentinel.invalid/deploy?token=CREDENTIAL_SENTINEL NODE_SENTINEL /etc/secret/path"
	}); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.last = &CandidateReport{
		GeneratedAt: now.Format(time.RFC3339),
		CertMode:    "CERT_SENTINEL /var/lib/secret/cert",
		GroupDiffs:  []GroupDiff{{Group: "ai_service", Added: []string{"NODE_SENTINEL"}, Reason: "CREDENTIAL_SENTINEL /etc/secret/path"}},
	}
	svc.mu.Unlock()
	raw, err := json.Marshal(svc.AutoSafeReadiness())
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"sentinel.invalid", "CREDENTIAL_SENTINEL", "NODE_SENTINEL", "/etc/secret/path",
		"CERT_SENTINEL", "/var/lib/secret", "secret?token",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("readiness leaked raw/sentinel token %q: %s", forbidden, raw)
		}
	}
	var r AutoSafeReadiness
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.AutoPauseReason != "auto_paused" {
		t.Fatalf("AutoPauseReason must be allowlisted code, got %q", r.AutoPauseReason)
	}
	if r.EvidenceTier != "unknown" || r.RawEvidenceTier != "unknown" || r.Timezone != "invalid" {
		t.Fatalf("top-level safe enums wrong: tier=%q raw=%q tz=%q", r.EvidenceTier, r.RawEvidenceTier, r.Timezone)
	}
	if it := sliceBReadinessItem(t, r, "mode_auto_pause"); it.Status != readinessBlock || !strings.Contains(it.Detail, "auto_paused") {
		t.Fatalf("pause item must expose only safe code: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evidence_tier"); it.Status != readinessBlock || !strings.Contains(it.Detail, "未知证据等级") {
		t.Fatalf("unknown tier item wrong: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "schedule_72h"); it.Status != readinessBlock {
		t.Fatalf("invalid timezone schedule item wrong: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessUnknown {
		t.Fatalf("unknown tier monitor item must be unknown: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "subscriptions_candidates_l3"); it.Status != readinessUnknown || !strings.Contains(it.Detail, "不可识别") {
		t.Fatalf("unknown cert mode must not pass and must not echo raw: %+v", it)
	}
	for _, old := range []string{"manual-hold", "mystery_tier", "future_unknown_tier"} {
		if strings.Contains(string(raw), old) {
			t.Fatalf("readiness must not echo raw value %q: %s", old, raw)
		}
	}
}

func TestSliceBReadinessIndependentTimezoneAndTierErrors(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := qm.Store().Policy()
	pol.Enabled = true
	pol.PublishMode = "auto_safe"
	pol.ScheduleMode = "interval"
	pol.ScheduleIntervalH = 6
	pol.ScheduleAnchorHHMM = "02:30"
	pol.Timezone = "Invalid/Zone"
	pol.EvidenceTier = "mystery_tier"
	if err := qm.Store().SavePolicy(pol); err != nil {
		t.Fatal(err)
	}
	pol = qm.Store().Policy()
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	now := time.Date(2026, 12, 26, 3, 30, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	svc.autoNow = func() time.Time { return now }
	r := svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "evidence_tier"); it.Status != readinessBlock || !strings.Contains(it.Detail, "未知证据等级") {
		t.Fatalf("unknown tier must be reported independently: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "schedule_72h"); it.Status != readinessBlock || !strings.Contains(it.Detail, "时区") {
		t.Fatalf("invalid timezone must be reported independently: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessUnknown {
		t.Fatalf("unknown tier must never show monitor passing: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "publish_blackout"); it.Status != readinessBlock {
		t.Fatalf("invalid timezone must block blackout item: %+v", it)
	}
	reason := svc.autoPublishGate(pol)
	if !strings.Contains(reason, "timezone_invalid") || !strings.Contains(reason, "evidence_tier_unknown") {
		t.Fatalf("gate must report both independent errors, got %q", reason)
	}
}

func TestSliceBReadinessAccurateCandidateAndFreshnessSemantics(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) // 20:00 Asia/Shanghai
	fx := newSliceBReadinessFixture(t, dir, qm, []string{
		"active-one", "dead-three", "old-token-three", "active-no-windows",
		"active-expired-30m", "active-expired-72h", "active-fresh-three",
	}, nil, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.ScheduleMode = "interval"
		p.ScheduleIntervalH = 6
		p.ScheduleAnchorHHMM = "02:30"
		p.Timezone = "Asia/Shanghai"
		p.BlackoutWindows = []string{}
		p.EvidenceTier = quality.EvidenceTierMonitorStreaming
	})
	pol := fx.pol
	svc := fx.service(t, qm, dir, now)
	run := quality.QualityRun{ID: "run-ok", Status: "succeeded", Trigger: "schedule"}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	token := qm.Store().HistoryBinding()
	bindingActive := fx.bindings["active-one"]
	bindingDead := fx.bindings["dead-three"]
	bindingOtherToken := fx.bindings["old-token-three"]

	// 1. Active-only: dead candidate has 3 windows, active candidate has 1. The
	// selection must ignore dead and old-token scores.
	active1 := sliceBReadinessScore(pol, "active-one", bindingActive, token, now, []time.Time{now})
	active1.RunID = run.ID
	dead3 := sliceBReadinessScore(pol, "dead-three", bindingDead, token, now, []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now})
	dead3.RunID = run.ID
	dead3.Alive = false
	oldToken3 := sliceBReadinessScore(pol, "old-token-three", bindingOtherToken, "old-session-token", now, []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now})
	oldToken3.RunID = run.ID
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{
		active1.Name: active1, dead3.Name: dead3, oldToken3.Name: oldToken3,
	}); err != nil {
		t.Fatal(err)
	}
	r := svc.AutoSafeReadiness()
	it5 := sliceBReadinessItem(t, r, "best_candidate_windows")
	if it5.Status != readinessPending || it5.CurrentWindows != 1 {
		t.Fatalf("active-only candidate selection wrong (dead/old must not count): %+v", it5)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessPass {
		t.Fatalf("active fresh monitor sample should pass: %+v", it)
	}

	// 2. Scored candidate with no windows -> no_data, never pending.
	noWindows := sliceBReadinessScore(pol, "active-no-windows", fx.bindings["active-no-windows"], token, now, nil)
	noWindows.RunID = run.ID
	noWindows.Business = nil
	noWindows.RefreshEvidenceWithPolicy(now, pol)
	if noWindows.Evidence["ai_service"].Windows != 0 {
		t.Fatalf("no-window fixture wrong: %+v", noWindows.Evidence["ai_service"])
	}
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{noWindows.Name: noWindows}); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData || it.CurrentWindows != 0 {
		t.Fatalf("scored-but-no-windows must be no_data, not pending: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessNoData {
		t.Fatalf("no-window evening peak must be no_data: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessNoData {
		t.Fatalf("no-window monitor status must be no_data: %+v", it)
	}

	// 3. Expired >30m but within 72h: not current, historical warn only.
	expired30 := sliceBReadinessScore(pol, "active-expired-30m", fx.bindings["active-expired-30m"], token, now, []time.Time{now.Add(-3 * time.Hour), now.Add(-2 * time.Hour), now.Add(-45 * time.Minute)})
	expired30.RunID = run.ID
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{expired30.Name: expired30}); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData {
		t.Fatalf("expired >30m must not count as current windows: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessWarn || it.Status == readinessPass {
		t.Fatalf("expired >30m monitor must be historical warn, not pass: %+v", it)
	}

	// 4. Expired >72h: no history, no_data and never monitor pass.
	expired72 := sliceBReadinessScore(pol, "active-expired-72h", fx.bindings["active-expired-72h"], token, now, []time.Time{now.Add(-75 * time.Hour), now.Add(-74 * time.Hour), now.Add(-73 * time.Hour)})
	expired72.RunID = run.ID
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{expired72.Name: expired72}); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData {
		t.Fatalf("expired >72h must be no_data: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessNoData || it.Status == readinessPass {
		t.Fatalf("72h-old history must not show monitor pass: %+v", it)
	}

	// 5. Fresh 3 peak windows from the current succeeded run: pass items 5/6/8
	// with the same selected candidate.
	fresh3 := sliceBReadinessScore(pol, "active-fresh-three", fx.bindings["active-fresh-three"], token, now, []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now})
	fresh3.RunID = run.ID
	if !fresh3.Evidence["ai_service"].Ready || !fresh3.Evidence["ai_service"].Peak || fresh3.Evidence["ai_service"].Windows != 3 {
		t.Fatalf("fresh3 fixture wrong: %+v", fresh3.Evidence["ai_service"])
	}
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{fresh3.Name: fresh3}); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessPass || it.CurrentWindows != 3 {
		t.Fatalf("fresh 3 windows should pass item5: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessPass {
		t.Fatalf("fresh 3 peak windows should pass item6: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessPass {
		t.Fatalf("fresh current monitor sample should pass: %+v", it)
	}

	// 6. Failed latest run invalidates current candidate eligibility and monitor
	// current status even though old scores remain.
	failedRun := quality.QualityRun{ID: "run-failed", Status: "failed", Trigger: "schedule"}
	if err := qm.Store().SaveRun(failedRun, 5); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData || it.CurrentWindows != 0 {
		t.Fatalf("failed run must yield no_data for candidate windows: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessNoData {
		t.Fatalf("failed run must yield no_data for evening peak: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status == readinessPass || it.Status != readinessWarn {
		t.Fatalf("failed current run must not show monitor pass: %+v", it)
	}

	// 7. Missing L3 cert evidence must not pass even with non-empty GroupDiffs.
	qm.Store().SaveRun(run, 5)
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{fresh3.Name: fresh3}); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.last = &CandidateReport{
		GeneratedAt: now.Format(time.RFC3339),
		CertMode:    "",
		GroupDiffs:  []GroupDiff{{Group: "ai_service", Added: []string{"NODE_SENTINEL"}, Reason: "diff"}},
	}
	svc.mu.Unlock()
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "subscriptions_candidates_l3"); it.Status == readinessPass || (it.Status != readinessNoData && it.Status != readinessUnknown) {
		t.Fatalf("missing L3 cert evidence must be no_data/unknown, not pass: %+v", it)
	}
}

func TestSliceBReadinessRestartInvalidatesPersistedHistory(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	fx := newSliceBReadinessFixture(t, dir, qm, []string{"active-before-restart"}, nil, func(p *quality.Policy) {
		p.PublishMode = "auto_safe"
		p.ScheduleMode = "interval"
		p.ScheduleIntervalH = 6
		p.ScheduleAnchorHHMM = "02:30"
		p.Timezone = "Asia/Shanghai"
		p.BlackoutWindows = []string{}
		p.EvidenceTier = quality.EvidenceTierMonitorStreaming
	})
	pol := fx.pol
	run := quality.QualityRun{ID: "run-restart", Status: "succeeded", Trigger: "schedule"}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	binding := fx.bindings["active-before-restart"]
	token := qm.Store().HistoryBinding()
	score := sliceBReadinessScore(pol, "active-before-restart", binding, token, now, []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now})
	score.RunID = run.ID
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{score.Name: score}); err != nil {
		t.Fatal(err)
	}
	svc1 := fx.service(t, qm, dir, now)
	if it := sliceBReadinessItem(t, svc1.AutoSafeReadiness(), "best_candidate_windows"); it.Status != readinessPass {
		t.Fatalf("pre-restart fixture should pass: %+v", it)
	}

	qm2, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	qm2.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
		return map[string][]quality.LiveMemberInfo{"ai_service": {{Name: "protected"}}}
	})
	svc2 := fx.service(t, qm2, dir, now)
	r := svc2.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData {
		t.Fatalf("restart persisted history must not be eligible: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessNoData {
		t.Fatalf("restart evening peak must be no_data: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status == readinessPass || it.Status != readinessNoData {
		t.Fatalf("restart monitor must not pass from persisted windows: %+v", it)
	}
}

func sliceBReadinessMonitorPolicy(p *quality.Policy) {
	p.PublishMode = "auto_safe"
	p.ScheduleMode = "interval"
	p.ScheduleIntervalH = 6
	p.ScheduleAnchorHHMM = "02:30"
	p.Timezone = "Asia/Shanghai"
	p.BlackoutWindows = []string{}
	p.EvidenceTier = quality.EvidenceTierMonitorStreaming
}

func TestSliceBReadinessActiveMembersAreNotCandidatesAndPeakBelongsToCandidate(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 15, 35, 0, 0, time.UTC) // 23:35 local, just after peak
	fx := newSliceBReadinessFixture(t, dir, qm, []string{"active-three", "candidate-one"}, []string{"active-three"}, sliceBReadinessMonitorPolicy)
	svc := fx.service(t, qm, dir, now)
	run := quality.QualityRun{ID: "run-active-membership", Status: "succeeded", Trigger: "schedule"}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	token := qm.Store().HistoryBinding()
	active3 := sliceBReadinessScore(fx.pol, "active-three", fx.bindings["active-three"], token, now,
		[]time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now})
	active3.RunID = run.ID
	if !active3.Evidence["ai_service"].Ready || active3.Evidence["ai_service"].Windows != 3 {
		t.Fatalf("active-only fixture wrong: %+v", active3.Evidence["ai_service"])
	}
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{active3.Name: active3}); err != nil {
		t.Fatal(err)
	}
	// Even a fully ready active group member must not be treated as a candidate.
	r := svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData || it.CurrentWindows != 0 {
		t.Fatalf("active member must not count as candidate: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessNoData {
		t.Fatalf("active member must not supply peak evidence: %+v", it)
	}

	// Add a real candidate with a single non-peak window. Progress and peak must
	// come from that candidate alone (1/3), never from the active member's 3 peak windows.
	candidate1 := sliceBReadinessScore(fx.pol, "candidate-one", fx.bindings["candidate-one"], token, now, []time.Time{now})
	candidate1.RunID = run.ID
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{
		active3.Name: active3, candidate1.Name: candidate1,
	}); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	it5 := sliceBReadinessItem(t, r, "best_candidate_windows")
	if it5.Status != readinessPending || it5.CurrentWindows != 1 || it5.RequiredWindows != 3 {
		t.Fatalf("candidate progress must be 1/3 from real candidate only, not active member 3/3: %+v", it5)
	}
	it6 := sliceBReadinessItem(t, r, "evening_peak")
	if it6.Status != readinessPending || !strings.Contains(it6.Detail, "尚未包含") {
		t.Fatalf("candidate peak must take only the real candidate's single window, not active member peak history: %+v", it6)
	}
	qm.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
		return map[string][]quality.LiveMemberInfo{"proxy": {}}
	})
	svc.rememberReadiness(fx.dep.live, qm.LiveGroupMembers(), svc.trojanCertState(fx.dep.live), now)
	if it := sliceBReadinessItem(t, svc.AutoSafeReadiness(), "best_candidate_windows"); it.Status != readinessNoData || it.CurrentWindows != 0 {
		t.Fatalf("missing AI membership must not admit candidates: %+v", it)
	}
}

func TestSliceBReadinessSameNameChangedCredentialAndDeletedSourceExcluded(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) // 20:00 Asia/Shanghai peak
	fx := newSliceBReadinessFixture(t, dir, qm, []string{"same-name"}, nil, sliceBReadinessMonitorPolicy)
	svc := fx.service(t, qm, dir, now)
	run := quality.QualityRun{ID: "run-changed-credential", Status: "succeeded", Trigger: "schedule"}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	token := qm.Store().HistoryBinding()
	times := []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now}
	score := sliceBReadinessScore(fx.pol, "same-name", fx.bindings["same-name"], token, now, times)
	score.RunID = run.ID
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{score.Name: score}); err != nil {
		t.Fatal(err)
	}
	if it := sliceBReadinessItem(t, svc.AutoSafeReadiness(), "best_candidate_windows"); it.Status != readinessPass || it.CurrentWindows != 3 {
		t.Fatalf("baseline candidate fixture should pass 3/3: %+v", it)
	}

	// Same alias name, same endpoint, rotated credential. The old score binding
	// cannot prove the new credential/source identity.
	newURI := "anytls://rotated@192.0.2.20:443#same-name"
	fx.replaceNodeURI(t, "same-name", newURI)
	r := svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessUnknown || it.CurrentWindows != 0 {
		t.Fatalf("same-name changed credential must not reuse old candidate score: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessUnknown {
		t.Fatalf("same-name changed credential must not reuse peak evidence: %+v", it)
	}

	// Delete the source that owned the candidate identity entirely.
	if err := fx.sm.Delete(fx.sourceID); err != nil {
		t.Fatal(err)
	}
	r = svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessUnknown || it.CurrentWindows != 0 {
		t.Fatalf("deleted source must not keep old candidate eligible: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessUnknown {
		t.Fatalf("deleted source must not keep peak evidence: %+v", it)
	}
}

func TestSliceBReadinessExpiredStrictCachedReportIsNotProof(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	fx := newSliceBReadinessFixture(t, dir, qm, []string{"report-candidate"}, nil, sliceBReadinessMonitorPolicy)
	svc := fx.service(t, qm, dir, now)
	svc.mu.Lock()
	svc.last = &CandidateReport{
		GeneratedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
		CertMode:    TrojanCertModeStrict,
		GroupDiffs:  []GroupDiff{{Group: "ai_service", Reason: "cached"}},
	}
	svc.mu.Unlock()
	r := svc.AutoSafeReadiness()
	it := sliceBReadinessItem(t, r, "subscriptions_candidates_l3")
	if it.Status == readinessPass || (it.Status != readinessUnknown && it.Status != readinessNoData) {
		t.Fatalf("expired strict cached report must not pass L3: %+v", it)
	}
	if !strings.Contains(it.Detail, "过期") {
		t.Fatalf("expired cached report should be reported as expired: %+v", it)
	}
	// Even a fresh cached summary alone is not verifiable in-process L3 proof.
	svc.mu.Lock()
	svc.last.GeneratedAt = now.Format(time.RFC3339)
	svc.mu.Unlock()
	r = svc.AutoSafeReadiness()
	it = sliceBReadinessItem(t, r, "subscriptions_candidates_l3")
	if it.Status == readinessPass || (it.Status != readinessUnknown && it.Status != readinessNoData) {
		t.Fatalf("cached cert summary alone must not pass L3: %+v", it)
	}
	if !strings.Contains(it.Detail, "可验证的实时 L3 证书证明") {
		t.Fatalf("cached-only L3 detail wrong: %+v", it)
	}
}

func TestSliceBReadinessUnknownTierNeverComputesMonitorProgress(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	fx := newSliceBReadinessFixture(t, dir, qm, []string{"tier-candidate"}, nil, sliceBReadinessMonitorPolicy)
	svc := fx.service(t, qm, dir, now)
	run := quality.QualityRun{ID: "run-unknown-tier", Status: "succeeded", Trigger: "schedule"}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	token := qm.Store().HistoryBinding()
	times := []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now}
	score := sliceBReadinessScore(fx.pol, "tier-candidate", fx.bindings["tier-candidate"], token, now, times)
	score.RunID = run.ID
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{score.Name: score}); err != nil {
		t.Fatal(err)
	}
	if it := sliceBReadinessItem(t, svc.AutoSafeReadiness(), "best_candidate_windows"); it.Status != readinessPass || it.CurrentWindows != 3 {
		t.Fatalf("monitor baseline fixture should pass 3/3: %+v", it)
	}
	pol := qm.Store().Policy()
	pol.EvidenceTier = "mystery_tier"
	if err := qm.Store().SavePolicy(pol); err != nil {
		t.Fatal(err)
	}
	r := svc.AutoSafeReadiness()
	if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.Status != readinessNoData || it.CurrentWindows != 0 || it.RequiredWindows != 3 {
		t.Fatalf("unknown tier must not compute candidate/monitor progress: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessNoData {
		t.Fatalf("unknown tier must not compute evening peak progress: %+v", it)
	}
	if it := sliceBReadinessItem(t, r, "monitor_status"); it.Status != readinessUnknown {
		t.Fatalf("unknown tier monitor status must be unknown: %+v", it)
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

func TestReadinessViewerSnapshotIsolationAndEligibility(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `[{"id":"guard","name":"changed"}]`)
	}))
	defer server.Close()
	client := dae.NewClient(server.URL, "", "", 1, 60)
	before := client.ResolveMemberName("guard")
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, client)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 15, 35, 0, 0, time.UTC)
	fx := newSliceBReadinessFixture(t, dir, qm, []string{"active", "bad", "good", "retained"}, []string{"active", "retained"}, func(p *quality.Policy) { sliceBReadinessMonitorPolicy(p); p.ExcludedAICountries = []string{"ZZ"} })
	svc := fx.service(t, qm, dir, now)
	qm.SetLiveGroupProvider(nil)
	run := quality.QualityRun{ID: "viewer", Status: "succeeded"}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	token := qm.Store().HistoryBinding()
	score := func(name string, times ...time.Time) quality.NodeScore {
		sc := sliceBReadinessScore(fx.pol, name, fx.bindings[name], token, now, times)
		sc.RunID = run.ID
		return sc
	}
	active := score("active", now.Add(-2*time.Hour), now.Add(-time.Hour), now)
	retained := score("retained", now.Add(-2*time.Hour), now.Add(-time.Hour), now)
	retained.ASN = "AS2"
	retained.GroupScores["ai_service"] = 99
	good := score("good", now)
	for _, reason := range []string{"exit", "country", "score", "failed", "unconfirmed", "asn"} {
		t.Run(reason, func(t *testing.T) {
			bad := score("bad", now.Add(-2*time.Hour), now.Add(-time.Hour), now)
			switch reason {
			case "exit":
				bad.ExitHash = active.ExitHash
			case "country":
				bad.CountryCF = "ZZ"
				bad.CountryIPInfo = "ZZ"
			case "score":
				bad.GroupScores["ai_service"] = 0
			case "asn":
				bad.ASN = retained.ASN
			case "failed", "unconfirmed":
				if reason == "failed" {
					bad.ApplyAIRecheck(&quality.NodeObservation{Name: bad.Name})
				} else {
					bad.ApplyAIRecheck(nil)
				}
				bad.RefreshEvidenceWithPolicy(now, fx.pol)
				a := bad.Evidence["ai_service"]
				if bad.AIRepeat != reason || bad.AIStreak != 0 || a.Ready || !a.Peak || a.Windows != 3 {
					t.Fatal("invalid recheck fixture", a)
				}
			}
			if bad.AIRepeat == "passed" && !bad.Evidence["ai_service"].Ready {
				t.Fatal("fixture must be ready")
			}
			if err := qm.Store().SaveScores(map[string]quality.NodeScore{"active": active, "retained": retained, "bad": bad, "good": good}); err != nil {
				t.Fatal(err)
			}
			r := svc.AutoSafeReadiness()
			if it := sliceBReadinessItem(t, r, "best_candidate_windows"); it.CurrentWindows != 1 || it.RequiredWindows != 3 {
				t.Fatal(it)
			}
			if it := sliceBReadinessItem(t, r, "evening_peak"); it.Status != readinessPending || !strings.Contains(it.Detail, "尚未包含") {
				t.Fatal(it)
			}
		})
	}
	if calls.Load() != 0 || client.ResolveMemberName("guard") != before || fx.dep.reads != 0 || qm.Store().HistoryBinding() != token || qm.Store().ScoresMap()["good"].Binding != good.Binding {
		t.Fatal("viewer refreshed or mutated evidence")
	}
	captured, resume := make(chan struct{}), make(chan struct{})
	svc.autoNow = func() time.Time { close(captured); <-resume; return now }
	done := make(chan AutoSafeReadiness, 1)
	go func() { done <- svc.AutoSafeReadiness() }()
	<-captured
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	if _, err := qm.Store().UpdatePolicy(func(p *quality.Policy) error { p.EvidenceTier = quality.EvidenceTierBuiltinReachability; return nil }); err != nil {
		t.Fatal(err)
	}
	fx.replaceNodeURI(t, "good", "anytls://changed@192.0.2.9:443#good")
	close(resume)
	old := <-done
	if old.EvidenceTier != quality.EvidenceTierMonitorStreaming || sliceBReadinessItem(t, old, "best_candidate_windows").CurrentWindows != 1 {
		t.Fatal("mixed snapshots")
	}
	svc.autoNow = func() time.Time { return now }
	if it := sliceBReadinessItem(t, svc.AutoSafeReadiness(), "best_candidate_windows"); it.Status != readinessUnknown {
		t.Fatal(it)
	}
}

func TestReadinessSnapshotExpiryAndRecovery(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	fx := newSliceBReadinessFixture(t, dir, qm, []string{"one"}, nil, sliceBReadinessMonitorPolicy)
	svc := fx.service(t, qm, dir, now)
	run := quality.QualityRun{ID: "fresh", Status: "succeeded"}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	sc := sliceBReadinessScore(fx.pol, "one", fx.bindings["one"], qm.Store().HistoryBinding(), now, []time.Time{now})
	sc.RunID = run.ID
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{"one": sc}); err != nil {
		t.Fatal(err)
	}
	check := func(reason string) {
		t.Helper()
		r := svc.AutoSafeReadiness()
		for _, id := range []string{"subscriptions_candidates_l3", "best_candidate_windows", "evening_peak", "monitor_status"} {
			if it := sliceBReadinessItem(t, r, id); it.Status != readinessUnknown || !strings.Contains(it.Detail, reason) {
				t.Fatal(it)
			}
		}
	}
	svc.autoNow = func() time.Time { return now.Add(61 * time.Second) }
	check("过期")
	svc.InvalidateCache()
	check("尚无")
	svc.rememberReadiness(fx.dep.live, qm.LiveGroupMembers(), svc.trojanCertState(fx.dep.live), svc.autoNow())
	if it := sliceBReadinessItem(t, svc.AutoSafeReadiness(), "best_candidate_windows"); it.CurrentWindows != 1 || it.Status != readinessPending {
		t.Fatal(it)
	}
}
