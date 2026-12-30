package studio

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

type sliceADeployer struct {
	mu        sync.Mutex
	live      string
	sha       string
	state     string
	reads     int
	publishes int
	rollbacks int
	payloads  []DeployPayload
}

func newSliceADeployer(live string) *sliceADeployer {
	return &sliceADeployer{live: live, sha: "slicea-live-sha-1", state: "SYNCED"}
}

func (d *sliceADeployer) Inspect(context.Context) RollbackInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.state
	if st == "" {
		st = "SYNCED"
	}
	return RollbackInfo{Mode: "local", State: st, DeployEnabled: true, LiveSHA: d.sha}
}

func (d *sliceADeployer) ReadLiveConfig(context.Context) (string, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reads++
	return d.live, d.sha, nil
}

func (d *sliceADeployer) VerifyConnectivity(context.Context) ([]StepResult, bool) {
	return []StepResult{{Name: "synthetic", Status: "ok"}}, true
}

func (d *sliceADeployer) Publish(_ context.Context, payload DeployPayload) (PublishResult, error) {
	if payload.PreCommitCheck != nil {
		if reason := payload.PreCommitCheck(); reason != "" {
			return PublishResult{Mode: "local", ConfigMode: payload.ConfigMode, Trigger: payload.Trigger, Message: reason, DeferredReason: reason, At: time.Now().Format(time.RFC3339)}, nil
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.publishes++
	d.payloads = append(d.payloads, payload)
	return PublishResult{OK: true, Mode: "local", Trigger: payload.Trigger, NewLiveSHA: "slicea-new-sha", At: time.Now().Format(time.RFC3339)}, nil
}

func (d *sliceADeployer) Rollback(context.Context) (PublishResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rollbacks++
	return PublishResult{OK: true, Mode: "local"}, nil
}

func (d *sliceADeployer) counts() (reads, publishes, rollbacks int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads, d.publishes, d.rollbacks
}

func sliceASavePolicy(t *testing.T, qm *quality.Manager, mutate func(*quality.Policy)) quality.Policy {
	t.Helper()
	pol := qm.Store().Policy()
	pol.Enabled = true
	pol.PublishMode = "auto_safe"
	pol.Timezone = "Asia/Shanghai"
	pol.EvidenceTier = quality.EvidenceTierMonitorStreaming
	if mutate != nil {
		mutate(&pol)
	}
	if err := qm.Store().SavePolicy(pol); err != nil {
		t.Fatal(err)
	}
	return qm.Store().Policy()
}

func sliceAWindows(pol quality.Policy, binding string, at time.Time) []quality.BusinessWindow {
	tier, definition, tag := quality.BusinessProvenance(pol, binding)
	rules := quality.ProbeRulesForTier(tier)
	var out []quality.BusinessWindow
	for _, ts := range []time.Time{at.Add(-2 * time.Hour), at.Add(-time.Hour), at} {
		out = append(out, quality.BusinessWindow{
			At: ts.Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900,
			Schema: quality.BusinessWindowSchema, EvidenceTier: tier, ProbeRules: rules,
			WindowDefinition: definition, BindingTag: tag,
		})
	}
	return out
}

func sliceAScore(pol quality.Policy, name, binding, token string, at time.Time, score float64) quality.NodeScore {
	tier, _ := quality.ResolveEvidenceTier(pol)
	return quality.NodeScore{
		Name: name, Proto: "anytls", Binding: binding, HistoryBinding: token, EvidenceTier: tier,
		CurrentBusinessObserved: true, LastCheckedAt: at.Format(time.RFC3339), Alive: true,
		CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", ExitHash: name,
		AIReady: true, StreamReady: true, AIStreak: 3, AIRepeat: "passed",
		GroupScores: map[string]float64{"ai_service": score},
		Business:    quality.BusinessHistory{"ai_service": sliceAWindows(pol, binding, at)},
	}
}

func TestSliceABlackoutBlocksAutoPublishEntryAndRollbackAllowed(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sliceASavePolicy(t, qm, nil)
	dep := newSliceADeployer("")
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	svc.SetDeployer(dep)
	inside := time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC) // 19:30 Asia/Shanghai inclusive
	svc.now = func() time.Time { return inside }
	ok, reason := svc.MaybeAutoPublish(context.Background(), quality.QualityRun{ID: "run-blackout", Status: "succeeded", Trigger: "schedule"})
	if ok || reason != "in_blackout_window" {
		t.Fatalf("auto publish inside blackout must be deferred: ok=%v reason=%q", ok, reason)
	}
	st := svc.State().Get()
	if st.PublishDeferredReason != "in_blackout_window" || st.AutoPaused {
		t.Fatalf("blackout refusal must record deferred reason without pausing: %+v", st)
	}
	if reads, publishes, rollbacks := dep.counts(); reads != 0 || publishes != 0 || rollbacks != 0 {
		t.Fatalf("entry blackout gate must make zero deployer calls: reads=%d publishes=%d rollbacks=%d", reads, publishes, rollbacks)
	}
	if res, err := svc.Rollback(context.Background()); err != nil || !res.OK {
		t.Fatalf("rollback must never be blocked by blackout: res=%+v err=%v", res, err)
	}
	if _, publishes, rollbacks := dep.counts(); publishes != 0 || rollbacks != 1 {
		t.Fatalf("rollback should call deployer rollback exactly once: publishes=%d rollbacks=%d", publishes, rollbacks)
	}
	if svc.State().Get().AutoPaused {
		t.Fatal("blackout rollback/refusal must not set AutoPaused")
	}
}

func TestSliceACollectionAllowedInBlackout(t *testing.T) {
	pol := quality.DefaultPolicy(config.QualityConfig{Enabled: true})
	loc := quality.ResolvePolicyLocation(pol)
	now := time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC) // 19:30 Asia/Shanghai
	next, ok := quality.NextScheduledRun(pol, now)
	if !ok {
		t.Fatal("blackout must not suppress scheduled read-only collection")
	}
	nextLocal := next.In(loc.Location)
	if nextLocal.Format("15:04") != "20:30" {
		t.Fatalf("expected in-blackout collection at 20:30, got %s", nextLocal.Format("15:04"))
	}
	if !quality.InBlackoutWindow(nextLocal, pol.BlackoutWindows) {
		t.Fatal("scheduled collection next run should be inside blackout")
	}
	// A peak blackout sample is accepted as collection evidence.
	score := sliceAScore(pol, "candidate", strings.Repeat("a", 64), "tok", nextLocal, 95)
	score.Business = quality.BusinessHistory{"ai_service": sliceAWindows(pol, score.Binding, nextLocal)}
	score.RefreshEvidenceWithPolicy(nextLocal, pol)
	if !score.BusinessReady || !score.Evidence["ai_service"].Peak {
		t.Fatalf("in-blackout peak collection evidence must be accepted: %+v", score.Evidence["ai_service"])
	}
}

func sliceAAutoEnv(t *testing.T, mutate func(*quality.Policy)) (svc *Service, dep *sliceADeployer, qm *quality.Manager, run quality.QualityRun, now time.Time) {
	t.Helper()
	dir := t.TempDir()
	sm, err := subscriptions.NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := sm.SetConfigMode(subscriptions.ConfigModeExistingLayered); err != nil {
		t.Fatal(err)
	}
	uris := []string{
		"anytls://test@192.0.2.1:443#incumbent",
		"anytls://test@192.0.2.2:443#keep",
		"anytls://test@192.0.2.3:443#better",
	}
	if _, err := sm.Create(context.Background(), subscriptions.CreateRequest{Type: subscriptions.SourceTypeManual, RawURIs: strings.Join(uris, "\n")}); err != nil {
		t.Fatal(err)
	}
	nodes, err := sm.CachedNodes()
	if err != nil || len(nodes) != len(uris) {
		t.Fatalf("synthetic subscriptions parse failed: n=%d err=%v", len(nodes), err)
	}
	live := `dns {
    upstream {
        googledns: 'tcp+udp://8.8.8.8:53'
    }
    routing {
        request {
            qname(geosite:category-ads-all) -> reject
        }
    }
}
node {
    protected: 'anytls://x@192.0.2.50:443'
    incumbent: '` + uris[0] + `'
    keep: '` + uris[1] + `'
    better: '` + uris[2] + `'
}
group {
    ai_service {
        filter: name('protected') [add_latency: -1000ms]
        filter: name('incumbent', 'keep')
        policy: min_moving_avg
    }
}
routing {
    dscp(4) -> must_direct
    pname(tailscaled) && l4proto(udp) -> must_direct
    dip(geoip: private) && !dport(53) -> must_direct
    dip(geoip: cn) && !dport(53) -> must_direct
    domain(geosite: google) -> ai_service
    fallback: ai_service
}
`
	qm, err = quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PinnedAINodes = []string{"protected"}
		if mutate != nil {
			mutate(p)
		}
	})
	qm.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
		return map[string][]quality.LiveMemberInfo{"ai_service": {{Name: "protected"}, {Name: "incumbent"}, {Name: "keep"}}}
	})
	now = time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC) // 00:00 Asia/Shanghai, outside blackout
	run = quality.QualityRun{ID: "slicea-run-1", Status: "succeeded", Trigger: "schedule"}
	aliases := []string{"incumbent", "keep", "better"}
	values := []float64{69, 85, 94}
	scores := map[string]quality.NodeScore{}
	for i, n := range nodes {
		binding := qm.Store().Binding(quality.FeedNode{SourceID: n.SourceID, URI: n.OriginalURI, Proto: n.Proto, Server: n.Server, Port: n.Port, Raw: n.ClashMap})
		if binding == "" {
			t.Fatalf("empty binding for synthetic node %d", i)
		}
		score := sliceAScore(pol, n.Name, binding, qm.Store().HistoryBinding(), now, values[i])
		score.RunID = run.ID
		score.ExitHash = aliases[i]
		score.ASN = aliases[i]
		score.RefreshEvidenceWithPolicy(now, pol)
		if !score.BusinessReady {
			t.Fatalf("fixture score %s not ready: %+v", aliases[i], score.Evidence["ai_service"])
		}
		scores[n.Name] = score
	}
	if err := qm.Store().SaveScores(scores); err != nil {
		t.Fatal(err)
	}
	if err := qm.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	dep = newSliceADeployer(live)
	svc = NewService(config.StudioConfig{DeployMode: "local"}, sm, qm, nil, dir)
	svc.SetDeployer(dep)
	svc.now = func() time.Time { return now }
	return svc, dep, qm, run, now
}

func TestSliceAQueuedPublishCrossingBlackoutBlockedBeforeCommit(t *testing.T) {
	svc, dep, _, run, now := sliceAAutoEnv(t, nil)
	ctx := context.Background()
	rep := svc.Rebuild(ctx)
	if !rep.DeployReady || !rep.HasChanges || len(rep.Recommendations) != 1 || rep.PublishMode != "auto_safe" {
		t.Fatalf("fixture must produce a ready auto_safe recommendation: deploy=%v changes=%v recs=%+v msg=%q", rep.DeployReady, rep.HasChanges, rep.Recommendations, rep.DeployBlockMsg)
	}
	outside := now
	inside := time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC) // 19:30 Asia/Shanghai
	gateCalls := 0
	svc.autoNow = func() time.Time {
		gateCalls++
		if gateCalls == 1 {
			return outside
		}
		return inside
	}
	ok, reason := svc.MaybeAutoPublish(ctx, run)
	if ok || reason != "in_blackout_window" {
		t.Fatalf("queued publish crossing into blackout must be deferred at final gate: ok=%v reason=%q", ok, reason)
	}
	if _, publishes, _ := dep.counts(); publishes != 0 {
		t.Fatalf("crossing publish must not call deployer Publish: %d", publishes)
	}
	st := svc.State().Get()
	if st.PublishDeferredReason != "in_blackout_window" || st.AutoPaused {
		t.Fatalf("pre-commit deferral must not set AutoPaused: %+v", st)
	}

	// Same ready revision with a non-blackout clock commits exactly once and clears the deferral marker.
	svc.autoNow = func() time.Time { return outside }
	ok, reason = svc.MaybeAutoPublish(ctx, run)
	if !ok {
		t.Fatalf("non-blackout ready auto_safe publish should succeed: reason=%q", reason)
	}
	if _, publishes, _ := dep.counts(); publishes != 1 {
		t.Fatalf("expected one committed publish, got %d", publishes)
	}
	st = svc.State().Get()
	if st.AutoPaused || st.PublishDeferredReason != "" || st.LastAutoPublishAt == "" {
		t.Fatalf("successful publish must clear deferred state and record LastAutoPublishAt: %+v", st)
	}
}

func TestSliceATimezoneInvalidLegacyAndTierBlockAutoPublishWithWarnings(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dep := newSliceADeployer("")
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	svc.SetDeployer(dep)
	outside := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return outside }
	svc.autoNow = func() time.Time { return outside }

	invalid := sliceASavePolicy(t, qm, func(p *quality.Policy) { p.Timezone = "Invalid/Zone" })
	if w := qm.PublicPolicy().Warnings; len(w) == 0 || !strings.Contains(strings.Join(w, " "), "Invalid/Zone") {
		t.Fatalf("invalid timezone warning must be visible in public policy: %v", w)
	}
	if reason := svc.autoPublishGate(invalid); reason != "timezone_invalid" {
		t.Fatalf("invalid timezone gate reason=%q", reason)
	}
	if ok, reason := svc.MaybeAutoPublish(context.Background(), quality.QualityRun{}); ok || reason != "timezone_invalid" {
		t.Fatalf("invalid timezone must block auto publish: ok=%v reason=%q", ok, reason)
	}
	st := svc.State().Get()
	if st.PublishDeferredReason != "timezone_invalid" || st.AutoPaused {
		t.Fatalf("invalid timezone refusal state wrong: %+v", st)
	}

	legacy := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.Timezone = ""
		p.EvidenceTier = ""
		p.ScheduleMode = "weekly"
		p.ScheduleWeekdays = []int{6}
		p.ScheduleTimeHHMM = "03:00"
		p.ScheduleAnchorHHMM = ""
	})
	w := strings.Join(qm.PublicPolicy().Warnings, " ")
	if !strings.Contains(w, "timezone is unset") || !strings.Contains(w, "evidence_tier is unset") {
		t.Fatalf("legacy policy warnings must mention timezone and evidence_tier: %s", w)
	}
	if reason := svc.autoPublishGate(legacy); reason != "timezone_unset_legacy" {
		t.Fatalf("legacy timezone gate reason=%q", reason)
	}
	if ok, reason := svc.MaybeAutoPublish(context.Background(), quality.QualityRun{}); ok || reason != "timezone_unset_legacy" {
		t.Fatalf("legacy missing timezone must block auto publish fail-closed: ok=%v reason=%q", ok, reason)
	}
	if st = svc.State().Get(); st.PublishDeferredReason != "timezone_unset_legacy" || st.AutoPaused {
		t.Fatalf("legacy refusal state wrong: %+v", st)
	}

	builtin := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.EvidenceTier = quality.EvidenceTierBuiltinReachability
	})
	if reason := svc.autoPublishGate(builtin); reason != "evidence_tier_not_publishable" {
		t.Fatalf("builtin reachability tier gate reason=%q", reason)
	}
	if ok, reason := svc.MaybeAutoPublish(context.Background(), quality.QualityRun{}); ok || reason != "evidence_tier_not_publishable" {
		t.Fatalf("builtin reachability must not auto publish: ok=%v reason=%q", ok, reason)
	}
	if st = svc.State().Get(); st.PublishDeferredReason != "evidence_tier_not_publishable" || st.AutoPaused {
		t.Fatalf("tier refusal state wrong: %+v", st)
	}
	if _, publishes, _ := dep.counts(); publishes != 0 {
		t.Fatalf("blocked gates must not publish: %d", publishes)
	}
}

func TestSliceACertModeChangeBeforeFirstBindInvalidatesHistory(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := sliceASavePolicy(t, qm, nil)
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	now := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	binding := strings.Repeat("d", 64)
	score := sliceAScore(pol, "candidate", binding, "session-cert", now, 95)
	score.CertMode = TrojanCertModeInsecure
	score.CertModeSource = "uri_allowinsecure"
	score.InsecureTLS = true
	score.RefreshEvidenceWithPolicy(now, pol)
	if !score.BusinessReady || len(score.Business["ai_service"]) != 3 {
		t.Fatalf("fixture not ready: %+v", score.Evidence["ai_service"])
	}
	if err := qm.Store().SaveScores(map[string]quality.NodeScore{"candidate": score}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(qm.Store().Dir(), "scores.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"cert_mode", "insecure", "history_binding", "current_business_observed"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("in-memory certificate/history proof leaked to scores.json (%s): %s", forbidden, raw)
		}
	}
	if strings.Contains(string(raw), `"binding"`) == false {
		t.Fatalf("expected binding key for local identity storage: %s", raw)
	}

	// Production order is bindHistoryCert before enrichScoresCert. The prior
	// insecure provenance against the current strict proof is a change before
	// the first build and must reject inherited windows.
	strictState := trojanCertState{ProofReady: true, Proof: map[string]string{"candidate": TrojanCertModeStrict}}
	first := []quality.NodeScore{score}
	svc.bindHistoryCert(first, strictState)
	enrichScoresCert(first, strictState)
	if len(first[0].Business["ai_service"]) != 0 || first[0].BusinessReady || first[0].Evidence["ai_service"].Ready || first[0].CertMode != TrojanCertModeStrict {
		t.Fatalf("cert mode change before first build must invalidate history/readiness: %+v", first[0])
	}
	stored := qm.Store().ScoresMap()["candidate"]
	if len(stored.Business["ai_service"]) != 0 || stored.BusinessReady || stored.CurrentBusinessObserved || stored.Evidence["ai_service"].Ready {
		t.Fatalf("store history must be invalidated after cert mode change: %+v", stored)
	}
	rawAfter, err := json.Marshal(qm.Store().Scores())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawAfter), "cert_mode") || strings.Contains(string(rawAfter), "insecure") {
		t.Fatalf("public score JSON must never expose cert mode: %s", rawAfter)
	}
}

func TestSliceAHonestEvidenceTierWordingAndFiveServiceGate(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := sliceASavePolicy(t, qm, func(p *quality.Policy) { p.PinnedAINodes = []string{"protected"} })
	qm.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
		return map[string][]quality.LiveMemberInfo{"ai_service": {{Name: "protected"}, {Name: "incumbent"}, {Name: "keep"}}}
	})
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	now := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	live := `node {
    protected: 'anytls://x@192.0.2.50:443'
    incumbent: 'anytls://test@192.0.2.1:443'
    keep: 'anytls://test@192.0.2.2:443'
    better: 'anytls://test@192.0.2.3:443'
}
group {
    ai_service {
        filter: name('protected') [add_latency: -1000ms]
        filter: name('incumbent', 'keep')
        policy: min_moving_avg
    }
}
`
	makeScores := func(policy quality.Policy) []quality.NodeScore {
		var out []quality.NodeScore
		for i, alias := range []string{"incumbent", "keep", "better"} {
			binding := strings.Repeat(string(rune('a'+i)), 64)
			s := sliceAScore(policy, alias, binding, "session-honest", now, []float64{69, 85, 94}[i])
			s.ASN = "AS1"
			if alias == "better" {
				s.ASN = "AS2"
			}
			s.RefreshEvidenceWithPolicy(now, policy)
			if alias == "incumbent" {
				ev := s.Evidence["ai_service"]
				ev.Failures = 99
				s.Evidence["ai_service"] = ev
			}
			out = append(out, s)
		}
		return out
	}

	monitorScores := makeScores(pol)
	_, diffs, recs := svc.managedCandidate(live, monitorScores)
	if len(recs) != 1 || len(diffs) != 1 || len(diffs[0].Added) != 1 || diffs[0].Added[0] != "better" {
		t.Fatalf("unexpected recommendation: recs=%+v diffs=%+v", recs, diffs)
	}
	if !strings.Contains(diffs[0].Reason, "5 项 StreamDone 业务验证通过（evidence_tier=monitor_streaming）") {
		t.Fatalf("monitor_streaming ready detail must name honest tier/StreamDone evidence: %s", diffs[0].Reason)
	}
	if !fiveServiceStreamDone(monitorScores[2]) {
		t.Fatal("expected fully evidenced monitor score to satisfy fiveServiceStreamDone")
	}

	// Strong evidence with weaker/unknown fields must never be labelled as passed.
	base := monitorScores[2]
	if fiveServiceStreamDone(func() quality.NodeScore {
		n := base
		n.CurrentBusinessObserved = false
		return n
	}()) {
		t.Fatal("missing current business observation must fail fiveServiceStreamDone")
	}
	if fiveServiceStreamDone(func() quality.NodeScore {
		n := base
		n.EvidenceTier = quality.EvidenceTierBuiltinReachability
		return n
	}()) {
		t.Fatal("builtin_reachability must fail fiveServiceStreamDone")
	}

	builtinPol := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PinnedAINodes = []string{"protected"}
		p.EvidenceTier = quality.EvidenceTierBuiltinReachability
	})
	builtinScores := makeScores(builtinPol)
	_, builtinDiffs, _ := svc.managedCandidate(live, builtinScores)
	if len(builtinDiffs) != 1 || len(builtinDiffs[0].Added) != 0 || len(builtinDiffs[0].Skipped) != 1 || builtinDiffs[0].Skipped[0] != "better" {
		t.Fatalf("expected builtin tier without same-round builtin evidence to stay skipped: %+v", builtinDiffs)
	}
	if strings.Contains(builtinDiffs[0].Reason, "StreamDone 业务验证通过") || strings.Contains(builtinDiffs[0].Reason, "匿名可达性验证通过") || !strings.Contains(builtinDiffs[0].Reason, "5 项匿名可达性未在同轮全部通过并复核") || !strings.Contains(builtinDiffs[0].Reason, "StreamDone=false") {
		t.Fatalf("builtin_reachability detail must honestly report anonymous reachability only and not passed: %s", builtinDiffs[0].Reason)
	}
}
