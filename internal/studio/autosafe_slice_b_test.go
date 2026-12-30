package studio

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
)

func sliceBBuiltinReport(at time.Time) *quality.BuiltinReachabilityReport {
	services := map[string]quality.BuiltinServiceResult{}
	for _, name := range quality.BuiltinReachabilityServices {
		services[name] = quality.BuiltinServiceResult{Name: name, Reachable: true, StatusCode: 200, MS: 110, Reason: "ok"}
	}
	return &quality.BuiltinReachabilityReport{
		Services:     services,
		AllReachable: true,
		StreamDone:   false,
		CheckedAt:    at.Format(time.RFC3339),
		Capability:   quality.BuiltinReachabilityCapabilityNote,
	}
}

func sliceBBuiltinCheckMap() map[string]bool {
	m := map[string]bool{}
	for _, name := range quality.BuiltinReachabilityServices {
		m[name] = true
	}
	return m
}

func sliceBBuiltinScore(pol quality.Policy, name, binding, token string, at time.Time, score float64) quality.NodeScore {
	s := sliceAScore(pol, name, binding, token, at, score)
	s.BuiltinReachability = sliceBBuiltinReport(at)
	s.Checks = sliceBBuiltinCheckMap()
	s.BuiltinRepeatChecks = sliceBBuiltinCheckMap()
	s.AIReady = true
	s.AIStreak = 3
	s.AIRepeat = "passed"
	s.RefreshEvidenceWithPolicy(at, pol)
	return s
}

func TestSliceBAutoPublishPolicyDecisionLegacyMonitorBuiltinAndUnknown(t *testing.T) {
	base := quality.DefaultPolicy(config.QualityConfig{Enabled: true})
	base.PublishMode = "auto_safe"
	base.Timezone = "Asia/Shanghai"
	base.EvidenceTier = ""

	legacy := evaluateAutoPublishPolicy(base)
	if legacy.Reason != "" || legacy.Tier != quality.EvidenceTierMonitorStreaming || legacy.Location == nil || legacy.TierConfirmed {
		t.Fatalf("legacy missing evidence_tier must stay monitor_streaming and allowed: %+v", legacy)
	}

	mon := base
	mon.EvidenceTier = quality.EvidenceTierMonitorStreaming
	if d := evaluateAutoPublishPolicy(mon); d.Reason != "" || d.Tier != quality.EvidenceTierMonitorStreaming || !strings.Contains(d.CapabilityNote, "daepulse-monitor") {
		t.Fatalf("monitor policy decision wrong: %+v", d)
	}

	builtin := base
	builtin.EvidenceTier = quality.EvidenceTierBuiltinReachability
	if d := evaluateAutoPublishPolicy(builtin); d.Reason != "evidence_tier_not_publishable" {
		t.Fatalf("unconfirmed builtin must block auto publish, never silently downgrade: %+v", d)
	}
	builtin.EvidenceTierConfirmed = true
	if d := evaluateAutoPublishPolicy(builtin); d.Reason != "" || d.Tier != quality.EvidenceTierBuiltinReachability || !d.TierConfirmed || !strings.Contains(d.CapabilityNote, "StreamDone 恒为 false") {
		t.Fatalf("confirmed builtin decision wrong: %+v", d)
	}

	unknown := base
	unknown.EvidenceTier = "custom_tier"
	if d := evaluateAutoPublishPolicy(unknown); d.Reason != "evidence_tier_unknown" || d.Tier != "custom_tier" || d.TierConfirmed {
		t.Fatalf("unknown tier must block auto publish without downgrade: %+v", d)
	}

	legacyTZ := base
	legacyTZ.Timezone = ""
	if d := evaluateAutoPublishPolicy(legacyTZ); d.Reason != "timezone_unset_legacy" || d.Location != nil {
		t.Fatalf("legacy timezone must block auto publish: %+v", d)
	}
}

func TestSliceBFiveServiceBuiltinReachabilityStrictGate(t *testing.T) {
	pol := quality.DefaultPolicy(config.QualityConfig{Enabled: true})
	pol.Timezone = "Asia/Shanghai"
	pol.PublishMode = "auto_safe"
	pol.EvidenceTier = quality.EvidenceTierBuiltinReachability
	pol.EvidenceTierConfirmed = true
	at := time.Date(2026, 12, 25, 13, 30, 0, 0, time.UTC)
	n := sliceBBuiltinScore(pol, "better", strings.Repeat("b", 64), "session-builtin-gate", at, 95)
	if !n.BusinessReady || !n.Evidence["ai_service"].Ready || !n.Evidence["ai_service"].Peak || n.Evidence["ai_service"].Windows != 3 {
		t.Fatalf("fixture builtin score not ready: %+v", n.Evidence["ai_service"])
	}
	if !fiveServiceBuiltinReachability(n) {
		t.Fatal("fully evidenced builtin score must satisfy fiveServiceBuiltinReachability")
	}
	if fiveServiceStreamDone(n) {
		t.Fatal("builtin score must never satisfy monitor fiveServiceStreamDone")
	}

	mutate := func(fn func(*quality.NodeScore)) quality.NodeScore {
		cp := n
		fn(&cp)
		return cp
	}
	if fiveServiceBuiltinReachability(mutate(func(x *quality.NodeScore) { x.EvidenceTier = quality.EvidenceTierMonitorStreaming })) {
		t.Fatal("monitor tier must fail builtin gate")
	}
	if fiveServiceBuiltinReachability(mutate(func(x *quality.NodeScore) { x.BuiltinRepeatChecks = nil })) {
		t.Fatal("missing same-round repeat checks must fail builtin gate")
	}
	if fiveServiceBuiltinReachability(mutate(func(x *quality.NodeScore) { x.Checks = nil })) {
		t.Fatal("missing initial checks must fail builtin gate")
	}
	if fiveServiceBuiltinReachability(mutate(func(x *quality.NodeScore) {
		x.BuiltinRepeatChecks = map[string]bool{"ChatGPT": true, "OpenAI": true, "Gemini": true, "Cloud Code": true, "Claude": false}
	})) {
		t.Fatal("one failing repeat service must fail builtin gate")
	}
	if fiveServiceBuiltinReachability(mutate(func(x *quality.NodeScore) { x.BuiltinReachability = nil })) {
		t.Fatal("missing builtin report must fail builtin gate")
	}
	if fiveServiceBuiltinReachability(mutate(func(x *quality.NodeScore) { x.BuiltinReachability.StreamDone = true })) {
		t.Fatal("forged StreamDone=true must fail builtin gate")
	}
	if fiveServiceBuiltinReachability(mutate(func(x *quality.NodeScore) { x.AIRepeat = "failed" })) {
		t.Fatal("failed repeat status must fail builtin gate")
	}
	if fiveServiceBuiltinReachability(mutate(func(x *quality.NodeScore) { x.BusinessReady = false })) {
		t.Fatal("missing business readiness must fail builtin gate")
	}
}

func TestSliceBBuiltinCandidateHonestWordingAndConfirmationGate(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PinnedAINodes = []string{"protected"}
		p.EvidenceTier = quality.EvidenceTierBuiltinReachability
		p.EvidenceTierConfirmed = true
	})
	qm.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
		return map[string][]quality.LiveMemberInfo{"ai_service": {{Name: "protected"}, {Name: "incumbent"}, {Name: "keep"}}}
	})
	dep := newSliceADeployer("")
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	svc.SetDeployer(dep)
	now := time.Date(2026, 12, 25, 13, 30, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	svc.autoNow = func() time.Time { return now }
	live := `node {
    protected: 'anytls://x@192.0.2.77:443'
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
	var scores []quality.NodeScore
	for i, alias := range []string{"incumbent", "keep", "better"} {
		binding := strings.Repeat(string(rune('a'+i)), 64)
		s := sliceBBuiltinScore(pol, alias, binding, "session-builtin-honest", now, []float64{69, 85, 94}[i])
		s.ASN = "AS1"
		if alias == "better" {
			s.ASN = "AS2"
		}
		s.RefreshEvidenceWithPolicy(now, pol)
		scores = append(scores, s)
	}
	_, diffs, recs := svc.managedCandidate(live, scores)
	if len(recs) != 1 || len(diffs) != 1 || len(diffs[0].Added) != 1 || diffs[0].Added[0] != "better" {
		t.Fatalf("unexpected builtin recommendation: recs=%+v diffs=%+v", recs, diffs)
	}
	reason := diffs[0].Reason
	if !strings.Contains(reason, "5 项匿名可达性验证通过") || !strings.Contains(reason, "StreamDone=false") || !strings.Contains(reason, "不代表登录、模型调用或流式") {
		t.Fatalf("builtin candidate wording must honestly state anonymous reachability only: %s", reason)
	}
	if strings.Contains(reason, "5 项 StreamDone 业务验证通过") {
		t.Fatalf("builtin candidate must never reuse monitor wording: %s", reason)
	}

	// Unconfirmed builtin (legacy/manual store bypass) must be blocked by the
	// real gate and must not silently downgrade to monitor_streaming.
	unconfirmed := sliceASavePolicy(t, qm, func(p *quality.Policy) {
		p.PinnedAINodes = []string{"protected"}
		p.EvidenceTier = quality.EvidenceTierBuiltinReachability
		p.EvidenceTierConfirmed = false
	})
	if r := svc.autoPublishGate(unconfirmed); r != "evidence_tier_not_publishable" {
		t.Fatalf("unconfirmed builtin gate reason=%q", r)
	}
	if ok, r := svc.MaybeAutoPublish(context.Background(), quality.QualityRun{ID: "run-builtin-unconfirmed", Status: "succeeded", Trigger: "schedule"}); ok || r != "evidence_tier_not_publishable" {
		t.Fatalf("unconfirmed builtin must not auto publish: ok=%v reason=%q", ok, r)
	}
	st := svc.State().Get()
	if st.AutoPaused || st.PublishDeferredReason != "evidence_tier_not_publishable" {
		t.Fatalf("unconfirmed refusal state wrong: %+v", st)
	}
	if _, publishes, _ := dep.counts(); publishes != 0 {
		t.Fatalf("unconfirmed builtin must not call deployer: publishes=%d", publishes)
	}

	// Unknown raw tier must block auto publish with no silent downgrade.
	unknown := sliceASavePolicy(t, qm, func(p *quality.Policy) { p.EvidenceTier = "future_tier" })
	if ok, r := svc.MaybeAutoPublish(context.Background(), quality.QualityRun{ID: "run-unknown", Status: "succeeded", Trigger: "schedule"}); ok || r != "evidence_tier_unknown" {
		t.Fatalf("unknown tier must block auto publish: ok=%v reason=%q", ok, r)
	}
	if _, publishes, _ := dep.counts(); publishes != 0 {
		t.Fatalf("unknown tier must not call deployer: publishes=%d", publishes)
	}
	_ = unknown
}

func TestSliceBBuiltinConfirmedAutoSafePublishesEndToEnd(t *testing.T) {
	ctx := context.Background()
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	baseNow := time.Date(2026, 12, 25, 13, 30, 0, 0, time.UTC)
	var reloads, verifies int32
	reloader := func(context.Context, string) error {
		atomic.AddInt32(&reloads, 1)
		return nil
	}
	env := newSliceARealAutoEnv(t, baseNow, []time.Time{peak1, peak2, baseNow}, reloader, sliceADefaultVerifier(&verifies), nil)
	pol := sliceASavePolicy(t, env.qm, func(p *quality.Policy) {
		p.PinnedAINodes = []string{"protected"}
		p.BlackoutWindows = []string{}
		p.EvidenceTier = quality.EvidenceTierBuiltinReachability
		p.EvidenceTierConfirmed = true
	})
	nodes, err := env.svc.subs.CachedNodes()
	if err != nil || len(nodes) != 3 {
		t.Fatalf("nodes: n=%d err=%v", len(nodes), err)
	}
	aliases := []string{"incumbent", "keep", "better"}
	values := []float64{69, 85, 94}
	scores := map[string]quality.NodeScore{}
	for i, n := range nodes {
		binding := env.qm.Store().Binding(quality.FeedNode{SourceID: n.SourceID, URI: n.OriginalURI, Proto: n.Proto, Server: n.Server, Port: n.Port, Raw: n.ClashMap})
		s := sliceBBuiltinScore(pol, n.Name, binding, env.qm.Store().HistoryBinding(), baseNow, values[i])
		s.RunID = env.run.ID
		s.ExitHash = aliases[i]
		s.ASN = aliases[i]
		if !s.BusinessReady || !s.Evidence["ai_service"].Ready {
			t.Fatalf("builtin fixture not ready for %s: %+v", n.Name, s.Evidence["ai_service"])
		}
		scores[n.Name] = s
	}
	if err := env.qm.Store().SaveScores(scores); err != nil {
		t.Fatal(err)
	}
	ok, reason := env.svc.MaybeAutoPublish(ctx, env.run)
	if !ok || reason == "" {
		t.Fatalf("confirmed builtin auto_safe should publish: ok=%v reason=%q", ok, reason)
	}
	st := env.svc.State().Get()
	if st.AutoPaused || st.LastAutoPublishAt == "" {
		t.Fatalf("publish state wrong: %+v", st)
	}
	if atomic.LoadInt32(&reloads) != 1 || atomic.LoadInt32(&verifies) == 0 {
		t.Fatalf("expected reload=1/verify>0, got reloads=%d verifies=%d", reloads, verifies)
	}
}
