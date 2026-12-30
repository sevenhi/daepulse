package studio

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

type sliceAObservedDeployer struct {
	Deployer
	publishCalled chan struct{}
	once          sync.Once
}

func (d *sliceAObservedDeployer) Publish(ctx context.Context, payload DeployPayload) (PublishResult, error) {
	d.once.Do(func() { close(d.publishCalled) })
	return d.Deployer.Publish(ctx, payload)
}

type sliceARealEnv struct {
	dir        string
	livePath   string
	prevPath   string
	live       string
	realDep    Deployer
	svc        *Service
	qm         *quality.Manager
	run        quality.QualityRun
	reloads    *int32
	verifies   *int32
	wrapper    *sliceAObservedDeployer
	nowHandler func() time.Time
}

func sliceADefaultVerifier(verifies *int32) VerifierFunc {
	return func(context.Context) ([]StepResult, bool) {
		if verifies != nil {
			atomic.AddInt32(verifies, 1)
		}
		return []StepResult{{Name: "synthetic", Status: "ok"}}, true
	}
}

func newSliceARealAutoEnv(t *testing.T, baseNow time.Time, windowTimes []time.Time, reloader ReloaderFunc, verifier VerifierFunc, nowFn func() time.Time) *sliceARealEnv {
	t.Helper()
	dir := t.TempDir()
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "dae"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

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
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := sliceASavePolicy(t, qm, func(p *quality.Policy) { p.PinnedAINodes = []string{"protected"} })
	qm.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
		return map[string][]quality.LiveMemberInfo{"ai_service": {{Name: "protected"}, {Name: "incumbent"}, {Name: "keep"}}}
	})
	run := quality.QualityRun{ID: "slicea-real-run-1", Status: "succeeded", Trigger: "schedule"}
	aliases := []string{"incumbent", "keep", "better"}
	values := []float64{69, 85, 94}
	scores := map[string]quality.NodeScore{}
	for i, n := range nodes {
		binding := qm.Store().Binding(quality.FeedNode{SourceID: n.SourceID, URI: n.OriginalURI, Proto: n.Proto, Server: n.Server, Port: n.Port, Raw: n.ClashMap})
		if binding == "" {
			t.Fatalf("empty binding for synthetic node %d", i)
		}
		score := sliceAScore(pol, n.Name, binding, qm.Store().HistoryBinding(), baseNow, values[i])
		score.RunID = run.ID
		score.ExitHash = aliases[i]
		score.ASN = aliases[i]
		if len(windowTimes) == 3 {
			tier, definition, tag := quality.BusinessProvenance(pol, binding)
			var windows []quality.BusinessWindow
			for _, ts := range windowTimes {
				windows = append(windows, quality.BusinessWindow{
					At: ts.Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900,
					Schema: quality.BusinessWindowSchema, EvidenceTier: tier, ProbeRules: quality.BusinessProbeRules,
					WindowDefinition: definition, BindingTag: tag,
				})
			}
			score.Business = quality.BusinessHistory{"ai_service": windows}
		}
		score.RefreshEvidenceWithPolicy(baseNow, pol)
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

	livePath := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(livePath, []byte(live), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.StudioConfig{
		DeployMode:    "local",
		ConfigPath:    livePath,
		ManagerScript: filepath.Join(dir, "missing-manager.sh"),
	}
	if reloader == nil {
		reloader = func(context.Context, string) error { return nil }
	}
	if verifier == nil {
		verifier = sliceADefaultVerifier(nil)
	}
	realDep := NewDeployer(cfg, WithDataDir(dir), WithReloader(reloader), WithVerifier(verifier))
	wrapper := &sliceAObservedDeployer{Deployer: realDep, publishCalled: make(chan struct{})}
	svc := NewService(cfg, sm, qm, nil, dir)
	svc.SetDeployer(wrapper)
	if nowFn != nil {
		svc.now = nowFn
	} else {
		svc.now = func() time.Time { return baseNow }
	}
	return &sliceARealEnv{
		dir:        dir,
		livePath:   livePath,
		prevPath:   filepath.Join(dir, "studio", "previous.dae"),
		live:       live,
		realDep:    realDep,
		svc:        svc,
		qm:         qm,
		run:        run,
		wrapper:    wrapper,
		nowHandler: nowFn,
	}
}

func (e *sliceARealEnv) prepareRollbackSnapshot(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.prevPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.prevPath, []byte(e.live), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *sliceARealEnv) startRollbackHoldingLock(t *testing.T, release <-chan struct{}, entered <-chan struct{}) chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := e.realDep.Rollback(context.Background())
		done <- err
	}()
	select {
	case <-entered:
		return done
	case <-time.After(5 * time.Second):
		t.Fatal("rollback did not reach reloader under deployer lock")
		return done
	}
}

func TestSliceARealDeployerLockRollbackQueuedAutoPublishCrossesBlackout(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 26, 11, 29, 0, 0, time.UTC) // 19:29 Asia/Shanghai
	peak19 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)  // previous day 19:30 local
	peak20 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)  // previous day 20:30 local
	windows := []time.Time{peak19, peak20, baseNow}

	var clockMu sync.Mutex
	current := baseNow
	setNow := func(ts time.Time) {
		clockMu.Lock()
		current = ts
		clockMu.Unlock()
	}
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return current
	}
	release := make(chan struct{})
	entered := make(chan struct{})
	var enteredOnce sync.Once
	var reloads int32
	reloader := func(context.Context, string) error {
		atomic.AddInt32(&reloads, 1)
		enteredOnce.Do(func() { close(entered) })
		<-release
		return nil
	}
	var verifies int32
	env := newSliceARealAutoEnv(t, baseNow, windows, reloader, sliceADefaultVerifier(&verifies), nowFn)
	env.reloads = &reloads
	env.prevPath = filepath.Join(env.dir, "studio", "previous.dae")
	env.prepareRollbackSnapshot(t)

	rollbackDone := env.startRollbackHoldingLock(t, release, entered)
	configBefore, err := os.ReadFile(env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(env.livePath)
	if err != nil {
		t.Fatal(err)
	}

	autoDone := make(chan struct {
		ok     bool
		reason string
	}, 1)
	go func() {
		ok, reason := env.svc.MaybeAutoPublish(ctx, env.run)
		autoDone <- struct {
			ok     bool
			reason string
		}{ok, reason}
	}()
	select {
	case <-env.wrapper.publishCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("auto-publish did not reach real deployer Publish while rollback held lock")
	}
	// The queued auto-publish is now blocked on the deployer's real mutex.
	// Cross 19:30 before the rollback releases it.
	setNow(time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC))
	close(release)

	if err := <-rollbackDone; err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	res := <-autoDone
	if res.ok || res.reason != "in_blackout_window" {
		t.Fatalf("queued auto-publish crossing into blackout must defer: ok=%v reason=%q", res.ok, res.reason)
	}
	if got := atomic.LoadInt32(&reloads); got != 1 {
		t.Fatalf("only rollback may reload dae; reloads=%d", got)
	}
	configAfter, err := os.ReadFile(env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configAfter) != string(configBefore) {
		t.Fatal("blocked auto-publish changed config.dae")
	}
	infoAfter, err := os.Stat(env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) || infoAfter.Size() != infoBefore.Size() {
		t.Fatal("blocked auto-publish wrote config.dae")
	}
	temps, _ := filepath.Glob(filepath.Join(env.dir, ".daepulse-next-*"))
	if len(temps) != 0 {
		t.Fatalf("blocked auto-publish left temp files: %v", temps)
	}
	st := env.svc.State().Get()
	if st.AutoPaused || st.PublishDeferredReason != "in_blackout_window" {
		t.Fatalf("blackout deferral state wrong: %+v", st)
	}
}

func TestSliceARealDeployerLockPolicyChangesWhileQueued(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC) // 00:00 Asia/Shanghai, outside blackout
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)  // previous day 19:30 local
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)  // previous day 20:30 local
	windows := []time.Time{peak1, peak2, baseNow}

	cases := []struct {
		name       string
		mutate     func(t *testing.T, env *sliceARealEnv, release chan struct{})
		wantReason string
		wantPaused bool
	}{
		{
			name: "publish_mode_manual",
			mutate: func(t *testing.T, env *sliceARealEnv, _ chan struct{}) {
				pol := env.qm.Store().Policy()
				pol.PublishMode = "manual"
				if err := env.qm.Store().SavePolicy(pol); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "publish_mode_not_auto_safe",
		},
		{
			name: "policy_disabled",
			mutate: func(t *testing.T, env *sliceARealEnv, _ chan struct{}) {
				pol := env.qm.Store().Policy()
				pol.Enabled = false
				if err := env.qm.Store().SavePolicy(pol); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "policy_disabled",
		},
		{
			name: "auto_paused",
			mutate: func(t *testing.T, env *sliceARealEnv, _ chan struct{}) {
				if err := env.svc.State().Update(func(st *StudioState) {
					st.AutoPaused = true
					st.AutoPauseReason = "external pause"
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "auto_paused",
			wantPaused: true,
		},
		{
			name: "evidence_tier_builtin",
			mutate: func(t *testing.T, env *sliceARealEnv, _ chan struct{}) {
				pol := env.qm.Store().Policy()
				pol.EvidenceTier = quality.EvidenceTierBuiltinReachability
				if err := env.qm.Store().SavePolicy(pol); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "evidence_tier_not_publishable",
		},
		{
			name: "timezone_invalid",
			mutate: func(t *testing.T, env *sliceARealEnv, _ chan struct{}) {
				pol := env.qm.Store().Policy()
				pol.Timezone = "Invalid/Zone"
				if err := env.qm.Store().SavePolicy(pol); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "timezone_invalid",
		},
		{
			name: "policy_version_changed",
			mutate: func(t *testing.T, env *sliceARealEnv, _ chan struct{}) {
				pol := env.qm.Store().Policy()
				pol.MinScoreDelta = 14
				if err := env.qm.Store().SavePolicy(pol); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "policy_version_changed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			entered := make(chan struct{})
			var enteredOnce sync.Once
			var reloads int32
			reloader := func(context.Context, string) error {
				atomic.AddInt32(&reloads, 1)
				enteredOnce.Do(func() { close(entered) })
				<-release
				return nil
			}
			var verifies int32
			env := newSliceARealAutoEnv(t, baseNow, windows, reloader, sliceADefaultVerifier(&verifies), func() time.Time { return baseNow })
			env.reloads = &reloads
			env.prepareRollbackSnapshot(t)
			rollbackDone := env.startRollbackHoldingLock(t, release, entered)
			configBefore, err := os.ReadFile(env.livePath)
			if err != nil {
				t.Fatal(err)
			}
			infoBefore, err := os.Stat(env.livePath)
			if err != nil {
				t.Fatal(err)
			}

			autoDone := make(chan struct {
				ok     bool
				reason string
			}, 1)
			go func() {
				ok, reason := env.svc.MaybeAutoPublish(ctx, env.run)
				autoDone <- struct {
					ok     bool
					reason string
				}{ok, reason}
			}()
			select {
			case <-env.wrapper.publishCalled:
			case <-time.After(5 * time.Second):
				t.Fatal("auto-publish did not reach real deployer Publish while lock held")
			}
			tc.mutate(t, env, release)
			close(release)
			if err := <-rollbackDone; err != nil {
				t.Fatalf("rollback failed: %v", err)
			}
			res := <-autoDone
			if res.ok || res.reason != tc.wantReason {
				t.Fatalf("queued auto-publish must defer with %q: ok=%v reason=%q", tc.wantReason, res.ok, res.reason)
			}
			if got := atomic.LoadInt32(&reloads); got != 1 {
				t.Fatalf("only rollback may reload dae; reloads=%d", got)
			}
			configAfter, err := os.ReadFile(env.livePath)
			if err != nil {
				t.Fatal(err)
			}
			if string(configAfter) != string(configBefore) {
				t.Fatal("blocked auto-publish changed config.dae")
			}
			infoAfter, err := os.Stat(env.livePath)
			if err != nil {
				t.Fatal(err)
			}
			if !infoAfter.ModTime().Equal(infoBefore.ModTime()) || infoAfter.Size() != infoBefore.Size() {
				t.Fatal("blocked auto-publish wrote config.dae")
			}
			temps, _ := filepath.Glob(filepath.Join(env.dir, ".daepulse-next-*"))
			if len(temps) != 0 {
				t.Fatalf("blocked auto-publish left temp files: %v", temps)
			}
			st := env.svc.State().Get()
			if st.AutoPaused != tc.wantPaused {
				t.Fatalf("AutoPaused changed unexpectedly: got=%v want=%v state=%+v", st.AutoPaused, tc.wantPaused, st)
			}
			if st.PublishDeferredReason != tc.wantReason {
				t.Fatalf("deferred reason state=%q want=%q", st.PublishDeferredReason, tc.wantReason)
			}
		})
	}
}

func TestSliceARealDeployerLockQueuedCommitCrosses72hBoundary(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC) // 00:00 Asia/Shanghai, outside blackout
	// Oldest window is exactly 72h old at build/precheck time; middle window is
	// a valid peak sample; advancing one minute at commit evicts the oldest.
	windows := []time.Time{baseNow.Add(-72 * time.Hour), baseNow.Add(-3 * time.Hour), baseNow}

	var clockMu sync.Mutex
	current := baseNow
	setNow := func(ts time.Time) {
		clockMu.Lock()
		current = ts
		clockMu.Unlock()
	}
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return current
	}
	release := make(chan struct{})
	entered := make(chan struct{})
	var enteredOnce sync.Once
	var reloads int32
	reloader := func(context.Context, string) error {
		atomic.AddInt32(&reloads, 1)
		enteredOnce.Do(func() { close(entered) })
		<-release
		return nil
	}
	var verifies int32
	env := newSliceARealAutoEnv(t, baseNow, windows, reloader, sliceADefaultVerifier(&verifies), nowFn)
	env.reloads = &reloads
	env.prepareRollbackSnapshot(t)
	rollbackDone := env.startRollbackHoldingLock(t, release, entered)
	configBefore, err := os.ReadFile(env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(env.livePath)
	if err != nil {
		t.Fatal(err)
	}

	autoDone := make(chan struct {
		ok     bool
		reason string
	}, 1)
	go func() {
		ok, reason := env.svc.MaybeAutoPublish(ctx, env.run)
		autoDone <- struct {
			ok     bool
			reason string
		}{ok, reason}
	}()
	select {
	case <-env.wrapper.publishCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("auto-publish did not reach real deployer Publish while lock held")
	}
	setNow(baseNow.Add(time.Minute))
	close(release)
	if err := <-rollbackDone; err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	res := <-autoDone
	if res.ok || res.reason != "evidence_changed" {
		t.Fatalf("queued commit crossing 72h window boundary must defer: ok=%v reason=%q", res.ok, res.reason)
	}
	if got := atomic.LoadInt32(&reloads); got != 1 {
		t.Fatalf("only rollback may reload dae; reloads=%d", got)
	}
	configAfter, err := os.ReadFile(env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configAfter) != string(configBefore) {
		t.Fatal("blocked auto-publish changed config.dae")
	}
	infoAfter, err := os.Stat(env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) || infoAfter.Size() != infoBefore.Size() {
		t.Fatal("blocked auto-publish wrote config.dae")
	}
	temps, _ := filepath.Glob(filepath.Join(env.dir, ".daepulse-next-*"))
	if len(temps) != 0 {
		t.Fatalf("blocked auto-publish left temp files: %v", temps)
	}
	st := env.svc.State().Get()
	if st.AutoPaused || st.PublishDeferredReason != "evidence_changed" {
		t.Fatalf("72h deferral state wrong: %+v", st)
	}
}

func TestSliceARealDeployerPositiveControlPublishesThroughActualLock(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC) // 00:00 Asia/Shanghai, outside blackout
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	windows := []time.Time{peak1, peak2, baseNow}
	var reloads int32
	reloader := func(context.Context, string) error {
		atomic.AddInt32(&reloads, 1)
		return nil
	}
	var verifies int32
	env := newSliceARealAutoEnv(t, baseNow, windows, reloader, sliceADefaultVerifier(&verifies), func() time.Time { return baseNow })
	env.reloads = &reloads

	ok, reason := env.svc.MaybeAutoPublish(ctx, env.run)
	if !ok {
		t.Fatalf("positive control should publish cleanly: reason=%q", reason)
	}
	if got := atomic.LoadInt32(&reloads); got != 1 {
		t.Fatalf("positive publish should reload dae exactly once, got %d", got)
	}
	if got := atomic.LoadInt32(&verifies); got == 0 {
		t.Fatal("positive publish should verify connectivity")
	}
	configAfter, err := os.ReadFile(env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configAfter) == env.live || !strings.Contains(string(configAfter), "better") {
		t.Fatal("positive publish did not write the patched candidate config")
	}
	if _, err := os.Stat(env.prevPath); err != nil {
		t.Fatalf("positive publish should back up previous config: %v", err)
	}
	temps, _ := filepath.Glob(filepath.Join(env.dir, ".daepulse-next-*"))
	if len(temps) != 0 {
		t.Fatalf("positive publish left temp files: %v", temps)
	}
	st := env.svc.State().Get()
	if st.AutoPaused || st.PublishDeferredReason != "" || st.LastAutoPublishAt == "" {
		t.Fatalf("positive publish state wrong: %+v", st)
	}
	if st.LastDeploy == nil || !st.LastDeploy.OK || st.LastDeploy.Trigger != "auto_safe" {
		t.Fatalf("positive publish result missing: %+v", st.LastDeploy)
	}
}

func TestSliceAProductionRebuildRejectsCertProvenanceAndModeChange(t *testing.T) {
	ctx := context.Background()
	oldURI := synthTrojanURI("SYNTH_CRED_OLD", "192.0.2.70", "443", "old.example.invalid", "", "OLD")
	keepURI := synthTrojanURI("SYNTH_CRED_KEEP", "192.0.2.73", "443", "keep.example.invalid", "", "KEEP")
	candURI := synthTrojanURI("SYNTH_CRED_CAND", "192.0.2.71", "443", "cand.example.invalid", "", "CAND")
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
    PROTECTED: 'anytls://x@192.0.2.72:443'
    OLD: '` + oldURI + `'
    KEEP: '` + keepURI + `'
    CAND: '` + candURI + `'
}
group {
    ai_service {
        filter: name('PROTECTED') [add_latency: -1000ms]
        filter: name('OLD', 'KEEP')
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
	cases := []struct {
		name          string
		withSidecar   bool
		priorCertMode string
		wantRecommend bool
	}{
		{name: "consistent_mode_control", withSidecar: true, priorCertMode: TrojanCertModeStrict, wantRecommend: true},
		{name: "mode_changed_before_first_build", withSidecar: true, priorCertMode: TrojanCertModeInsecure, wantRecommend: false},
		{name: "prior_provenance_unprovable", withSidecar: true, priorCertMode: "", wantRecommend: false},
		{name: "current_proof_unprovable", withSidecar: false, priorCertMode: TrojanCertModeStrict, wantRecommend: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newSynthEnv(t, live, oldURI+"\n"+keepURI+"\n"+candURI, tc.withSidecar, true)
			if err := env.sm.SetConfigMode(subscriptions.ConfigModeExistingLayered); err != nil {
				t.Fatal(err)
			}
			pol := sliceASavePolicy(t, env.qm, func(p *quality.Policy) { p.PinnedAINodes = []string{"PROTECTED"} })
			env.qm.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
				return map[string][]quality.LiveMemberInfo{"ai_service": {{Name: "PROTECTED"}, {Name: "OLD"}, {Name: "KEEP"}}}
			})
			now := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC) // 00:00 Asia/Shanghai
			env.svc.now = func() time.Time { return now }
			runID := "run-synth-1"
			run := quality.QualityRun{ID: runID, Status: "succeeded", Trigger: "schedule"}
			nodes, err := env.sm.CachedNodes()
			if err != nil || len(nodes) != 3 {
				t.Fatalf("synthetic nodes: n=%d err=%v", len(nodes), err)
			}
			byName := map[string]subscriptions.ParsedNode{}
			for _, n := range nodes {
				byName[n.Name] = n
			}
			oldNode, ok := byName["OLD"]
			if !ok {
				t.Fatalf("missing OLD source node: %+v", nodes)
			}
			keepNode, ok := byName["KEEP"]
			if !ok {
				t.Fatalf("missing KEEP source node: %+v", nodes)
			}
			candNode, ok := byName["CAND"]
			if !ok {
				t.Fatalf("missing CAND source node: %+v", nodes)
			}
			bindingOf := func(n subscriptions.ParsedNode) string {
				return env.qm.Store().Binding(quality.FeedNode{SourceID: n.SourceID, URI: n.OriginalURI, Proto: n.Proto, Server: n.Server, Port: n.Port, Raw: n.ClashMap})
			}
			oldBinding := bindingOf(oldNode)
			keepBinding := bindingOf(keepNode)
			candBinding := bindingOf(candNode)
			if oldBinding == "" || keepBinding == "" || candBinding == "" {
				t.Fatalf("empty bindings old=%q keep=%q cand=%q", oldBinding, keepBinding, candBinding)
			}
			oldScore := quality.NodeScore{
				Name: "OLD", Proto: "trojan", Binding: oldBinding, HistoryBinding: env.qm.Store().HistoryBinding(),
				RunID: runID, Alive: false, ConsecFails: 2, CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", ExitHash: "OLD",
				LastCheckedAt: now.Format(time.RFC3339), GroupScores: map[string]float64{"ai_service": 69},
			}
			oldScore.RefreshEvidenceWithPolicy(now, pol)
			keepScore := sliceAScore(pol, "KEEP", keepBinding, env.qm.Store().HistoryBinding(), now, 85)
			keepScore.Proto = "trojan"
			keepScore.RunID = runID
			keepScore.ASN = "AS3"
			keepScore.CertMode = TrojanCertModeStrict
			keepScore.RefreshEvidenceWithPolicy(now, pol)
			candScore := sliceAScore(pol, "CAND", candBinding, env.qm.Store().HistoryBinding(), now, 94)
			candScore.Proto = "trojan"
			candScore.RunID = runID
			candScore.ASN = "AS2"
			candScore.CertMode = tc.priorCertMode
			candScore.InsecureTLS = tc.priorCertMode == TrojanCertModeInsecure
			candScore.RefreshEvidenceWithPolicy(now, pol)
			if !candScore.BusinessReady || len(candScore.Business["ai_service"]) != 3 {
				t.Fatalf("candidate fixture not ready: %+v", candScore.Evidence["ai_service"])
			}
			if err := env.qm.Store().SaveScores(map[string]quality.NodeScore{"OLD": oldScore, "KEEP": keepScore, "CAND": candScore}); err != nil {
				t.Fatal(err)
			}
			if err := env.qm.Store().SaveRun(run, 5); err != nil {
				t.Fatal(err)
			}

			rep := env.svc.Rebuild(ctx)
			recCand := false
			for _, rec := range rep.Recommendations {
				for _, added := range rec.Added {
					if added == "CAND" {
						recCand = true
					}
				}
			}
			if tc.wantRecommend {
				if !recCand || len(rep.Recommendations) != 1 {
					t.Fatalf("consistent production sequence should recommend CAND: recs=%+v diffs=%+v", rep.Recommendations, rep.GroupDiffs)
				}
				stored := env.qm.Store().ScoresMap()["CAND"]
				if len(stored.Business["ai_service"]) != 3 {
					t.Fatalf("consistent mode must preserve prior windows: %d", len(stored.Business["ai_service"]))
				}
				return
			}
			if recCand || len(rep.Recommendations) != 0 {
				t.Fatalf("cert provenance/mode rejection must not recommend CAND: recs=%+v diffs=%+v", rep.Recommendations, rep.GroupDiffs)
			}
			stored := env.qm.Store().ScoresMap()["CAND"]
			if len(stored.Business["ai_service"]) != 0 || stored.BusinessReady || stored.CurrentBusinessObserved || stored.Evidence["ai_service"].Ready {
				t.Fatalf("store history must be invalidated cleanly after production reject: %+v", stored)
			}
		})
	}
}
