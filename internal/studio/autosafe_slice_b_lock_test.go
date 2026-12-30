package studio

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// TestSliceBFinalCommitCheckDefersNonBlockingOnQualityAndSubscriptionLocks
// separately holds the real quality.Store write lock and the real
// subscriptions.Manager lock at FinalCommitCheck time. The check must return
// immediately with its deferred reason BEFORE the lock is released, without
// replacing config.dae, writing backups/temps, reloading, verifying or setting
// AutoPaused. A no-contention control must publish cleanly.
func TestSliceBFinalCommitCheckDefersNonBlockingOnQualityAndSubscriptionLocks(t *testing.T) {
	ctx := context.Background()
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	baseNow := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)

	cases := []struct {
		name       string
		lock       string
		wantOK     bool
		wantReason string
	}{
		{name: "quality_store_write_lock_held", lock: "quality", wantReason: "evidence_changed"},
		{name: "subscriptions_manager_lock_held", lock: "subs", wantReason: "source_snapshot_changed"},
		{name: "no_contention_positive_control", lock: "", wantOK: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var reloads, verifies int32
			reloader := func(context.Context, string) error {
				atomic.AddInt32(&reloads, 1)
				return nil
			}
			env := newSliceARealAutoEnv(t, baseNow, []time.Time{peak1, peak2, baseNow}, reloader, sliceADefaultVerifier(&verifies), nil)
			sentinel := writeSliceASentinelBackup(t, env.prevPath)
			configBefore, err := os.ReadFile(env.livePath)
			if err != nil {
				t.Fatal(err)
			}

			cd, ok := env.realDep.(*commandDeployer)
			if !ok {
				t.Fatalf("real deployer has unexpected type %T", env.realDep)
			}
			capture := &sliceACaptureDeployer{Deployer: env.realDep, resultCh: make(chan sliceAPublishReturn, 1)}
			env.svc.SetDeployer(capture)

			var hookCalled, lockHeld atomic.Bool
			if tc.lock != "" {
				cd.afterFinalTargetRead = func() {
					hookCalled.Store(true)
					switch tc.lock {
					case "quality":
						env.svc.quality.Store().LockWriteForTest()
					case "subs":
						env.svc.subs.LockForTest()
					}
					lockHeld.Store(true)
				}
			}
			unlock := func() {
				if !lockHeld.CompareAndSwap(true, false) {
					return
				}
				switch tc.lock {
				case "quality":
					env.svc.quality.Store().UnlockWriteForTest()
				case "subs":
					env.svc.subs.UnlockForTest()
				}
			}
			t.Cleanup(unlock)

			done := make(chan struct {
				ok     bool
				reason string
			}, 1)
			go func() {
				ok, reason := env.svc.MaybeAutoPublish(ctx, env.run)
				done <- struct {
					ok     bool
					reason string
				}{ok, reason}
			}()

			var got sliceAPublishReturn
			select {
			case got = <-capture.resultCh:
			case <-time.After(5 * time.Second):
				unlock()
				t.Fatal("FinalCommitCheck blocked on held quality/subscription lock instead of deferring immediately")
			}
			if hookCalled.Load() != (tc.lock != "") {
				t.Fatalf("final target read hook called=%v want=%v", hookCalled.Load(), tc.lock != "")
			}

			if tc.wantOK {
				if lockHeld.Load() {
					t.Fatal("positive control should not hold a contention lock")
				}
			} else {
				if !lockHeld.Load() {
					t.Fatal("contention lock was not held across FinalCommitCheck")
				}
				// Everything below is asserted while the real lock is still held:
				// FinalCommitCheck has already returned through the real deployer.
				if got.err != nil {
					unlock()
					t.Fatalf("deferred publish must return nil error: %v", got.err)
				}
				if got.res.DeferredReason != tc.wantReason {
					unlock()
					t.Fatalf("FinalCommitCheck reason=%q want=%q", got.res.DeferredReason, tc.wantReason)
				}
				if atomic.LoadInt32(&reloads) != 0 {
					unlock()
					t.Fatalf("deferred gate must not reload dae before lock release: reloads=%d", reloads)
				}
				if atomic.LoadInt32(&verifies) != 0 {
					unlock()
					t.Fatalf("deferred gate must not verify connectivity before lock release: verifies=%d", verifies)
				}
				configDuring, err := os.ReadFile(env.livePath)
				if err != nil {
					unlock()
					t.Fatal(err)
				}
				if string(configDuring) != string(configBefore) {
					unlock()
					t.Fatal("deferred gate replaced config.dae while lock still held")
				}
				backupDuring, err := os.ReadFile(env.prevPath)
				if err != nil {
					unlock()
					t.Fatal(err)
				}
				if string(backupDuring) != string(sentinel) {
					unlock()
					t.Fatal("deferred gate wrote previous.dae backup while lock still held")
				}
				if stDuring := env.svc.State().Get(); stDuring.AutoPaused {
					unlock()
					t.Fatalf("deferred contention gate must not pause auto publish: %+v", stDuring)
				}
			}
			// Release the held real lock only after proving the check returned.
			unlock()

			var out struct {
				ok     bool
				reason string
			}
			select {
			case out = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("auto publish did not finish after contention lock release")
			}
			st := env.svc.State().Get()
			if st.AutoPaused {
				t.Fatalf("refused/positive case must leave AutoPaused=false: %+v", st)
			}

			if tc.wantOK {
				if !out.ok || st.PublishDeferredReason != "" || st.LastAutoPublishAt == "" {
					t.Fatalf("positive control must publish cleanly: out=%+v state=%+v", out, st)
				}
				if got.err != nil {
					t.Fatalf("positive control publish error: %v", got.err)
				}
				if atomic.LoadInt32(&reloads) != 1 {
					t.Fatalf("positive control must reload once: reloads=%d", reloads)
				}
				if atomic.LoadInt32(&verifies) == 0 {
					t.Fatal("positive control must verify connectivity")
				}
				configAfter, err := os.ReadFile(env.livePath)
				if err != nil {
					t.Fatal(err)
				}
				if string(configAfter) == string(configBefore) {
					t.Fatal("positive control did not replace config.dae")
				}
				backupAfter, err := os.ReadFile(env.prevPath)
				if err != nil {
					t.Fatalf("positive control must write previous.dae backup: %v", err)
				}
				if string(backupAfter) != string(configBefore) {
					t.Fatal("positive control backup must contain verified original config")
				}
				return
			}

			assertSliceALocalBackupAndTemps(t, env.dir, env.prevPath, sentinel)
			if got.err != nil {
				t.Fatalf("deferred publish must return nil error: %v", got.err)
			}
			if got.res.DeferredReason != tc.wantReason {
				t.Fatalf("FinalCommitCheck reason=%q want=%q", got.res.DeferredReason, tc.wantReason)
			}
			if out.ok || out.reason != tc.wantReason {
				t.Fatalf("auto publish must defer with %q: out=%+v", tc.wantReason, out)
			}
			if st.PublishDeferredReason != tc.wantReason || st.LastAutoPublishAt != "" {
				t.Fatalf("deferred state wrong: %+v", st)
			}
			if atomic.LoadInt32(&reloads) != 0 {
				t.Fatalf("deferred gate must not reload dae: reloads=%d", reloads)
			}
			if atomic.LoadInt32(&verifies) != 0 {
				t.Fatalf("deferred gate must not verify connectivity: verifies=%d", verifies)
			}
			configAfter, err := os.ReadFile(env.livePath)
			if err != nil {
				t.Fatalf("live config must remain present: %v", err)
			}
			if string(configAfter) != string(configBefore) {
				t.Fatal("deferred gate overwrote live config")
			}
		})
	}
}
