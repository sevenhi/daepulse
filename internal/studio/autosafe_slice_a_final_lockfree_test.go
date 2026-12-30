package studio

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type sliceAPublishReturn struct {
	res PublishResult
	err error
}

type sliceACaptureDeployer struct {
	Deployer
	resultCh chan sliceAPublishReturn
}

func (d *sliceACaptureDeployer) Publish(ctx context.Context, payload DeployPayload) (PublishResult, error) {
	res, err := d.Deployer.Publish(ctx, payload)
	select {
	case d.resultCh <- sliceAPublishReturn{res: res, err: err}:
	default:
	}
	return res, err
}

// TestSliceALocalFinalCommitGateDefersOnStateWriteLockWithoutStaleOverwrite
// holds the real StateStore write lock at FinalCommitCheck entry (the same
// lock taken by ResumeAuto/StateStore.Update while persisting state.json) and
// externally mutates or deletes the live target after the deployer's final
// target read. FinalCommitCheck must defer immediately without blocking on the
// lock so no stale backup is written and no stale rename recreates/overwrites
// the external target. The positive control must still publish cleanly.
func TestSliceALocalFinalCommitGateDefersOnStateWriteLockWithoutStaleOverwrite(t *testing.T) {
	ctx := context.Background()
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	baseNow := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	extCfg := "global { log_level: warn } # external-after-final-target-read\n"
	cases := []struct {
		name       string
		mutate     func(env *sliceARealEnv) error
		wantOK     bool
		wantReason string
		targetWant string
	}{
		{
			name: "state_write_lock_held_external_modify_A_to_B",
			mutate: func(env *sliceARealEnv) error {
				return os.WriteFile(env.livePath, []byte(extCfg), 0o600)
			},
			wantReason: "auto_state_changed",
			targetWant: "external",
		},
		{
			name: "state_write_lock_held_external_delete",
			mutate: func(env *sliceARealEnv) error {
				return os.Remove(env.livePath)
			},
			wantReason: "auto_state_changed",
			targetWant: "absent",
		},
		{
			name:       "normal_publish_positive_control",
			wantOK:     true,
			targetWant: "published",
		},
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

			var hookCalled, stateLocked atomic.Bool
			var hookErr error
			if tc.mutate != nil {
				cd.afterFinalTargetRead = func() {
					hookCalled.Store(true)
					// Acquire the real StateStore write lock and keep it held
					// across FinalCommitCheck, mimicking ResumeAuto/Update
					// persisting state.json.
					env.svc.state.mu.Lock()
					stateLocked.Store(true)
					hookErr = tc.mutate(env)
				}
			}
			unlockState := func() {
				if stateLocked.CompareAndSwap(true, false) {
					env.svc.state.mu.Unlock()
				}
			}
			t.Cleanup(unlockState)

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
				unlockState()
				t.Fatal("FinalCommitCheck blocked on the held state write lock instead of deferring immediately")
			}
			// The real deployer returned while the state write lock was still
			// held. Release it now so deferred-reason persistence can finish.
			unlockState()
			if hookCalled.Load() != (tc.mutate != nil) {
				t.Fatalf("final target read hook called=%v want=%v", hookCalled.Load(), tc.mutate != nil)
			}
			if hookErr != nil {
				t.Fatalf("external target mutation failed: %v", hookErr)
			}

			var out struct {
				ok     bool
				reason string
			}
			select {
			case out = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("auto publish did not finish after state lock release")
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
				temps, _ := filepath.Glob(filepath.Join(env.dir, ".daepulse-next-*"))
				if len(temps) != 0 {
					t.Fatalf("positive control left temp files: %v", temps)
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
			switch tc.targetWant {
			case "external":
				targetAfter, err := os.ReadFile(env.livePath)
				if err != nil {
					t.Fatalf("external target must remain present: %v", err)
				}
				if string(targetAfter) != extCfg {
					t.Fatalf("external target overwritten: got %q want %q", string(targetAfter), extCfg)
				}
			case "absent":
				if _, err := os.Stat(env.livePath); !os.IsNotExist(err) {
					t.Fatalf("deleted target must remain absent: err=%v", err)
				}
			default:
				t.Fatalf("unexpected targetWant %q", tc.targetWant)
			}
		})
	}
}
