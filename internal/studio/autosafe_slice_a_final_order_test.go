package studio

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/quality"
)

func newSliceAValidateMarker(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "validate.done")
	script := `#!/bin/sh
case "$1" in
  validate)
    : > "$SA_VAL_MARKER"
    ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "dae"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SA_VAL_MARKER", marker)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return marker
}

func TestSliceALocalFinalOrderProviderBarrierAfterValidate(t *testing.T) {
	ctx := context.Background()
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	baseNormal := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	baseBlackout := time.Date(2026, 12, 26, 11, 29, 59, 0, time.UTC)
	extCfg := "global { log_level: warn } # external-during-post-validate-provider\n"
	cases := []struct {
		name          string
		baseNow       time.Time
		windows       []time.Time
		advance       time.Duration
		mutate        func(t *testing.T, env *sliceARealEnv)
		wantOK        bool
		wantReason    string
		targetWant    string // "published" | "original" | "external" | "absent"
		wantExtConfig string
	}{
		{
			name:    "external_modify_during_post_validate_provider",
			baseNow: baseNormal,
			windows: []time.Time{peak1, peak2, baseNormal},
			mutate: func(t *testing.T, env *sliceARealEnv) {
				if err := os.WriteFile(env.livePath, []byte(extCfg), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantReason:    autoPublishDeferredLiveConfigChanged,
			targetWant:    "external",
			wantExtConfig: extCfg,
		},
		{
			name:    "external_delete_during_post_validate_provider",
			baseNow: baseNormal,
			windows: []time.Time{peak1, peak2, baseNormal},
			mutate: func(t *testing.T, env *sliceARealEnv) {
				if err := os.Remove(env.livePath); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: autoPublishDeferredLiveConfigChanged,
			targetWant: "absent",
		},
		{
			name:       "normal_publish_positive_control_after_validate_provider",
			baseNow:    baseNormal,
			windows:    []time.Time{peak1, peak2, baseNormal},
			wantOK:     true,
			targetWant: "published",
		},
		{
			name:       "blackout_crosses_during_post_validate_provider",
			baseNow:    baseBlackout,
			windows:    []time.Time{peak1, peak2, baseBlackout},
			advance:    2 * time.Second, // 19:29:59 -> 19:30:01 Asia/Shanghai
			wantReason: autoPublishDeferredBlackout,
			targetWant: "original",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var clockMu sync.Mutex
			current := tc.baseNow
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return current
			}
			setNow := func(ts time.Time) {
				clockMu.Lock()
				current = ts
				clockMu.Unlock()
			}
			var reloads, verifies int32
			reloader := func(context.Context, string) error {
				atomic.AddInt32(&reloads, 1)
				return nil
			}
			env := newSliceARealAutoEnv(t, tc.baseNow, tc.windows, reloader, sliceADefaultVerifier(&verifies), nowFn)
			sentinel := writeSliceASentinelBackup(t, env.prevPath)
			marker := newSliceAValidateMarker(t)

			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			doRelease := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(doRelease)
			var blocked atomic.Bool
			var providerCalls int32
			env.qm.SetLiveGroupProvider(func() map[string][]quality.LiveMemberInfo {
				atomic.AddInt32(&providerCalls, 1)
				if _, err := os.Stat(marker); err == nil && blocked.CompareAndSwap(false, true) {
					close(entered)
					<-release
				}
				return map[string][]quality.LiveMemberInfo{"ai_service": {{Name: "protected"}, {Name: "incumbent"}, {Name: "keep"}}}
			})

			configBefore, err := os.ReadFile(env.livePath)
			if err != nil {
				t.Fatal(err)
			}
			infoBefore, err := os.Stat(env.livePath)
			if err != nil {
				t.Fatal(err)
			}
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
			select {
			case <-entered:
			case <-time.After(8 * time.Second):
				t.Fatal("post-validate LiveGroupProvider barrier was not reached")
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("provider barrier must run after validate completes: %v", err)
			}
			callsAtBarrier := atomic.LoadInt32(&providerCalls)
			if tc.advance > 0 {
				setNow(tc.baseNow.Add(tc.advance))
			}
			if tc.mutate != nil {
				tc.mutate(t, env)
			}
			doRelease()

			var res struct {
				ok     bool
				reason string
			}
			select {
			case res = <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("auto publish did not return after post-validate provider release")
			}
			if got := atomic.LoadInt32(&providerCalls); got != callsAtBarrier {
				t.Fatalf("no LiveGroupProvider query may run after the final target check: calls=%d barrier=%d", got, callsAtBarrier)
			}
			st := env.svc.State().Get()
			if st.AutoPaused {
				t.Fatalf("refused/positive ordering case must not set AutoPaused: %+v", st)
			}
			if tc.wantOK {
				if !res.ok {
					t.Fatalf("positive control must publish cleanly: reason=%q", res.reason)
				}
				if got := atomic.LoadInt32(&reloads); got != 1 {
					t.Fatalf("positive control must reload once: reloads=%d", got)
				}
				if got := atomic.LoadInt32(&verifies); got == 0 {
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
				if st.PublishDeferredReason != "" || st.LastAutoPublishAt == "" {
					t.Fatalf("positive control state wrong: %+v", st)
				}
				if st.LastDeploy == nil || !st.LastDeploy.OK || st.LastDeploy.Trigger != "auto_safe" {
					t.Fatalf("positive control deploy result missing: %+v", st.LastDeploy)
				}
				return
			}
			if res.ok || res.reason != tc.wantReason {
				t.Fatalf("ordering case must defer with %q: ok=%v reason=%q", tc.wantReason, res.ok, res.reason)
			}
			if got := atomic.LoadInt32(&reloads); got != 0 {
				t.Fatalf("refused ordering case must not reload: reloads=%d", got)
			}
			if got := atomic.LoadInt32(&verifies); got != 0 {
				t.Fatalf("refused ordering case must not verify: verifies=%d", got)
			}
			switch tc.targetWant {
			case "external":
				got, err := os.ReadFile(env.livePath)
				if err != nil {
					t.Fatalf("external target must remain present: %v", err)
				}
				if string(got) != tc.wantExtConfig {
					t.Fatalf("external target overwritten: got %q want %q", string(got), tc.wantExtConfig)
				}
			case "absent":
				if _, err := os.Stat(env.livePath); !os.IsNotExist(err) {
					t.Fatalf("deleted target must remain absent: err=%v", err)
				}
			case "original":
				got, err := os.ReadFile(env.livePath)
				if err != nil {
					t.Fatalf("original target must remain present: %v", err)
				}
				if string(got) != string(configBefore) {
					t.Fatal("refused ordering case changed config.dae")
				}
				infoAfter, err := os.Stat(env.livePath)
				if err != nil {
					t.Fatal(err)
				}
				if !infoAfter.ModTime().Equal(infoBefore.ModTime()) || infoAfter.Size() != infoBefore.Size() {
					t.Fatal("refused ordering case rewrote config.dae")
				}
			default:
				t.Fatalf("unexpected targetWant %q", tc.targetWant)
			}
			assertSliceALocalBackupAndTemps(t, env.dir, env.prevPath, sentinel)
			if st.PublishDeferredReason != tc.wantReason {
				t.Fatalf("deferred reason not recorded: %+v", st)
			}
			if st.LastAutoPublishAt != "" {
				t.Fatalf("refused ordering case recorded a publish time: %+v", st)
			}
		})
	}
}
