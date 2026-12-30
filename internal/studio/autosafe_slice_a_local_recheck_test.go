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
)

type sliceAValidateBarrier struct {
	dir     string
	entered string
	release string
	log     string
}

func newSliceABlockingValidate(t *testing.T) *sliceAValidateBarrier {
	t.Helper()
	dir := t.TempDir()
	v := &sliceAValidateBarrier{
		dir:     dir,
		entered: filepath.Join(dir, "validate.entered"),
		release: filepath.Join(dir, "validate.release"),
		log:     filepath.Join(dir, "validate.log"),
	}
	script := `#!/bin/sh
case "$1" in
  validate)
    echo "$@" >> "$SA_VAL_BLOCK_LOG"
    : > "$SA_VAL_BLOCK_ENTERED"
    i=0
    while [ ! -f "$SA_VAL_BLOCK_RELEASE" ] && [ "$i" -lt 200 ]; do
      sleep 0.05
      i=$((i + 1))
    done
    ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "dae"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SA_VAL_BLOCK_ENTERED", v.entered)
	t.Setenv("SA_VAL_BLOCK_RELEASE", v.release)
	t.Setenv("SA_VAL_BLOCK_LOG", v.log)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() { _ = os.WriteFile(v.release, []byte("release"), 0o600) })
	return v
}

func (v *sliceAValidateBarrier) releaseNow(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(v.release, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeSliceASentinelBackup(t *testing.T, prevPath string) []byte {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(prevPath), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := []byte("global { # sentinel-backup\n}\n")
	if err := os.WriteFile(prevPath, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	return sentinel
}

func assertSliceALocalBackupAndTemps(t *testing.T, dir, prevPath string, sentinel []byte) {
	t.Helper()
	prevAfter, err := os.ReadFile(prevPath)
	if err != nil {
		t.Fatalf("backup must remain readable: %v", err)
	}
	if string(prevAfter) != string(sentinel) {
		t.Fatalf("backup must remain untouched: got %q want %q", string(prevAfter), string(sentinel))
	}
	temps, _ := filepath.Glob(filepath.Join(dir, ".daepulse-next-*"))
	if len(temps) != 0 {
		t.Fatalf("refused local publish must clean temp files: %v", temps)
	}
}

func TestSliceALocalManualPublishRechecksTargetAfterValidate(t *testing.T) {
	ctx := context.Background()
	oldCfg := "global { log_level: info }\n"
	newCfg := "global { log_level: debug } # candidate\n"
	extCfg := "global { log_level: warn } # external\n"
	cases := []struct {
		name           string
		initialPresent bool
		mutate         func(t *testing.T, target string)
		wantPresent    bool
		wantContent    string
	}{
		{
			name:           "external_modify_a_to_b",
			initialPresent: true,
			mutate: func(t *testing.T, target string) {
				if err := os.WriteFile(target, []byte(extCfg), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantPresent: true,
			wantContent: extCfg,
		},
		{
			name:           "created_when_expected_absent",
			initialPresent: false,
			mutate: func(t *testing.T, target string) {
				if err := os.WriteFile(target, []byte(extCfg), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantPresent: true,
			wantContent: extCfg,
		},
		{
			name:           "deleted_when_expected_present",
			initialPresent: true,
			mutate: func(t *testing.T, target string) {
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "config.dae")
			dataDir := filepath.Join(dir, "data")
			prevPath := filepath.Join(dataDir, "studio", "previous.dae")
			sentinel := writeSliceASentinelBackup(t, prevPath)
			expectedSHA := ""
			if tc.initialPresent {
				if err := os.WriteFile(target, []byte(oldCfg), 0o600); err != nil {
					t.Fatal(err)
				}
				expectedSHA = sha256Short([]byte(oldCfg))
			}
			var reloads, verifies int32
			v := newSliceABlockingValidate(t)
			d := NewDeployer(config.StudioConfig{
				DeployMode:    "local",
				ConfigPath:    target,
				ManagerScript: filepath.Join(dir, "missing-manager.sh"),
			},
				WithDataDir(dataDir),
				WithReloader(func(context.Context, string) error {
					atomic.AddInt32(&reloads, 1)
					return nil
				}),
				WithVerifier(sliceADefaultVerifier(&verifies)),
			).(*commandDeployer)
			done := make(chan struct {
				res PublishResult
				err error
			}, 1)
			go func() {
				res, err := d.Publish(ctx, DeployPayload{
					ConfigMode:      "existing_layered",
					Trigger:         "manual",
					FullConfig:      newCfg,
					ExpectedLiveSHA: expectedSHA,
				})
				done <- struct {
					res PublishResult
					err error
				}{res, err}
			}()
			sliceAWaitFile(t, v.entered, 8*time.Second)
			tc.mutate(t, target)
			v.releaseNow(t)
			var out struct {
				res PublishResult
				err error
			}
			select {
			case out = <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("manual publish did not return after validate release")
			}
			if out.err == nil || !strings.Contains(out.err.Error(), "本地配置已变化") {
				t.Fatalf("manual publish must reject post-validate target change: res=%+v err=%v", out.res, out.err)
			}
			if !strings.Contains(out.res.Message, "本地配置已变化") {
				t.Fatalf("manual publish refusal message wrong: %+v", out.res)
			}
			if out.res.DeferredReason != autoPublishDeferredLiveConfigChanged {
				t.Fatalf("manual drift must be marked as config-drift deferral: %+v", out.res)
			}
			for _, step := range out.res.Steps {
				if step.Name == "backup" || step.Name == "write_config" || step.Name == "reload_dae" {
					t.Fatalf("refused manual publish must not mutate: step=%+v", step)
				}
			}
			got, err := os.ReadFile(target)
			if tc.wantPresent {
				if err != nil {
					t.Fatalf("external target must remain present: %v", err)
				}
				if string(got) != tc.wantContent {
					t.Fatalf("external target overwritten: got %q want %q", string(got), tc.wantContent)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("deleted target must remain absent: err=%v", err)
			}
			assertSliceALocalBackupAndTemps(t, dir, prevPath, sentinel)
			if got := atomic.LoadInt32(&reloads); got != 0 {
				t.Fatalf("refused manual publish must not reload: reloads=%d", got)
			}
			if got := atomic.LoadInt32(&verifies); got != 0 {
				t.Fatalf("refused manual publish must not verify: verifies=%d", got)
			}
		})
	}
}

func TestSliceALocalAutoPublishRechecksTargetAfterValidate(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	extCfg := "global { log_level: warn } # auto-external\n"
	var reloads, verifies int32
	reloader := func(context.Context, string) error {
		atomic.AddInt32(&reloads, 1)
		return nil
	}
	env := newSliceARealAutoEnv(t, baseNow, []time.Time{peak1, peak2, baseNow}, reloader, sliceADefaultVerifier(&verifies), func() time.Time { return baseNow })
	sentinel := writeSliceASentinelBackup(t, env.prevPath)
	v := newSliceABlockingValidate(t)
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
	sliceAWaitFile(t, v.entered, 8*time.Second)
	if err := os.WriteFile(env.livePath, []byte(extCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	v.releaseNow(t)
	var res struct {
		ok     bool
		reason string
	}
	select {
	case res = <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("auto publish did not return after validate release")
	}
	if res.ok || res.reason != autoPublishDeferredLiveConfigChanged {
		t.Fatalf("auto publish must defer drift with %q: ok=%v reason=%q", autoPublishDeferredLiveConfigChanged, res.ok, res.reason)
	}
	configAfter, err := os.ReadFile(env.livePath)
	if err != nil {
		t.Fatalf("external target must remain present: %v", err)
	}
	if string(configAfter) != extCfg {
		t.Fatalf("external target overwritten: got %q want %q", string(configAfter), extCfg)
	}
	assertSliceALocalBackupAndTemps(t, env.dir, env.prevPath, sentinel)
	if got := atomic.LoadInt32(&reloads); got != 0 {
		t.Fatalf("refused auto publish must not reload: reloads=%d", got)
	}
	if got := atomic.LoadInt32(&verifies); got != 0 {
		t.Fatalf("refused auto publish must not verify: verifies=%d", got)
	}
	st := env.svc.State().Get()
	if st.AutoPaused {
		t.Fatalf("config drift must not trip AutoPaused: %+v", st)
	}
	if st.PublishDeferredReason != autoPublishDeferredLiveConfigChanged {
		t.Fatalf("config drift deferred reason not recorded: %+v", st)
	}
	if st.LastAutoPublishAt != "" {
		t.Fatalf("refused auto publish recorded a publish time: %+v", st)
	}
}

func TestSliceALocalAutoPublishRechecksGateAfterValidate(t *testing.T) {
	ctx := context.Background()
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	baseNormal := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	baseBlackout := time.Date(2026, 12, 26, 11, 29, 59, 0, time.UTC)
	cases := []struct {
		name       string
		baseNow    time.Time
		windows    []time.Time
		mutate     func(t *testing.T, env *sliceARealEnv, setNow func(time.Time))
		wantReason string
	}{
		{
			name:    "blackout_crosses_during_validate",
			baseNow: baseBlackout,
			windows: []time.Time{peak1, peak2, baseBlackout},
			mutate: func(_ *testing.T, _ *sliceARealEnv, setNow func(time.Time)) {
				setNow(baseBlackout.Add(2 * time.Second)) // 19:29:59 -> 19:30:01 Asia/Shanghai
			},
			wantReason: "in_blackout_window",
		},
		{
			name:    "policy_disabled_during_validate",
			baseNow: baseNormal,
			windows: []time.Time{peak1, peak2, baseNormal},
			mutate: func(t *testing.T, env *sliceARealEnv, _ func(time.Time)) {
				pol := env.qm.Store().Policy()
				pol.Enabled = false
				if err := env.qm.Store().SavePolicy(pol); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "policy_disabled",
		},
		{
			name:    "publish_mode_manual_during_validate",
			baseNow: baseNormal,
			windows: []time.Time{peak1, peak2, baseNormal},
			mutate: func(t *testing.T, env *sliceARealEnv, _ func(time.Time)) {
				pol := env.qm.Store().Policy()
				pol.PublishMode = "manual"
				if err := env.qm.Store().SavePolicy(pol); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "publish_mode_not_auto_safe",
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
			v := newSliceABlockingValidate(t)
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
			sliceAWaitFile(t, v.entered, 8*time.Second)
			tc.mutate(t, env, setNow)
			v.releaseNow(t)
			var res struct {
				ok     bool
				reason string
			}
			select {
			case res = <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("auto publish did not return after validate release")
			}
			if res.ok || res.reason != tc.wantReason {
				t.Fatalf("post-validate gate must defer with %q: ok=%v reason=%q", tc.wantReason, res.ok, res.reason)
			}
			configAfter, err := os.ReadFile(env.livePath)
			if err != nil {
				t.Fatal(err)
			}
			if string(configAfter) != string(configBefore) {
				t.Fatal("deferred auto publish changed config.dae")
			}
			infoAfter, err := os.Stat(env.livePath)
			if err != nil {
				t.Fatal(err)
			}
			if !infoAfter.ModTime().Equal(infoBefore.ModTime()) || infoAfter.Size() != infoBefore.Size() {
				t.Fatal("deferred auto publish rewrote config.dae")
			}
			assertSliceALocalBackupAndTemps(t, env.dir, env.prevPath, sentinel)
			if got := atomic.LoadInt32(&reloads); got != 0 {
				t.Fatalf("deferred auto publish must not reload: reloads=%d", got)
			}
			if got := atomic.LoadInt32(&verifies); got != 0 {
				t.Fatalf("deferred auto publish must not verify: verifies=%d", got)
			}
			st := env.svc.State().Get()
			if st.AutoPaused {
				t.Fatalf("deferred auto publish must not set AutoPaused: %+v", st)
			}
			if st.PublishDeferredReason != tc.wantReason {
				t.Fatalf("deferred reason not recorded: %+v", st)
			}
			if st.LastAutoPublishAt != "" {
				t.Fatalf("deferred auto publish recorded a publish time: %+v", st)
			}
		})
	}
}
