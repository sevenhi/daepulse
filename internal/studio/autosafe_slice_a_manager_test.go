package studio

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

type sliceAManagerMockEnv struct {
	env         *sliceARealEnv
	dep         *commandDeployer
	script      string
	logPath     string
	counterPath string
	enteredPath string
	releasePath string
	stageNext   string
	stageSHA    string
	prevPath    string
	reloads     int32
	verifies    int32
}

func newSliceAManagerMockEnv(t *testing.T, baseNow time.Time, windowTimes []time.Time, nowFn func() time.Time, blockNth int) *sliceAManagerMockEnv {
	t.Helper()
	m := &sliceAManagerMockEnv{}
	reloader := func(context.Context, string) error {
		atomic.AddInt32(&m.reloads, 1)
		return nil
	}
	verifier := sliceADefaultVerifier(&m.verifies)
	env := newSliceARealAutoEnv(t, baseNow, windowTimes, reloader, verifier, nowFn)
	env.prepareRollbackSnapshot(t)
	m.env = env
	m.prevPath = env.prevPath
	m.script = filepath.Join(env.dir, "dae-manager-mock.sh")
	m.logPath = filepath.Join(env.dir, "mgr-mock.log")
	m.counterPath = filepath.Join(env.dir, "mgr-rollback-status.count")
	m.enteredPath = filepath.Join(env.dir, "mgr-rollback-status.entered")
	m.releasePath = filepath.Join(env.dir, "mgr-rollback-status.release")
	m.stageNext = filepath.Join(env.dir, "dae-next-stage.dae")
	m.stageSHA = filepath.Join(env.dir, "dae-stage.sha256")
	script := `#!/bin/sh
echo "$1" >> "$SA_MOCK_LOG"
case "$1" in
  rollback-status)
    n=0
    if [ -f "$SA_MOCK_COUNT" ]; then
      n=$(cat "$SA_MOCK_COUNT")
    fi
    n=$((n + 1))
    echo "$n" > "$SA_MOCK_COUNT"
    if [ "$SA_MOCK_BLOCK_NTH" = "$n" ]; then
      : > "$SA_MOCK_ENTERED"
      i=0
      while [ ! -f "$SA_MOCK_RELEASE" ] && [ "$i" -lt 160 ]; do
        sleep 0.05
        i=$((i + 1))
      done
    fi
    echo "Rollback status: SYNCED (mock)"
    echo "Live SHA: $(sha256sum "$SA_MOCK_CFG" | awk '{print $1}')"
    echo "Prev SHA: $(sha256sum "$SA_MOCK_PREV" | awk '{print $1}')"
    ;;
  apply)
    cp "$SA_MOCK_STAGE" "$SA_MOCK_CFG"
    echo "applied"
    ;;
  rollback)
    cp "$SA_MOCK_PREV" "$SA_MOCK_CFG"
    echo "rolled back"
    ;;
  *)
    echo "unknown subcommand: $1" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(m.script, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SA_MOCK_LOG", m.logPath)
	t.Setenv("SA_MOCK_COUNT", m.counterPath)
	t.Setenv("SA_MOCK_ENTERED", m.enteredPath)
	t.Setenv("SA_MOCK_RELEASE", m.releasePath)
	t.Setenv("SA_MOCK_CFG", env.livePath)
	t.Setenv("SA_MOCK_PREV", m.prevPath)
	t.Setenv("SA_MOCK_STAGE", m.stageNext)
	t.Setenv("SA_MOCK_BLOCK_NTH", strconv.Itoa(blockNth))
	cfg := config.StudioConfig{
		DeployMode:    "local",
		ConfigPath:    env.livePath,
		ManagerScript: m.script,
	}
	realDep := NewDeployer(cfg, WithDataDir(env.dir), WithReloader(reloader), WithVerifier(verifier))
	dep, ok := realDep.(*commandDeployer)
	if !ok {
		t.Fatalf("unexpected deployer type %T", realDep)
	}
	dep.stageNextPath = m.stageNext
	dep.stageSHAPath = m.stageSHA
	m.dep = dep
	wrapper := &sliceAObservedDeployer{Deployer: realDep, publishCalled: make(chan struct{})}
	env.realDep = realDep
	env.wrapper = wrapper
	env.svc.SetDeployer(wrapper)
	return m
}

func sliceAWaitFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for barrier file %s", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func sliceALogCount(path, want string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == want {
			count++
		}
	}
	return count
}

func assertSliceAManagerNoMutation(t *testing.T, m *sliceAManagerMockEnv, configBefore []byte, infoBefore os.FileInfo) {
	t.Helper()
	for _, path := range []string{m.stageNext, m.stageSHA} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("refused manager publish must not stage %s: err=%v", path, err)
		}
	}
	if got := sliceALogCount(m.logPath, "apply"); got != 0 {
		t.Fatalf("refused manager publish must not apply: apply count=%d", got)
	}
	if got := sliceALogCount(m.logPath, "rollback"); got != 0 {
		t.Fatalf("refused manager publish must not rollback: rollback count=%d", got)
	}
	if got := atomic.LoadInt32(&m.reloads); got != 0 {
		t.Fatalf("refused manager publish must not reload dae: reloads=%d", got)
	}
	if got := atomic.LoadInt32(&m.verifies); got != 0 {
		t.Fatalf("refused manager publish must not verify or apply: verifies=%d", got)
	}
	configAfter, err := os.ReadFile(m.env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configAfter) != string(configBefore) {
		t.Fatal("refused manager publish changed config.dae")
	}
	infoAfter, err := os.Stat(m.env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) || infoAfter.Size() != infoBefore.Size() {
		t.Fatal("refused manager publish wrote config.dae")
	}
	temps, _ := filepath.Glob(filepath.Join(m.env.dir, ".daepulse-next-*"))
	if len(temps) != 0 {
		t.Fatalf("refused manager publish left temp files: %v", temps)
	}
}

func TestSliceAManagerPreCommitCheckAfterBlockingRollbackStatus(t *testing.T) {
	ctx := context.Background()
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	baseBlackout := time.Date(2026, 12, 26, 11, 29, 59, 0, time.UTC)
	baseNormal := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	cases := []struct {
		name            string
		baseNow         time.Time
		windows         []time.Time
		mutate          func(t *testing.T, m *sliceAManagerMockEnv, setNow func(time.Time), baseNow time.Time)
		wantReason      string
		wantPaused      bool
		wantPauseReason string
	}{
		{
			name:    "blackout_crosses_during_rollback_status",
			baseNow: baseBlackout,
			windows: []time.Time{peak1, peak2, baseBlackout},
			mutate: func(t *testing.T, _ *sliceAManagerMockEnv, setNow func(time.Time), baseNow time.Time) {
				setNow(baseNow.Add(2 * time.Second)) // 19:29:59 -> 19:30:01 Asia/Shanghai
			},
			wantReason: "in_blackout_window",
		},
		{
			name:    "72h_plus_1s_crosses_during_rollback_status",
			baseNow: baseNormal,
			windows: []time.Time{baseNormal.Add(-72 * time.Hour), baseNormal.Add(-time.Hour), baseNormal},
			mutate: func(t *testing.T, _ *sliceAManagerMockEnv, setNow func(time.Time), baseNow time.Time) {
				setNow(baseNow.Add(time.Second))
			},
			wantReason: "evidence_changed",
		},
		{
			name:    "auto_paused_set_during_rollback_status",
			baseNow: baseNormal,
			windows: []time.Time{peak1, peak2, baseNormal},
			mutate: func(t *testing.T, m *sliceAManagerMockEnv, _ func(time.Time), _ time.Time) {
				if err := m.env.svc.State().Update(func(st *StudioState) {
					st.AutoPaused = true
					st.AutoPauseReason = "concurrent pause"
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantReason:      "auto_paused",
			wantPaused:      true,
			wantPauseReason: "concurrent pause",
		},
		{
			name:    "pause_then_resume_during_rollback_status",
			baseNow: baseNormal,
			windows: []time.Time{peak1, peak2, baseNormal},
			mutate: func(t *testing.T, m *sliceAManagerMockEnv, _ func(time.Time), _ time.Time) {
				if err := m.env.svc.State().Update(func(st *StudioState) {
					st.AutoPaused = true
					st.AutoPauseReason = "temporary pause"
				}); err != nil {
					t.Fatal(err)
				}
				if err := m.env.svc.State().Update(func(st *StudioState) {
					st.AutoPaused = false
					st.AutoPauseReason = ""
				}); err != nil {
					t.Fatal(err)
				}
			},
			wantReason: "auto_state_changed",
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
			m := newSliceAManagerMockEnv(t, tc.baseNow, tc.windows, nowFn, 3)
			t.Cleanup(func() { _ = os.WriteFile(m.releasePath, []byte("release"), 0o600) })
			configBefore, err := os.ReadFile(m.env.livePath)
			if err != nil {
				t.Fatal(err)
			}
			infoBefore, err := os.Stat(m.env.livePath)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct {
				ok     bool
				reason string
			}, 1)
			go func() {
				ok, reason := m.env.svc.MaybeAutoPublish(ctx, m.env.run)
				done <- struct {
					ok     bool
					reason string
				}{ok, reason}
			}()
			sliceAWaitFile(t, m.enteredPath, 8*time.Second)
			countRaw, err := os.ReadFile(m.counterPath)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(countRaw)); got != "3" {
				t.Fatalf("blocking barrier must be the manager publishWithManager rollback-status call: count=%q", got)
			}
			tc.mutate(t, m, setNow, tc.baseNow)
			if err := os.WriteFile(m.releasePath, []byte("release"), 0o600); err != nil {
				t.Fatal(err)
			}
			var res struct {
				ok     bool
				reason string
			}
			select {
			case res = <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("auto-publish did not return after rollback-status release")
			}
			if res.ok || res.reason != tc.wantReason {
				t.Fatalf("manager barrier case must defer with %q: ok=%v reason=%q", tc.wantReason, res.ok, res.reason)
			}
			assertSliceAManagerNoMutation(t, m, configBefore, infoBefore)
			st := m.env.svc.State().Get()
			if st.AutoPaused != tc.wantPaused {
				t.Fatalf("AutoPaused must be %v after refusal: %+v", tc.wantPaused, st)
			}
			if tc.wantPauseReason != "" && st.AutoPauseReason != tc.wantPauseReason {
				t.Fatalf("concurrent AutoPauseReason overwritten: %+v", st)
			}
			if st.PublishDeferredReason != tc.wantReason {
				t.Fatalf("deferred reason not recorded: %+v", st)
			}
			if st.LastAutoPublishAt != "" {
				t.Fatalf("refused manager publish recorded a publish time: %+v", st)
			}
		})
	}
}

func TestSliceAManagerPublishPositiveControl(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	m := newSliceAManagerMockEnv(t, baseNow, []time.Time{peak1, peak2, baseNow}, func() time.Time { return baseNow }, 0)
	configBefore, err := os.ReadFile(m.env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	ok, reason := m.env.svc.MaybeAutoPublish(ctx, m.env.run)
	if !ok {
		t.Fatalf("manager positive control must publish: reason=%q", reason)
	}
	if got := sliceALogCount(m.logPath, "apply"); got != 1 {
		t.Fatalf("manager positive control must apply exactly once: apply count=%d", got)
	}
	if got := sliceALogCount(m.logPath, "rollback"); got != 0 {
		t.Fatalf("manager positive control must not rollback: rollback count=%d", got)
	}
	if got := atomic.LoadInt32(&m.verifies); got == 0 {
		t.Fatal("manager positive control must verify connectivity")
	}
	stageData, err := os.ReadFile(m.stageNext)
	if err != nil {
		t.Fatalf("manager positive control must stage candidate: %v", err)
	}
	if len(stageData) == 0 || !strings.Contains(string(stageData), "better") {
		t.Fatalf("staged candidate content wrong: %q", string(stageData))
	}
	stageSHA, err := os.ReadFile(m.stageSHA)
	if err != nil || strings.TrimSpace(string(stageSHA)) == "" {
		t.Fatalf("manager positive control must write stage sha256: data=%q err=%v", string(stageSHA), err)
	}
	configAfter, err := os.ReadFile(m.env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configAfter) == string(configBefore) || !strings.Contains(string(configAfter), "better") {
		t.Fatal("manager positive control did not apply staged candidate to config.dae")
	}
	if got := atomic.LoadInt32(&m.reloads); got != 0 {
		t.Fatalf("manager path must not invoke local reloader: reloads=%d", got)
	}
	st := m.env.svc.State().Get()
	if st.AutoPaused || st.PublishDeferredReason != "" || st.LastAutoPublishAt == "" {
		t.Fatalf("manager positive control state wrong: %+v", st)
	}
	if st.LastDeploy == nil || !st.LastDeploy.OK || st.LastDeploy.Trigger != "auto_safe" {
		t.Fatalf("manager positive control deploy result missing: %+v", st.LastDeploy)
	}
}

func TestSliceAManagerRollbackUnblocked(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC) // 19:30 Asia/Shanghai blackout
	peak1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	peak2 := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	m := newSliceAManagerMockEnv(t, baseNow, []time.Time{peak1, peak2, baseNow}, func() time.Time { return baseNow }, 0)
	prevCfg := "global { log_level: warn } # rollback-control-marker\n"
	if err := os.WriteFile(m.prevPath, []byte(prevCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.env.svc.State().Update(func(st *StudioState) {
		st.AutoPaused = true
		st.AutoPauseReason = "manual pause"
	}); err != nil {
		t.Fatal(err)
	}
	res, err := m.env.svc.Rollback(ctx)
	if err != nil || !res.OK || !res.RolledBack {
		t.Fatalf("rollback must remain unblocked: res=%+v err=%v", res, err)
	}
	if got := sliceALogCount(m.logPath, "rollback"); got != 1 {
		t.Fatalf("rollback control must invoke manager rollback once: rollback count=%d", got)
	}
	if got := sliceALogCount(m.logPath, "apply"); got != 0 {
		t.Fatalf("rollback control must not apply: apply count=%d", got)
	}
	configAfter, err := os.ReadFile(m.env.livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(configAfter) != prevCfg {
		t.Fatalf("rollback control did not restore previous config: %q", string(configAfter))
	}
	st := m.env.svc.State().Get()
	if !st.AutoPaused || st.AutoPauseReason != "manual pause" {
		t.Fatalf("rollback control must preserve concurrent pause state: %+v", st)
	}
}
