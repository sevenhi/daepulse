package studio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
	"github.com/sevenhi/daepulse/internal/quality"
)

func sha12(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:12]
}

func TestManagerPublishAndAutoRollback(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	prevFile := filepath.Join(dir, "previous.dae")
	stageFile := filepath.Join(dir, "dae-next.dae")
	mgrFile := filepath.Join(dir, "dae-manager.sh")
	logFile := filepath.Join(dir, "mgr.log")

	oldCfg := "global { log_level: info }\n"
	prevCfg := "global { log_level: warn }\n"
	newCfg := "global { log_level: debug }\n"
	_ = os.WriteFile(cfgFile, []byte(oldCfg), 0o600)
	_ = os.WriteFile(prevFile, []byte(prevCfg), 0o600)
	_ = os.WriteFile(stageFile, []byte(newCfg), 0o600)

	// Mock dae-manager.sh supporting rollback-status, apply, rollback
	script := `#!/bin/sh
echo "$1" >> "` + logFile + `"
CFG="` + cfgFile + `"
PREV="` + prevFile + `"
case "$1" in
  rollback-status)
    echo "Rollback status: SYNCED (mock)"
    echo "Live SHA: $(sha256sum "$CFG" | awk '{print $1}')"
    echo "Prev SHA: $(sha256sum "$PREV" | awk '{print $1}')"
    ;;
  apply)
    cp "$CFG" "$PREV"
    echo "applied" > "$CFG"
    echo "Reload requested; local API OK."
    ;;
  rollback)
    cp "$PREV" "$CFG"
    echo "Rolled back."
    ;;
esac
`
	_ = os.WriteFile(mgrFile, []byte(script), 0o755)

	// Override stage via local deployer pointing to temp files
	// Test publishWithManager directly by mocking stage via local write & verifier fail
	cfg := config.StudioConfig{
		DeployMode:    "local",
		ConfigPath:    cfgFile,
		ManagerScript: mgrFile,
	}

	failVerifier := func(context.Context) ([]StepResult, bool) {
		return []StepResult{{Name: "global_proxy", Status: "fail", Detail: "timeout"}}, false
	}

	d := NewDeployer(cfg, WithDataDir(dir), WithVerifier(failVerifier)).(*commandDeployer)
	// Test Rollback happy path (SYNCED)
	rbRes, err := d.Rollback(context.Background())
	if err != nil || !rbRes.OK || !rbRes.RolledBack {
		t.Fatalf("expected rollback OK, got res=%+v err=%v", rbRes, err)
	}
	after, _ := os.ReadFile(cfgFile)
	if string(after) != prevCfg {
		t.Fatalf("expected config restored to prevCfg, got %q", string(after))
	}

	// STALE baseline should block Rollback, while NOT blocking publishWithManager
	staleMgrFile := filepath.Join(dir, "dae-manager-stale.sh")
	staleScript := `#!/bin/sh
echo "$1" >> "` + logFile + `"
CFG="` + cfgFile + `"
PREV="` + prevFile + `"
case "$1" in
  rollback-status)
    echo "Rollback status: STALE (mock)"
    echo "Live SHA: $(sha256sum "$CFG" | awk '{print $1}')"
    echo "Prev SHA: $(sha256sum "$PREV" | awk '{print $1}')"
    ;;
  apply)
    cp "$CFG" "$PREV"
    echo "applied" > "$CFG"
    echo "Reload requested; local API OK."
    ;;
  rollback)
    cp "$PREV" "$CFG"
    echo "Rolled back."
    ;;
esac
`
	_ = os.WriteFile(staleMgrFile, []byte(staleScript), 0o755)
	dStale := NewDeployer(config.StudioConfig{
		DeployMode:    "local",
		ConfigPath:    cfgFile,
		ManagerScript: staleMgrFile,
	}, WithDataDir(dir), WithVerifier(failVerifier)).(*commandDeployer)
	if _, err := dStale.Rollback(context.Background()); err == nil || !strings.Contains(err.Error(), "STALE") {
		t.Fatalf("expected Rollback rejected on STALE, got err=%v", err)
	}
	// Verify publishWithManager proceeds past STALE baseline check (fails at stage_validate, not rollback_status)
	pubStale, err := dStale.publishWithManager(context.Background(), DeployPayload{
		ConfigMode: "existing_layered",
		Trigger:    "manual",
		FullConfig: newCfg,
	}, PublishResult{Mode: "local"})
	if err == nil {
		// In case staging somehow succeeded in test env, ensure rollback_status wasn't failed
	}
	if len(pubStale.Steps) == 0 || pubStale.Steps[0].Name != "rollback_status" || pubStale.Steps[0].Status != "ok" {
		t.Fatalf("expected publishWithManager to record ok rollback_status even on STALE, got steps=%+v err=%v", pubStale.Steps, err)
	}

	// Test local fresh_managed publish with failing verifier -> auto-rollback restores oldCfg
	_ = os.Remove(mgrFile) // trigger standalone local mode
	_ = os.WriteFile(cfgFile, []byte(oldCfg), 0o600)
	fakeBinDir := t.TempDir()
	fakeDAE := filepath.Join(fakeBinDir, "dae")
	_ = os.WriteFile(fakeDAE, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	t.Setenv("PATH", fakeBinDir+":"+os.Getenv("PATH"))

	noopReloader := func(context.Context, string) error { return nil }
	dFresh := NewDeployer(cfg, WithDataDir(dir), WithVerifier(failVerifier), WithReloader(noopReloader))
	pubRes, err := dFresh.Publish(context.Background(), DeployPayload{
		ConfigMode: "fresh_managed",
		Trigger:    "manual",
		FullConfig: newCfg,
	})
	if err == nil || pubRes.RolledBack || pubRes.Steps[len(pubRes.Steps)-1].Status != "fail" {
		t.Fatalf("failed recovery verification must not report healthy rollback, got res=%+v err=%v", pubRes, err)
	}
	restored, _ := os.ReadFile(cfgFile)
	if string(restored) != oldCfg {
		t.Fatalf("expected oldCfg restored (%s), got %q", sha12(oldCfg), string(restored))
	}
}

func TestAutoSafePauseAndResume(t *testing.T) {
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := qm.Store().Policy()
	pol.PublishMode = "auto_safe"
	pol.BlackoutWindows = []string{}
	_ = qm.Store().SavePolicy(pol)

	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	if err := svc.State().Update(func(st *StudioState) {
		st.AutoPaused = true
		st.AutoPauseReason = "previous auto-rollback"
	}); err != nil {
		t.Fatal(err)
	}

	ok, reason := svc.MaybeAutoPublish(context.Background(), quality.QualityRun{})
	if ok || !strings.Contains(reason, "auto_paused") {
		t.Fatalf("expected auto_safe blocked while paused, got ok=%v reason=%q", ok, reason)
	}
	if err := svc.ResumeAuto(); err != nil {
		t.Fatal(err)
	}
	if svc.State().Get().AutoPaused {
		t.Fatal("expected AutoPaused=false after ResumeAuto")
	}
}

func TestFreshPublishAutoSyncsAPISecret(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.dae")
	oldCfg := "api {\n    enabled: true\n    listen: '127.0.0.1:9527'\n    secret: 'oldsecret'\n}\n"
	newCfg := "api {\n    enabled: true\n    listen: '127.0.0.1:9527'\n    secret: '0123456789abcdef0123456789abcdef'\n}\n"
	if err := os.WriteFile(cfgFile, []byte(oldCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeBinDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(fakeBinDir, "dae"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBinDir+":"+os.Getenv("PATH"))

	daeCli := dae.NewClient("http://127.0.0.1:9527/api/v1", "", "oldsecret", 2, 60)
	var seenDuringVerify string
	var syncedSecret string
	shouldPass := false
	verifier := func(context.Context) ([]StepResult, bool) {
		if daeCli.Endpoint().APISecret == "oldsecret" {
			if seenDuringVerify == "" {
				t.Fatal("expected candidate verification before recovery")
			}
			return []StepResult{{Name: "mock-recovery", Status: "ok"}}, true
		}
		seenDuringVerify = daeCli.Endpoint().APISecret
		return []StepResult{{Name: "mock", Status: "ok"}}, shouldPass
	}
	syncFn := func(secret string) error {
		syncedSecret = secret
		return nil
	}
	d := NewDeployer(
		config.StudioConfig{DeployMode: "local", ConfigPath: cfgFile, ManagerScript: filepath.Join(dir, "absent")},
		WithDataDir(dir),
		WithDAEClient(daeCli),
		WithVerifier(verifier),
		WithReloader(func(context.Context, string) error { return nil }),
		WithSecretSync(syncFn),
	)

	// Failure path: must update during verify, then revert daeCli and NOT call secretSync
	if res, err := d.Publish(context.Background(), DeployPayload{
		ConfigMode: "fresh_managed",
		Trigger:    "manual",
		FullConfig: newCfg,
	}); err == nil || !res.RolledBack {
		t.Fatalf("expected rollback on failed verify, got res=%+v err=%v", res, err)
	}
	if seenDuringVerify != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("expected new secret active during verify, got %q", seenDuringVerify)
	}
	if daeCli.Endpoint().APISecret != "oldsecret" {
		t.Fatalf("expected secret reverted to oldsecret on rollback, got %q", daeCli.Endpoint().APISecret)
	}
	if syncedSecret != "" {
		t.Fatalf("secretSync must not be called on rollback, got %q", syncedSecret)
	}

	// Success path: updates daeCli and calls secretSync
	shouldPass = true
	res, err := d.Publish(context.Background(), DeployPayload{
		ConfigMode: "fresh_managed",
		Trigger:    "manual",
		FullConfig: newCfg,
	})
	if err != nil || !res.OK {
		t.Fatalf("expected fresh publish OK, got res=%+v err=%v", res, err)
	}
	if syncedSecret != "0123456789abcdef0123456789abcdef" || daeCli.Endpoint().APISecret != syncedSecret {
		t.Fatalf("expected secret synced, got synced=%q client=%q", syncedSecret, daeCli.Endpoint().APISecret)
	}
}
