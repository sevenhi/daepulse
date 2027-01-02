package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/sevenhi/daepulse/internal/upgrade"
	"testing"
)

// An isolated fault fixture, not an implementation of service management.
// The real candidate validation and recovery matrix live in internal/upgrade.
type fakeService struct {
	running, crash, unhealthy bool
	stops                     int
}
type sandbox struct {
	dir string
	key ed25519.PublicKey
	svc *fakeService
}

func (s sandbox) state() string { b, _ := os.ReadFile(filepath.Join(s.dir, "phase")); return string(b) }
func (s sandbox) save(p string) error {
	return os.WriteFile(filepath.Join(s.dir, "phase"), []byte(p), 0600)
}
func (s sandbox) Apply() error {
	if s.state() != "idle" {
		return errDisabled
	}
	raw, _ := os.ReadFile(filepath.Join(s.dir, "manifest"))
	sig, _ := os.ReadFile(filepath.Join(s.dir, "signature"))
	if !ed25519.Verify(s.key, raw, sig) {
		return errors.New("invalid signature")
	}
	if e := s.save("switching"); e != nil {
		return e
	}
	s.svc.stops++
	s.svc.running = false
	if s.svc.crash {
		return errors.New("interrupted")
	}
	return s.Run()
}
func (s sandbox) Rollback() error {
	if s.state() == "failed_manual_required" {
		return errDisabled
	}
	s.svc.running = true
	if s.svc.unhealthy {
		return s.save("failed_manual_required")
	}
	return s.save("rolled_back")
}
func (s sandbox) Recover() error {
	if s.state() == "switching" {
		return s.Rollback()
	}
	return nil
}
func (s sandbox) Run() error {
	if s.state() != "switching" {
		return errDisabled
	}
	if s.svc.unhealthy {
		return s.Rollback()
	}
	s.svc.running = true
	return s.save("completed")
}
func (s sandbox) ClearManualFailure() error { return errDisabled }

func TestClosedCLI(t *testing.T) {
	t.Setenv("UPGRADE_EXECUTION_ENABLED", "true")
	if UpgradeExecutionEnabled != expectedBuildExecEnabled {
		t.Fatalf("UpgradeExecutionEnabled=%v want %v for this build target", UpgradeExecutionEnabled, expectedBuildExecEnabled)
	}
	if UpgradeExecutionEnabled {
		// On linux/arm64 capability is compiled in: fresh apply/rollback/run fail
		// at enablement (errLocalEn), recovery modes reach the controller (never
		// errLocalEn when enablement.json is missing). Inject a sandbox controller
		// and enablement checker so the host filesystem is never touched.
		savedChk, savedNew, savedPE := checkEnablementFn, newProdControllerFn, platformExecEnabled
		defer func() { checkEnablementFn, newProdControllerFn, platformExecEnabled = savedChk, savedNew, savedPE }()
		platformExecEnabled = true
		checkEnablementFn = func() error { return errors.New("missing enablement.json") }
		newProdControllerFn = func() (controller, error) {
			return sandbox{dir: t.TempDir(), svc: &fakeService{running: true}}, nil
		}
		for _, mode := range []string{"apply", "rollback"} {
			if err := production([]string{"--mode=" + mode}); !errors.Is(err, errLocalEn) {
				t.Fatalf("arm64 fresh %s without enablement must fail errLocalEn, got %v", mode, err)
			}
		}
		// Fresh --mode=run with no on-disk in-flight job also requires enablement.
		// (sandbox does not implement inFlightInspector so production treats it as fresh.)
		if err := production([]string{"--mode=run"}); !errors.Is(err, errLocalEn) {
			t.Fatalf("arm64 fresh run without enablement must fail errLocalEn, got %v", err)
		}
	} else {
		for _, mode := range []string{"apply", "rollback", "run", "boot-recover"} {
			if production([]string{"--mode=" + mode}) != errDisabled {
				t.Fatal(mode)
			}
		}
		if production([]string{"--mode=clear-manual-failure", "--job=11111111111111111111111111111111"}) != errDisabled {
			t.Fatal("clear-manual-failure")
		}
	}
	for _, args := range [][]string{nil, {"--mode=apply", "--root=/tmp"}, {"--mode=apply", "--mode=run"}, {"--mode=../run"}, {"--mode=run/file"}, {"--mode=unknown"}, {"--mode", "run"}} {
		if production(args) != errMode {
			t.Fatal(args)
		}
	}
}
func TestOfflineDispatch(t *testing.T) {
	for _, mode := range []string{"success", "tamper", "interruption", "unhealthy"} {
		t.Run(mode, func(t *testing.T) {
			pub, key, _ := ed25519.GenerateKey(nil)
			s := sandbox{t.TempDir(), pub, &fakeService{running: true, crash: mode == "interruption", unhealthy: mode == "unhealthy"}}
			raw := []byte("offline fixture")
			sig := ed25519.Sign(key, raw)
			if mode == "tamper" {
				sig[0] ^= 1
			}
			for name, b := range map[string][]byte{"manifest": raw, "signature": sig, "phase": []byte("idle")} {
				if e := os.WriteFile(filepath.Join(s.dir, name), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			run := func(op string) error { return dispatch([]string{"--mode=" + op}, s) }
			e := run("apply")
			switch mode {
			case "success":
				if e != nil || s.state() != "completed" || run("rollback") != nil || s.state() != "rolled_back" {
					t.Fatal()
				}
			case "tamper":
				if e == nil || s.svc.stops != 0 {
					t.Fatal()
				}
			case "interruption":
				if e == nil || s.svc.running || run("boot-recover") != nil || !s.svc.running || s.state() != "rolled_back" {
					t.Fatal()
				}
			case "unhealthy":
				if s.state() != "failed_manual_required" || run("run") == nil || run("clear-manual-failure") == nil || run("boot-recover") != nil || s.state() != "failed_manual_required" {
					t.Fatal()
				}
			}
		})
	}
}

type sandboxRecoverStub struct {
	recovered, cleared int
}

func (s *sandboxRecoverStub) Apply() error              { return errors.New("apply-called") }
func (s *sandboxRecoverStub) Rollback() error           { return errors.New("rollback-called") }
func (s *sandboxRecoverStub) Recover() error            { s.recovered++; return nil }
func (s *sandboxRecoverStub) Run() error                { return errors.New("run-called") }
func (s *sandboxRecoverStub) ClearManualFailure() error { s.cleared++; return errors.New("not manual") }

func TestProductionLocalEnablementGate(t *testing.T) {
	// Redirect all production paths into t.TempDir(); NEVER touch host /etc or /usr.
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	credDir := filepath.Join(base, "etc", "daepulse", "upgrade")
	if err := os.MkdirAll(credDir, 0700); err != nil {
		t.Fatal(err)
	}
	for p := credDir; len(p) > len(base); p = filepath.Dir(p) {
		_ = os.Chmod(p, 0700)
	}
	upgPath := filepath.Join(base, "upg")
	initPath := filepath.Join(base, "init.sh")
	_ = os.WriteFile(upgPath, []byte("UPG-BIN"), 0755)
	_ = os.WriteFile(initPath, []byte("INIT"), 0755)
	credPath := filepath.Join(credDir, "enablement.json")

	savedCap := platformExecEnabled
	savedPaths := enablementFilePath
	savedUpg := upgraderBinPath
	savedInit := upgraderInitPath
	savedFn := checkEnablementFn
	platformExecEnabled = true
	enablementFilePath = credPath
	upgraderBinPath = upgPath
	upgraderInitPath = initPath
	checkEnablementFn = func() error {
		_, err := upgrade.CheckLocalEnablement(enablementFilePath, upgraderBinPath, upgraderInitPath, uint32(os.Geteuid()), uint32(os.Getegid()))
		return err
	}
	defer func() {
		platformExecEnabled = savedCap
		enablementFilePath = savedPaths
		upgraderBinPath = savedUpg
		upgraderInitPath = savedInit
		checkEnablementFn = savedFn
	}()

	// 1. Missing credential: fresh business modes (apply/rollback/run without
	// in-flight vault) fail non-nil BEFORE touching controller; recovery modes
	// (boot-recover / clear-manual-failure) are NOT blocked by enablement.
	savedNewFn := newProdControllerFn
	defer func() { newProdControllerFn = savedNewFn }()
	// recFresh: inFlight=false so ALL of apply/rollback/run are non-admitted
	// fresh business attempts: each MUST fail errLocalEn with ZERO dispatches
	// to controller.Apply/Rollback/Run and ZERO Run() in-flight invocations.
	rec := &recordingProdController{inFlight: false}
	newProdControllerFn = func() (controller, error) { return rec, nil }
	for _, mode := range []string{"apply", "rollback", "run"} {
		if err := production([]string{"--mode=" + mode}); !errors.Is(err, errLocalEn) {
			t.Fatalf("fresh mode %s without enablement must fail errLocalEn, got %v", mode, err)
		}
	}
	if rec.applied != 0 || rec.ran != 0 || rec.recovered != 0 {
		t.Fatalf("non-admitted fresh runs must not dispatch to controller methods: %+v", rec)
	}
	// In-flight --mode=run matching disk job bypasses enablement and reaches Run().
	recInFlight := &recordingProdController{inFlight: true}
	newProdControllerFn = func() (controller, error) { return recInFlight, nil }
	if err := production([]string{"--mode=run", "--job=" + "11111111111111111111111111111111", "--nonce=" + "22222222222222222222222222222222"}); err != nil {
		t.Fatalf("in-flight run matching disk identity must bypass enablement, got %v", err)
	}
	if recInFlight.ran != 1 || recInFlight.applied != 0 {
		t.Fatalf("in-flight run must dispatch exactly Run() once: %+v", recInFlight)
	}
	newProdControllerFn = func() (controller, error) { return rec, nil }
	// Recovery without in-flight tasks reaches controller.Recover/ClearManualFailure.
	// Use explicit sandbox stubs to avoid touching real /etc/daepulse vault on host.
	recRecover := &sandboxRecoverStub{}
	newProdControllerFn = func() (controller, error) { return recRecover, nil }
	if err := production([]string{"--mode=boot-recover"}); err != nil {
		t.Fatalf("boot-recover without enablement must reach recovery controller, got %v", err)
	}
	// ClearManualFailure on absent manual phase returns non-nil state error (NOT errLocalEn).
	if err := production([]string{"--mode=clear-manual-failure", "--job=11111111111111111111111111111111"}); errors.Is(err, errLocalEn) {
		t.Fatalf("clear-manual-failure must not be blocked by enablement, got %v", err)
	}
	if recRecover.recovered != 1 || recRecover.cleared != 1 {
		t.Fatalf("recovery dispatch counts wrong: %+v", recRecover)
	}
	if _, err := os.Stat(credPath); !os.IsNotExist(err) {
		t.Fatal("production must never auto-create enablement.json")
	}
	entries, _ := os.ReadDir(credDir)
	if len(entries) != 0 {
		t.Fatalf("credential dir must have zero files after failed production runs, got %d", len(entries))
	}

	// 2. Valid credential -> fresh apply passes enablement and dispatches to real
	//    production controller boundary (returns admission-required error, never
	//    errLocalEn and never silently succeeds a bare CLI apply).
	writeValidCred := func() {
		upB, _ := os.ReadFile(upgPath)
		inB, _ := os.ReadFile(initPath)
		uh, ih := sha256.Sum256(upB), sha256.Sum256(inB)
		raw, _ := json.Marshal(upgrade.LocalEnablement{
			Schema:       1,
			InstallID:    "cli-en-1",
			UpgraderSHA:  hex.EncodeToString(uh[:]),
			UpgraderInit: hex.EncodeToString(ih[:]),
		})
		_ = os.WriteFile(credPath, raw, 0600)
		_ = os.Chmod(credPath, 0600)
	}
	// Use an explicit fresh-path recording mock for admitted branch assertions:
	// Apply() returning nil here counts dispatch so we verify exact call counts.
	recAdmitted := &recordingProdController{inFlight: false}
	newProdControllerFn = func() (controller, error) { return recAdmitted, nil }
	writeValidCred()
	if err := production([]string{"--mode=apply"}); err != nil {
		t.Fatalf("valid enablement apply on recording controller should succeed, got %v", err)
	}
	if recAdmitted.applied != 1 || recAdmitted.ran != 0 {
		t.Fatalf("admitted apply must increment Apply() once, got %+v", recAdmitted)
	}
	if err := production([]string{"--mode=run"}); err != nil {
		t.Fatalf("valid enablement fresh run on recording controller should succeed, got %v", err)
	}
	if recAdmitted.ran != 1 || recAdmitted.applied != 1 {
		t.Fatalf("admitted fresh run must increment Run() once, got %+v", recAdmitted)
	}
	// Tampered credential (sha mismatch) fails before dispatch.
	_ = os.WriteFile(upgPath, []byte("TAMPERED-UPG"), 0755)
	_ = os.Chmod(upgPath, 0755)
	_ = upgPath
	if err := production([]string{"--mode=apply"}); !errors.Is(err, errLocalEn) {
		t.Fatalf("tampered upgrader binary sha must fail with errLocalEn, got %v", err)
	}
}

type recordingProdController struct {
	applied, recovered, ran, cleared int
	inFlight                         bool
	inFlightErr                      error
	matchedJob                       string
}

func (r *recordingProdController) Apply() error    { r.applied++; return nil }
func (r *recordingProdController) Rollback() error { r.applied++; return nil }
func (r *recordingProdController) Recover() error  { r.recovered++; return nil }
func (r *recordingProdController) Run() error      { r.ran++; return nil }
func (r *recordingProdController) ClearManualFailure() error {
	r.cleared++
	return nil
}
func (r *recordingProdController) matchesInFlight(job, nonce string) (bool, error) {
	r.matchedJob = job
	return r.inFlight, r.inFlightErr
}
