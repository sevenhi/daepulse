//go:build linux && !daepulse_vm_harness

package main

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

func TestProductionAdmissionVsRecoverySeparation(t *testing.T) {
	savedCap, savedChk, savedNew := platformExecEnabled, checkEnablementFn, newProdControllerFn
	defer func() { platformExecEnabled, checkEnablementFn, newProdControllerFn = savedCap, savedChk, savedNew }()
	platformExecEnabled = true
	var enableChecks atomic.Int32
	checkEnablementFn = func() error {
		enableChecks.Add(1)
		return errors.New("enablement.json missing")
	}
	rec := &recordingProdController{inFlight: true}
	newProdControllerFn = func() (controller, error) { return rec, nil }

	// 1. Missing enablement.json NEVER blocks boot-recover or clear-manual-failure.
	enableChecks.Store(0)
	if err := production([]string{"--mode=boot-recover"}); err != nil {
		t.Fatalf("boot-recover without enablement must not fail: %v", err)
	}
	if err := production([]string{"--mode=clear-manual-failure", "--job=11111111111111111111111111111111"}); err != nil {
		t.Fatalf("clear-manual-failure without enablement must not fail: %v", err)
	}
	if rec.recovered != 1 || rec.cleared != 1 || enableChecks.Load() != 0 {
		t.Fatalf("unexpected recovery/check counts: %+v checks=%d", rec, enableChecks.Load())
	}

	// 2. In-flight --mode=run (disk already has matching armed/in-flight job) is
	// NOT blocked by missing enablement.json.
	enableChecks.Store(0)
	if err := production([]string{"--mode=run", "--job=0123456789abcdef0123456789abcdef"}); err != nil {
		t.Fatalf("in-flight run without enablement must not fail: %v", err)
	}
	if rec.ran != 1 || enableChecks.Load() != 0 || rec.matchedJob != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("expected in-flight dispatch without enablement check, got %+v checks=%d", rec, enableChecks.Load())
	}

	// 3. Fresh run (no matching in-flight job) and apply/rollback MUST check
	// enablement and fail closed BEFORE touching controller.
	enableChecks.Store(0)
	rec.inFlight = false
	if err := production([]string{"--mode=run"}); !errors.Is(err, errLocalEn) {
		t.Fatalf("fresh run without enablement must return errLocalEn, got %v", err)
	}
	if err := production([]string{"--mode=apply"}); !errors.Is(err, errLocalEn) {
		t.Fatalf("fresh apply without enablement must return errLocalEn, got %v", err)
	}
	if rec.applied != 0 || rec.ran != 1 || enableChecks.Load() != 2 {
		t.Fatalf("fresh write reached controller or skipped check: %+v checks=%d", rec, enableChecks.Load())
	}

	// 4. With valid enablement credential, fresh apply/run dispatch to controller.
	checkEnablementFn = func() error { return nil }
	if err := production([]string{"--mode=apply"}); err != nil || rec.applied != 1 {
		t.Fatalf("valid enablement fresh apply failed: %v applied=%d", err, rec.applied)
	}
	if err := production([]string{"--mode=run"}); err != nil || rec.ran != 2 {
		t.Fatalf("valid enablement fresh run failed: %v ran=%d", err, rec.ran)
	}
}

func TestProductionRealTempVaultRecoveryWithoutEnablement(t *testing.T) {
	savedCap, savedChk, savedNew := platformExecEnabled, checkEnablementFn, newProdControllerFn
	defer func() { platformExecEnabled, checkEnablementFn, newProdControllerFn = savedCap, savedChk, savedNew }()
	platformExecEnabled = true
	checkEnablementFn = func() error { return errors.New("missing enablement.json") }
	vaultDir := filepath.Join(t.TempDir(), "vault")
	newProdControllerFn = func() (controller, error) {
		return &prodVaultController{mc: upgrade.NewProdMachineController(upgrade.ProductionPaths{VaultDir: vaultDir, PanelBin: filepath.Join(vaultDir, "panel-bin")})}, nil
	}
	// Absent vault -> boot-recover reaches recovery decision ("nothing to
	// recover") with NO vault/dir creation and NO errLocalEn.
	if err := production([]string{"--mode=boot-recover"}); err != nil {
		t.Fatalf("boot-recover with absent vault must return normal no-op result: %v", err)
	}
	if _, err := os.Lstat(vaultDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("boot-recover on absent vault must not create vault dir, err=%v", err)
	}
	// --mode=run with no in-flight task and missing enablement fails errLocalEn.
	if err := production([]string{"--mode=run"}); !errors.Is(err, errLocalEn) {
		t.Fatalf("run with no in-flight task must check enablement, got %v", err)
	}
	_ = time.Second
}
