//go:build linux && !daepulse_vm_harness

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestClearManualLockPersistFailureReturnsHTTP503Not423(t *testing.T) {
	// Isolate platform execution capability AND local enablement credential paths
	// (mirroring upgrade_test.go:59-72) so arm64 (where UpgradeExecutionEnabled=true)
	// passes the enablement gate and reaches the injected journal persist failure,
	// instead of short-circuiting with ERR_LOCAL_ENABLEMENT_REQUIRED.
	savedCap, savedPaths := platformExecutionEnabled, localEnablementPaths
	platformExecutionEnabled = false
	tmpCredDir := t.TempDir()
	localEnablementPaths = struct {
		cred, upgrader, initScript string
		uid, gid                   uint32
	}{
		cred:       filepath.Join(tmpCredDir, "enablement.json"),
		upgrader:   filepath.Join(tmpCredDir, "daepulse-upgrader"),
		initScript: filepath.Join(tmpCredDir, "daepulse-upgrader.init"),
		uid:        uint32(os.Geteuid()),
		gid:        uint32(os.Getegid()),
	}
	t.Cleanup(func() { platformExecutionEnabled, localEnablementPaths = savedCap, savedPaths })

	dir, uid := setupItem4OpsDir(t)
	prodOpen := func() (*ProductionOpsStore, error) { return OpenOpsStoreAt(dir, uid) }
	seed := &operationStore{prodOpen: prodOpen}
	manualID := strings.Repeat("a", 32)
	if _, err := seed.observe(upgradeStatus{Job: manualID, Phase: "failed_manual_required"}); err != nil {
		t.Fatal(err)
	}

	origProbe := prodVaultCleanIdleProbeFn
	defer func() { prodVaultCleanIdleProbeFn = origProbe }()
	// Vault IS clean idle -> server must try to clear manual lock in journal.
	prodVaultCleanIdleProbeFn = func() bool { return true }

	// Inject EIO on SaveNext inside updateProd (note updateProd compensation rolls back).
	journal := &operationStore{prodOpen: prodOpen, prodSaveHook: func() error { return syscall.EIO }}
	api := &upgradeAPI{
		journal:    journal,
		enabled:    true,
		trusted:    true,
		controller: stubCtrl{},
	}

	// 1. status action: syncManualLockWithVault fails -> 503 ERR_OPERATION_UNKNOWN (not 423/200).
	req := httptest.NewRequest(http.MethodGet, "/api/system/upgrade/status", nil)
	rec := httptest.NewRecorder()
	api.serve(rec, req, "status")
	if rec.Code != 503 {
		t.Fatalf("status sync persist failure must return HTTP 503, got %d body=%s", rec.Code, rec.Body.String())
	}
	var m map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	if m["error_code"] != "ERR_OPERATION_UNKNOWN" {
		t.Fatalf("expected ERR_OPERATION_UNKNOWN, got %v", m)
	}

	// 2. write action: syncManualLockWithVault fails before 423 gate -> must return 503 (never 423).
	reqW := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/prepare-token", nil)
	reqW.Header.Set("X-Upgrade-Request", "1")
	reqW.Header.Set("Origin", "http://"+reqW.Host)
	reqW.Header.Set("X-Operation-ID", strings.Repeat("c", 32))
	recW := httptest.NewRecorder()
	api.serve(recW, reqW, "prepare-token")
	if recW.Code != 503 {
		t.Fatalf("write path manual-clear persist failure must return HTTP 503 (not 423), got %d body=%s", recW.Code, recW.Body.String())
	}
	_ = m
	m = map[string]string{}
	_ = json.Unmarshal(recW.Body.Bytes(), &m)
	if m["error_code"] != "ERR_OPERATION_UNKNOWN" {
		t.Fatalf("expected ERR_OPERATION_UNKNOWN on write 503, got %v", m)
	}

	// Once persist failure removed, journal still has manual lock -> normal sync clears it and 200 status.
	journal.prodSaveHook = nil
	req2 := httptest.NewRequest(http.MethodGet, "/api/system/upgrade/status", nil)
	rec2 := httptest.NewRecorder()
	api.serve(rec2, req2, "status")
	if rec2.Code != http.StatusOK {
		t.Fatalf("after healthy store and clean idle vault, status must recover (200), got %d %s", rec2.Code, rec2.Body.String())
	}

	// Subtest: enablement gate enabled (linux/arm64 production behavior; also
	// testable on any arch via platformExecutionEnabled override) with MISSING
	// enablement.json must fail BEFORE any journal sync/write with 503 and exact
	// error code ERR_LOCAL_ENABLEMENT_REQUIRED, and zero disk writes.
	t.Run("missing enablement credential returns 503 ERR_LOCAL_ENABLEMENT_REQUIRED zero writes", func(t *testing.T) {
		platformExecutionEnabled = true
		credFile := filepath.Join(tmpCredDir, "missing-enablement.json")
		localEnablementPaths.cred = credFile
		// Re-seed journal with manual lock (previous section cleared it on recovery).
		seed2 := &operationStore{prodOpen: prodOpen}
		manualID2 := strings.Repeat("f", 32)
		if _, err := seed2.observe(upgradeStatus{Job: manualID2, Phase: "failed_manual_required"}); err != nil {
			t.Fatal(err)
		}
		opsFile := filepath.Join(dir, "operations.json")
		beforeBytes, rerr := os.ReadFile(opsFile)
		if rerr != nil {
			t.Fatal(rerr)
		}
		reqNoCred := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/prepare-token", nil)
		reqNoCred.Header.Set("X-Upgrade-Request", "1")
		reqNoCred.Header.Set("Origin", "http://"+reqNoCred.Host)
		reqNoCred.Header.Set("X-Operation-ID", strings.Repeat("d", 32))
		recNC := httptest.NewRecorder()
		api.serve(recNC, reqNoCred, "prepare-token")
		if recNC.Code != 503 {
			t.Fatalf("missing enablement credential must return HTTP 503, got %d body=%s", recNC.Code, recNC.Body.String())
		}
		var nc map[string]string
		_ = json.Unmarshal(recNC.Body.Bytes(), &nc)
		if nc["error_code"] != "ERR_LOCAL_ENABLEMENT_REQUIRED" {
			t.Fatalf("expected ERR_LOCAL_ENABLEMENT_REQUIRED, got %v", nc)
		}
		afterBytes, rerr2 := os.ReadFile(opsFile)
		if rerr2 != nil || string(beforeBytes) != string(afterBytes) {
			t.Fatal("missing enablement credential path must perform ZERO disk writes")
		}
		platformExecutionEnabled = false
	})
}

type stubCtrl struct{}

func (stubCtrl) status(string) upgradeStatus {
	return upgradeStatus{Phase: "idle", Job: strings.Repeat("a", 32)}
}
func (stubCtrl) accept(string, string, string, map[string][]byte) bool { return false }

func TestClearManualLockWithOnlyPreparingOrTerminalDoesNotErrorOrClobber(t *testing.T) {
	dir, uid := setupItem4OpsDir(t)
	prodOpen := func() (*ProductionOpsStore, error) { return OpenOpsStoreAt(dir, uid) }
	s := &operationStore{prodOpen: prodOpen}
	prepID := strings.Repeat("b", 32)
	if _, err := s.update(func(o *operations) bool {
		o.Phases[prepID] = "preparing"
		o.Last = prepID
		return true
	}); err != nil {
		t.Fatal(err)
	}
	origProbe := prodVaultCleanIdleProbeFn
	defer func() { prodVaultCleanIdleProbeFn = origProbe }()
	prodVaultCleanIdleProbeFn = func() bool { return true }

	// Even with persist-fail hook armed, clearManualLock must be a pure no-op (nil)
	// when NO failed_manual_required exists and only `preparing` exists.
	s.prodSaveHook = func() error { return syscall.EIO }
	if err := s.clearManualLock(); err != nil {
		t.Fatalf("clearManualLock with only preparing must return nil (no error), got %v", err)
	}
	if err := s.syncManualLockWithVault(); err != nil {
		t.Fatalf("syncManualLockWithVault with only preparing must return nil, got %v", err)
	}
	s.prodSaveHook = nil
	st, err := OpenOpsStoreAt(dir, uid)
	if err != nil {
		t.Fatal(err)
	}
	doc, lerr := st.Load()
	st.Close()
	if lerr != nil || doc.Phases[prepID] != "preparing" {
		t.Fatalf("preparing phase must remain untouched, got %+v err=%v", doc.Phases, lerr)
	}
	_ = os.ErrNotExist
	_ = filepath.Join
	_ = errors.Is
}
