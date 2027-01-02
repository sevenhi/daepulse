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

func TestWebPathsNeverAutoClearManualLocks(t *testing.T) {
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
	// Even when the vault looks clean idle, web GET/POST must NEVER auto-clear.
	prodVaultCleanIdleProbeFn = func() bool { return true }

	// Arm a persist failure to prove no write is even attempted from GET.
	journal := &operationStore{prodOpen: prodOpen, prodSaveHook: func() error { return syscall.EIO }}
	api := &upgradeAPI{
		journal:    journal,
		enabled:    true,
		trusted:    true,
		controller: stubCtrl{},
	}

	// 1. GET status must clear zero locks and report the manual state (not 503).
	req := httptest.NewRequest(http.MethodGet, "/api/system/upgrade/status", nil)
	rec := httptest.NewRecorder()
	api.serve(rec, req, "status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status must not attempt manual-clear persist; got %d body=%s", rec.Code, rec.Body.String())
	}
	var st upgradeStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Phase != "failed_manual_required" || st.Job != manualID {
		t.Fatalf("GET status must leave manual lock visible, got %+v", st)
	}
	stDoc, err := OpenOpsStoreAt(dir, uid)
	if err != nil {
		t.Fatal(err)
	}
	doc, lerr := stDoc.Load()
	stDoc.Close()
	if lerr != nil || doc.Phases[manualID] != "failed_manual_required" {
		t.Fatalf("GET cleared/changed manual lock: %+v err=%v", doc.Phases, lerr)
	}

	// 2. Web POST write path must reject with manual-required and clear zero locks.
	reply := func() (int, map[string]string) {
		reqW := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/prepare-token", nil)
		reqW.Header.Set("X-Upgrade-Request", "1")
		reqW.Header.Set("Origin", "http://"+reqW.Host)
		reqW.Header.Set("X-Operation-ID", strings.Repeat("c", 32))
		recW := httptest.NewRecorder()
		api.serve(recW, reqW, "prepare-token")
		var m map[string]string
		_ = json.Unmarshal(recW.Body.Bytes(), &m)
		return recW.Code, m
	}
	code, m := reply()
	if code != http.StatusLocked || m["error_code"] != "ERR_MANUAL_REQUIRED" {
		t.Fatalf("web POST must fail manual-required (423), got %d %v", code, m)
	}
	// Healthy store + clean-idle vault still must not auto-clear on GET.
	journal.prodSaveHook = nil
	rec2 := httptest.NewRecorder()
	api.serve(rec2, httptest.NewRequest(http.MethodGet, "/api/system/upgrade/status", nil), "status")
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET status healthy must be 200, got %d %s", rec2.Code, rec2.Body.String())
	}
	stDoc2, err := OpenOpsStoreAt(dir, uid)
	if err != nil {
		t.Fatal(err)
	}
	doc2, lerr2 := stDoc2.Load()
	stDoc2.Close()
	if lerr2 != nil || doc2.Phases[manualID] != "failed_manual_required" {
		t.Fatalf("GET after healthy store cleared manual lock: %+v err=%v", doc2.Phases, lerr2)
	}

	// Subtest: enablement gate enabled (linux/arm64 production behavior; also
	// testable on any arch via platformExecutionEnabled override) with MISSING
	// enablement.json must fail BEFORE any journal write with 503 and exact
	// error code ERR_LOCAL_ENABLEMENT_REQUIRED, and zero disk writes.
	t.Run("missing enablement credential returns 503 ERR_LOCAL_ENABLEMENT_REQUIRED zero writes", func(t *testing.T) {
		platformExecutionEnabled = true
		credFile := filepath.Join(tmpCredDir, "missing-enablement.json")
		localEnablementPaths.cred = credFile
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

	// Even with persist-fail hook armed, targeted clear of a non-manual job must
	// fail without writing (never clobbering the in-flight preparing phase).
	s.prodSaveHook = func() error { return syscall.EIO }
	if err := s.clearManualLock(prepID); err == nil {
		t.Fatal("clearManualLock targeting non-manual preparing must return error")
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
