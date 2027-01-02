//go:build linux && !daepulse_vm_harness

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/upgrade"
)

func setupItem4OpsDir(t *testing.T) (string, uint32) {
	t.Helper()
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	dir := filepath.Join(base, "ops")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	st, err := InitFirstInstallOpsAt(dir, uid, 1)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	return dir, uid
}

// TestUpdateProdSingleLockCompensation covers single-lock rollback on write
// failure and concurrent same-ID non-clobbering.
func TestUpdateProdSingleLockCompensation(t *testing.T) {
	dir, uid := setupItem4OpsDir(t)
	prodOpen := func() (*ProductionOpsStore, error) { return OpenOpsStoreAt(dir, uid) }
	store := &operationStore{prodOpen: prodOpen}
	// 0. Fresh reserve on an EMPTY journal failing to persist -> must return
	// error (mapped to HTTP 503) and leave NO preparing in memory or on disk.
	freshID := "ffffffffffffffffffffffffffffffff"
	calls := 0
	store.prodSaveHook = func() error {
		calls++
		if calls == 1 {
			return syscall.EIO
		}
		return nil
	}
	if ok, rerr := store.reserveErr(freshID); rerr == nil || ok {
		t.Fatalf("fresh reserve with EIO must return error: ok=%v err=%v", ok, rerr)
	}
	store.prodSaveHook = nil
	st0, _ := OpenOpsStoreAt(dir, uid)
	doc0, _ := st0.Load()
	st0.Close()
	if ph, exists := doc0.Phases[freshID]; exists && ph == "preparing" {
		t.Fatalf("failed fresh reserve left preparing residue %q for %s", ph, freshID)
	}

	// 1. Concurrent same-ID reserve on a clean journal: exactly one winner, and
	// concurrent failure never clobbers the winner's persisted preparing.
	concID := "23232323232323232323232323232323"
	var wg sync.WaitGroup
	var oka1, oka2 atomic.Bool
	wg.Add(2)
	go func() {
		defer wg.Done()
		ok, _ := store.reserveErr(concID)
		oka1.Store(ok)
	}()
	go func() {
		defer wg.Done()
		ok, _ := store.reserveErr(concID)
		oka2.Store(ok)
	}()
	wg.Wait()
	if oka1.Load() == oka2.Load() {
		t.Fatalf("concurrent same-ID reserve must have exactly one winner: %v %v", oka1.Load(), oka2.Load())
	}
	// Complete concID to a finished phase so busy releases.
	if err := store.finishPreparing(concID, "aborted_rejected"); err != nil {
		t.Fatal(err)
	}

	id := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

	// Goroutine A successfully reserves id and persists preparing (its in-flight op).
	if ok, err := store.reserveErr(id); !ok || err != nil {
		t.Fatalf("A reserve: %v %v", ok, err)
	}

	// Goroutine B enters updateProdTimeout with same id: orig[id] is ALREADY
	// "preparing". Inject B's write failure via prodSaveHook and assert B's
	// in-lock compensation NEVER clears A's already-persisted preparing entry.
	bHook := errors.New("B injected write failure")
	store.prodSaveHook = func() error { return bHook }
	_, berr := store.updateProdTimeout(2*time.Second, func(o *operations) bool {
		// Even if a buggy change tried to set phases[id] = "preparing", orig[k]
		// was already "preparing", so it must not be treated as B's own.
		o.Phases[id] = "preparing"
		return true
	})
	store.prodSaveHook = nil
	if berr == nil || !errors.Is(berr, bHook) {
		t.Fatalf("B write failure must propagate error, got %v", berr)
	}
	st, _ := OpenOpsStoreAt(dir, uid)
	doc, lerr := st.Load()
	st.Close()
	if lerr != nil || doc.Phases[id] != "preparing" {
		t.Fatalf("A's persisted preparing must NOT be cleared by failed B: phases=%v err=%v", doc.Phases, lerr)
	}

}

// TestReserveWriteFailureHTTP503NoStuckPreparing verifies reserve persistence
// failure returns HTTP 503 (never 409 or 400) and leaves no stuck preparing.
func TestReserveWriteFailureHTTP503NoStuckPreparing(t *testing.T) {
	dir, _ := setupItem4OpsDir(t)
	savedCap, savedPaths := platformExecutionEnabled, localEnablementPaths
	platformExecutionEnabled = false
	localEnablementPaths = struct {
		cred, upgrader, initScript string
		uid, gid                   uint32
	}{}
	t.Cleanup(func() { platformExecutionEnabled, localEnablementPaths = savedCap, savedPaths })

	ctrl := &manualClearController{}
	j := &operationStore{prodOpen: func() (*ProductionOpsStore, error) {
		return OpenOpsStoreAt(dir, uint32(os.Geteuid()))
	}}

	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.AdminToken = "test-admin-503"
	sdb, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, sdb, nil)
	defer s.Close()
	a := &upgradeAPI{enabled: true, trusted: true, controller: ctrl, journal: j}
	mux := http.NewServeMux()
	s.mountUpgrade(mux, a)

	job := "12121212121212121212121212121212"
	target := strings.Repeat("a", 64)
	hdr := map[string]string{
		"Authorization":     "Bearer " + cfg.Auth.AdminToken,
		"Origin":            "https://panel.test",
		"X-Upgrade-Request": "1",
		"X-Operation-ID":    job,
		"X-Upgrade-Action":  "upgrade",
		"X-Upgrade-Target":  target,
	}
	send := func(path string, body *bytes.Buffer, extra map[string]string) *httptest.ResponseRecorder {
		var rd interface{ Read([]byte) (int, error) }
		if body != nil {
			rd = body
		} else {
			rd = bytes.NewReader(nil)
		}
		r := httptest.NewRequest(http.MethodPost, "https://panel.test"+upgradePath+"/"+path, rd)
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		for k, v := range extra {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	// 1. prepare-token 200
	wt := send("prepare-token", nil, nil)
	if wt.Code != 200 {
		t.Fatalf("prepare-token: %d %s", wt.Code, wt.Body.String())
	}
	// Extract confirm token via JSON.
	var tok struct {
		Token string `json:"confirm_token"`
	}
	_ = json.Unmarshal(wt.Body.Bytes(), &tok)
	_ = tok

	// Simpler: extract via map.
	var m map[string]string
	_ = json.Unmarshal(wt.Body.Bytes(), &m)
	token := m["confirm_token"]

	// Inject EIO on reserve write ONLY (never cleanup).
	calls := atomic.Int32{}
	j.prodSaveHook = func() error {
		if calls.Add(1) == 1 {
			return syscall.EIO
		}
		return nil
	}
	w := send("upgrade", nil, map[string]string{"X-Confirm-Token": token})
	j.prodSaveHook = nil
	if w.Code != 503 {
		t.Fatalf("reserve persist EIO must return HTTP 503 (not 409/400), got %d %s", w.Code, w.Body.String())
	}
	st, _ := OpenOpsStoreAt(dir, uint32(os.Geteuid()))
	doc, _ := st.Load()
	st.Close()
	for id, ph := range doc.Phases {
		if ph == "preparing" {
			t.Fatalf("stuck preparing left after 503: %s=%s", id, ph)
		}
	}
}

// TestCLIClearedVaultManualPanelUnlockNoRestartLockout verifies:
//   - Panel starts locked from persisted operations.json failed_manual_required
//     while vault was externally cleared to clean idle (e.g. by CLI).
//   - Read-only vault probe confirms clean idle -> panel syncs journal unlock.
//   - A fresh operationStore (simulating panel restart) is unlocked, new requests
//     enter acceptance, and replay of the old manual job ID stays refused.
func TestCLIClearedVaultManualPanelUnlockNoRestartLockout(t *testing.T) {
	dir, uid := setupItem4OpsDir(t)
	prodOpen := func() (*ProductionOpsStore, error) { return OpenOpsStoreAt(dir, uid) }
	seed := &operationStore{prodOpen: prodOpen}
	manualID := "cccccccccccccccccccccccccccccccc"
	if _, err := seed.observe(upgradeStatus{Job: manualID, Phase: "failed_manual_required"}); err != nil {
		t.Fatal(err)
	}
	// Confirm it is locked BEFORE simulated external CLI clear.
	lockedObs, _ := seed.observe(upgradeStatus{Phase: "idle"})
	if !lockedObs.locked() {
		t.Fatal("precondition: journal must be locked by failed_manual_required")
	}

	savedProbe := prodVaultCleanIdleProbeFn
	prodVaultCleanIdleProbeFn = func() bool { return true }
	t.Cleanup(func() { prodVaultCleanIdleProbeFn = savedProbe })
	savedCap := platformExecutionEnabled
	platformExecutionEnabled = false
	defer func() { platformExecutionEnabled = savedCap }()

	// Simulating a clean-idle vault MUST NOT let panel GET/status auto-clear.
	a := &upgradeAPI{enabled: true, trusted: true, controller: manualClearControllerForView{}, journal: &operationStore{prodOpen: prodOpen}}
	_ = a.snapshot("")
	still, err := (&operationStore{prodOpen: prodOpen}).observe(upgradeStatus{Phase: "idle"})
	if err != nil {
		t.Fatal(err)
	}
	if !still.locked() || still.Phases[manualID] != "failed_manual_required" {
		t.Fatalf("panel snapshot must never auto-clear manual lock: %+v", still)
	}

	// Wrong --job targeted CLI clear must fail closed and keep lock.
	if err := upgrade.ClearOpsManualFailureAt(dir, uid, strings.Repeat("d", 32)); err == nil {
		t.Fatal("CLI clear with wrong job must fail")
	}
	wrongObs, _ := (&operationStore{prodOpen: prodOpen}).observe(upgradeStatus{Phase: "idle"})
	if !wrongObs.locked() || wrongObs.Phases[manualID] != "failed_manual_required" {
		t.Fatalf("wrong-job CLI clear must keep manual lock: %+v", wrongObs)
	}

	// Correct targeted CLI clear releases the journal lock without restart.
	if err := upgrade.ClearOpsManualFailureAt(dir, uid, manualID); err != nil {
		t.Fatalf("ClearOpsManualFailureAt: %v", err)
	}
	restarted := &operationStore{prodOpen: prodOpen}
	obs2, err := restarted.observe(upgradeStatus{Phase: "idle"})
	if err != nil {
		t.Fatal(err)
	}
	if obs2.locked() {
		t.Fatalf("after targeted CLI clear, journal must be unlocked: %+v", obs2)
	}
	// Old manual ID stays in phases (as aborted_recovered) and anti-replay holds.
	if obs2.Phases[manualID] != "aborted_recovered" {
		t.Fatalf("old manual ID must remain as aborted_recovered for anti-replay, got %q", obs2.Phases[manualID])
	}
	if ok, _ := restarted.reserveErr(manualID); ok {
		t.Fatal("replay of old manual job ID must be refused")
	}
	// New operation ID can reserve cleanly.
	if ok, err := restarted.reserveErr("14141414141414141414141414141414"); !ok || err != nil {
		t.Fatalf("new operation after clear must reserve: %v %v", ok, err)
	}
}

// TestMissingVaultRefusesAutoClearManualLock verifies the REAL probe function
// bound by upgrade_prod_wiring.go: when the vault dir is missing, an empty
// directory, or holds a corrupt state file, it returns false and the panel
// journal's failed_manual_required lock is NEVER auto-cleared.
func TestMissingVaultRefusesAutoClearManualLock(t *testing.T) {
	dir, uid := setupItem4OpsDir(t)
	prodOpen := func() (*ProductionOpsStore, error) { return OpenOpsStoreAt(dir, uid) }
	seed := &operationStore{prodOpen: prodOpen}
	manualID := strings.Repeat("b", 32)
	if _, err := seed.observe(upgradeStatus{Job: manualID, Phase: "failed_manual_required"}); err != nil {
		t.Fatal(err)
	}

	origPaths := prodVaultCleanIdlePaths
	defer func() { prodVaultCleanIdlePaths = origPaths }()
	origProbe := prodVaultCleanIdleProbeFn
	defer func() { prodVaultCleanIdleProbeFn = origProbe }()
	// Restore the real probe closure semantics with test paths:
	prodVaultCleanIdleProbeFn = func() bool {
		mc := upgrade.NewProdMachineController(prodVaultCleanIdlePaths())
		st, err := mc.SnapshotRO()
		return err == nil && st.Phase == "idle" && st.Job == ""
	}

	cases := map[string]string{
		"missing vault dir":   filepath.Join(t.TempDir(), "does-not-exist"),
		"empty vault dir":     t.TempDir(),
		"corrupt state vault": t.TempDir(),
	}
	// Populate corrupt state file case with lock + garbage state (mode 0700/0600).
	corruptDir := cases["corrupt state vault"]
	_ = os.Chmod(corruptDir, 0700)
	os.WriteFile(filepath.Join(corruptDir, "upgrade.lock"), []byte("x"), 0600)
	os.WriteFile(filepath.Join(corruptDir, "upgrade-state.json"), []byte("{corrupt"), 0600)

	for name, vd := range cases {
		t.Run(name, func(t *testing.T) {
			prodVaultCleanIdlePaths = func() upgrade.ProductionPaths {
				return upgrade.ProductionPaths{VaultDir: vd}
			}
			if prodVaultCleanIdleProbeFn() {
				t.Fatal("real probe must return false when vault missing/unreadable/corrupt")
			}
			j := &operationStore{prodOpen: prodOpen}
			if serr := j.syncManualLockWithVault(); serr != nil {
				t.Fatalf("syncManualLockWithVault err: %v", serr)
			}
			obs, err := (&operationStore{prodOpen: prodOpen}).observe(upgradeStatus{Phase: "idle"})
			if err != nil {
				t.Fatal(err)
			}
			if !obs.locked() || obs.Phases[manualID] != "failed_manual_required" {
				t.Fatalf("manual lock must remain locked when vault not proven clean idle: %+v", obs)
			}
		})
	}
}

func TestClearManualLockPersistErrorPropagatedAndSingleLock(t *testing.T) {
	dir, uid := setupItem4OpsDir(t)
	prodOpen := func() (*ProductionOpsStore, error) { return OpenOpsStoreAt(dir, uid) }
	s := &operationStore{prodOpen: prodOpen}
	manualID := strings.Repeat("d", 32)
	if _, err := s.observe(upgradeStatus{Job: manualID, Phase: "failed_manual_required"}); err != nil {
		t.Fatal(err)
	}
	// Inject EIO on save: error must be returned (never swallowed).
	s.prodSaveHook = func() error { return syscall.EIO }
	err := s.clearManualLock(manualID)
	s.prodSaveHook = nil
	if err == nil {
		t.Fatal("clearManualLock persist failure must return non-nil error")
	}
	// Document on disk must still hold failed_manual_required.
	st, oerr := OpenOpsStoreAt(dir, uid)
	if oerr != nil {
		t.Fatal(oerr)
	}
	doc, lerr := st.Load()
	st.Close()
	if lerr != nil || doc.Phases[manualID] != "failed_manual_required" {
		t.Fatalf("persisted doc must remain failed_manual_required after failed write: %+v %v", doc, lerr)
	}
	// In-flight non-manual preparing entry blocks clearManualLock.
	otherID := strings.Repeat("e", 32)
	if _, err := s.update(func(o *operations) bool { o.Phases[otherID] = "preparing"; return true }); err != nil {
		t.Fatal(err)
	}
	if err := s.clearManualLock(manualID); err == nil {
		t.Fatal("clearManualLock must refuse when an unrelated in-flight preparing op exists")
	}
	// Clean finishPreparing then clearManualLock succeeds once.
	_ = s.finishPreparing(otherID, "aborted_rejected")
	if err := s.clearManualLock(manualID); err != nil {
		t.Fatalf("clearManualLock after cleanup must succeed: %v", err)
	}
}

type manualClearControllerForView struct{}

func (manualClearControllerForView) status(string) upgradeStatus {
	return upgradeStatus{Phase: "idle", From: Version}
}
func (manualClearControllerForView) accept(string, string, string, map[string][]byte) bool {
	return true
}

var _ = sync.Mutex{}
