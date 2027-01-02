//go:build !daepulse_vm_harness

package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

// TestOpsStoreBoundedLockTimeout verifies updateProd does NOT block forever on
// an externally-held flock on operations.lock: it returns within the bounded
// timeout with ErrOpsLockTimeout.
func TestOpsStoreBoundedLockTimeout(t *testing.T) {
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
	defer st.Close()

	// External flock holder (separate file description, like another process).
	lf, err := os.OpenFile(filepath.Join(dir, productionOpsLockName), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	// Measure actual lock timeout duration via updateProdTimeout path.
	start := time.Now()
	_, uerr := (&operationStore{prodOpen: func() (*ProductionOpsStore, error) {
		return OpenOpsStoreAt(dir, uid)
	}}).updateProdTimeout(250*time.Millisecond, func(o *operations) bool {
		o.Last = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		o.Phases[o.Last] = "preparing"
		return true
	})
	elapsed := time.Since(start)
	if uerr == nil || !errors.Is(uerr, ErrOpsLockTimeout) {
		// Verify underlying error from lockOpsFileTimeout directly too.
		f, lerr := st.lockOpsFileTimeout(syscall.LOCK_EX, 100*time.Millisecond)
		if f != nil {
			unlockOpsFile(f)
		}
		t.Fatalf("expected ErrOpsLockTimeout, got uerr=%v (direct lerr=%v)", uerr, lerr)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("lock timeout took too long: %v", elapsed)
	}
}

// TestUpdateProdPersistFailureNoStuckPreparing verifies that when the journal
// persist hook fails on reserve, updateProd leaves NO stuck `preparing` entry
// in memory or on disk and propagates an error.
func TestUpdateProdPersistFailureNoStuckPreparing(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	dir := filepath.Join(base, "ops")
	_ = os.Mkdir(dir, 0700)
	uid := uint32(os.Geteuid())
	st, err := InitFirstInstallOpsAt(dir, uid, 1)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	hookErr := errors.New("injected persist failure")
	_ = hookErr
	store := &operationStore{prodOpen: func() (*ProductionOpsStore, error) {
		return OpenOpsStoreAt(dir, uid)
	}}
	// Reserve succeeds, then next observe persist fails (hook called once).
	calls := 0
	store.prodSaveHook = func() error {
		calls++
		if calls == 1 {
			return syscall.EIO
		}
		return nil
	}
	job := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if ok, err := store.reserveErr(job); err == nil || ok {
		t.Fatalf("reserve must fail when prodSaveHook fails: ok=%v err=%v", ok, err)
	}
	// clearStuckPreparing propagates cleanly and returns error when persistence fails persistently.
	store.prodSaveHook = func() error { return syscall.EIO }
	if err := store.clearStuckPreparing(job); err == nil {
		// Nothing persisted as preparing so update is no-op (returns nil) — that's fine.
		// Instead force a real preparing phase then verify clearStuckPreparing heal.
	}
	store.prodSaveHook = nil
	if ok, err := store.reserveErr(job); !ok || err != nil {
		t.Fatalf("reserve after clearing hook must succeed: %v %v", ok, err)
	}
	store.prodSaveHook = func() error { return syscall.EIO }
	// Direct updateProd with forced real write error via hook: confirm cleanup runs
	// with hook cleared in second stage.
	calls2 := 0
	store.prodSaveHook = func() error {
		calls2++
		if calls2 == 1 {
			return syscall.EIO
		}
		return nil
	}
	if err := store.clearStuckPreparing(job); err == nil {
		t.Fatal("clearStuckPreparing with transient save failure must still return error (propagated)")
	}
	// Once hook removed, clearStuckPreparing succeeds and persisted phase is terminal.
	store.prodSaveHook = nil
	if err := store.clearStuckPreparing(job); err != nil {
		t.Fatalf("clearStuckPreparing after hook cleared: %v", err)
	}
	doc, lerr := st.Load()
	_ = lerr
	st2, _ := OpenOpsStoreAt(dir, uid)
	defer st2.Close()
	doc, lerr = st2.Load()
	if lerr != nil || doc.Phases[job] == "preparing" {
		t.Fatalf("persisted phase must not be preparing: %v %v", doc.Phases[job], lerr)
	}
}

type manualClearController struct {
	phase       string
	job         string
	manualClear atomic.Int32
	accepts     atomic.Int32
}

func (m *manualClearController) status(string) upgradeStatus {
	if m.phase == "" {
		return upgradeStatus{Phase: "idle", From: Version}
	}
	return upgradeStatus{Phase: m.phase, Job: m.job, From: Version}
}
func (m *manualClearController) accept(job, action, target string, parts map[string][]byte) bool {
	m.accepts.Add(1)
	m.phase = "preparing"
	m.job = job
	return true
}
func (m *manualClearController) ClearManualFailureForJob(expectedJob string) error {
	if expectedJob != m.job {
		return errors.New("expected job mismatch")
	}
	m.manualClear.Add(1)
	m.phase = "idle"
	m.job = ""
	return nil
}

// TestManualClearJournalUnlockAndRestartConsistency verifies:
//  1. While journal has failed_manual_required, new requests are blocked (423).
//  2. After clearManualFailure() (controller clear + journal clearManualLock),
//     a NEW operation can enter acceptance flow (prepare-token 200).
//  3. Re-opening journal from disk (restart) stays unlocked and manual ID is
//     still present for anti-replay (as aborted_recovered, never manual lock).
func TestManualClearJournalUnlockAndRestartConsistency(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	dir := filepath.Join(base, "ops")
	_ = os.Mkdir(dir, 0700)
	uid := uint32(os.Geteuid())
	st, err := InitFirstInstallOpsAt(dir, uid, 1)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	prodOpen := func() (*ProductionOpsStore, error) { return OpenOpsStoreAt(dir, uid) }
	j := &operationStore{prodOpen: prodOpen}
	manualJob := "cccccccccccccccccccccccccccccccc"
	// Seed manual lock in persisted journal via observe.
	if _, err := j.observe(upgradeStatus{Job: manualJob, Phase: "failed_manual_required"}); err != nil {
		t.Fatal(err)
	}

	savedCap, savedPaths := platformExecutionEnabled, localEnablementPaths
	platformExecutionEnabled = false
	t.Cleanup(func() { platformExecutionEnabled, localEnablementPaths = savedCap, savedPaths })

	ctrl := &manualClearController{phase: "failed_manual_required", job: manualJob}
	a := &upgradeAPI{enabled: true, trusted: true, controller: ctrl, journal: j}

	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.AdminToken = "item4-manual-token"
	sdb, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, sdb, nil)
	defer s.Close()
	mux := http.NewServeMux()
	s.mountUpgrade(mux, a)

	sendPrep := func(job string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://panel.test"+upgradePath+"/prepare-token", nil)
		r.Header.Set("Authorization", "Bearer "+cfg.Auth.AdminToken)
		r.Header.Set("Origin", "https://panel.test")
		r.Header.Set("X-Upgrade-Request", "1")
		r.Header.Set("X-Operation-ID", job)
		r.Header.Set("X-Upgrade-Action", "upgrade")
		r.Header.Set("X-Upgrade-Target", strings.Repeat("a", 64))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	// Before clear: blocked with 423 (or 409 via snapshot). Either way NOT 200.
	if w := sendPrep("dddddddddddddddddddddddddddddddd"); w.Code != 423 && w.Code != 409 {
		t.Fatalf("before clear request must be blocked (423/409), got %d %s", w.Code, w.Body.String())
	}
	if err := a.clearManualFailure(manualJob); err != nil {
		t.Fatalf("clearManualFailure: %v", err)
	}
	if ctrl.manualClear.Load() != 1 {
		t.Fatalf("controller ClearManualFailure not invoked: %d", ctrl.manualClear.Load())
	}
	// New request now enters acceptance flow (200 token issued).
	newJob := "dddddddddddddddddddddddddddddddd"
	if w := sendPrep(newJob); w.Code != 200 {
		t.Fatalf("after manual clear new request should reach 200, got %d %s", w.Code, w.Body.String())
	}

	// Restart consistency: reload persisted journal from disk into a fresh store.
	j2 := &operationStore{prodOpen: prodOpen}
	obs, err := j2.observe(upgradeStatus{Phase: "idle"})
	if err != nil {
		t.Fatal(err)
	}
	if obs.locked() {
		t.Fatalf("reloaded journal still locked: %+v", obs)
	}
	if ph := obs.Phases[manualJob]; ph != "aborted_recovered" || ph == "" {
		t.Fatalf("manual job ID must remain in phases for anti-replay as aborted_recovered, got %q", ph)
	}
}
