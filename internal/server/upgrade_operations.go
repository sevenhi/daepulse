package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Only the offline harness supplies a private directory for operationStore.
// Production operations.json lives at ProductionOperationsPath (strict store
// in operations_prod.go) and is never initialized during normal disabled boot.
// The journal contains opaque operation IDs and phases only.
type operationStore struct {
	dir string
	// prodOpen, when non-nil, selects the strict production operations.json
	// (ProductionOpsStore {seq, phases} schema via Load/SaveNext) instead of the
	// legacy test-only {Last, Phases} file under dir. prodOpen NEVER creates a
	// missing operations.json at startup; it opens an existing file on demand.
	prodOpen func() (*ProductionOpsStore, error)
	// prodSaveHook (tests only) is invoked before SaveNext in updateProd; a
	// non-nil error simulates that single SaveNext failing without writing.
	prodSaveHook func() error
}

// deriveLast reconstructs the current "last" operation ID from a strict
// production phases map (which has no separate Last field): prefer a
// non-finished job; otherwise prefer failed_manual_required; else empty.
func deriveLast(phases map[string]string) string {
	for id, p := range phases {
		if !finished(p) {
			return id
		}
	}
	for id, p := range phases {
		if p == "failed_manual_required" {
			return id
		}
	}
	return ""
}

type operations struct {
	Last   string
	Phases map[string]string
}

// Serialize independent HTTP handler instances in the panel process. Atomic
// replacement preserves the preceding snapshot across a panel restart.
var operationMu sync.Mutex
var errOperation = errors.New("upgrade operation unavailable")

func (s *operationStore) update(change func(*operations) bool) (operations, error) {
	operationMu.Lock()
	defer operationMu.Unlock()
	if s != nil && s.prodOpen != nil {
		return s.updateProd(change)
	}
	var o operations
	if s == nil || s.dir == "" {
		return o, errOperation
	}
	path := filepath.Join(s.dir, "operations.json")
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, &o) != nil || o.Phases == nil || o.Last != "" && o.Phases[o.Last] == "" {
		return o, errOperation
	}
	if !change(&o) {
		return o, nil
	}
	raw, e = json.Marshal(o)
	if e != nil {
		return o, e
	}
	f, e := os.CreateTemp(s.dir, "pending-")
	if e != nil {
		return o, e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e != nil || closeErr != nil {
		return o, errOperation
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return o, e
	}
	d, e := os.Open(s.dir)
	if e != nil {
		return o, e
	}
	defer d.Close()
	return o, d.Sync()
}
func finished(phase string) bool {
	switch phase {
	case "completed", "rolled_back", "aborted_executor_exited", "aborted_arm_failed", "aborted_lock_timeout", "aborted_parent_not_stopped", "aborted_recovered", "aborted_rejected":
		return true
	}
	return false
}

// An idle sample, a different job or a stale nonterminal observation cannot
// clear ownership. Manual recovery is sticky across refreshes and restarts.
func (s *operationStore) observe(view upgradeStatus) (operations, error) {
	return s.update(func(o *operations) bool {
		if o.Phases[o.Last] == "failed_manual_required" {
			return false
		}
		if view.Phase == "failed_manual_required" {
			if opaqueID.MatchString(view.Job) {
				o.Last = view.Job
			}
			o.Phases[o.Last] = view.Phase
			return true
		}
		if view.Job == "" || view.Job != o.Last || finished(o.Phases[o.Last]) || view.Phase == "idle" || view.Phase == "" || o.Phases[o.Last] == view.Phase {
			return false
		}
		o.Phases[o.Last] = view.Phase
		return true
	})
}
func (o operations) locked() bool {
	return o.Phases[o.Last] == "failed_manual_required" || o.Last != "" && !finished(o.Phases[o.Last])
}
func (s *operationStore) updateProd(change func(*operations) bool) (operations, error) {
	return s.updateProdTimeout(DefaultOpsLockTimeout, change)
}

func (s *operationStore) updateProdTimeout(timeout time.Duration, change func(*operations) bool) (operations, error) {
	var zero operations
	st, err := s.prodOpen()
	if err != nil || st == nil {
		return zero, errOperation
	}
	defer st.Close()
	// ONE bounded exclusive lock across Load -> modify -> SaveNext AND (on write
	// failure) the compensating rollback of ONLY the preparing entries THIS call
	// newly introduced. NEVER acquires a second lock (no window to clobber a
	// concurrent same-ID operation or fail from a second lock acquisition).
	out := zero
	err = st.WithOpsLock(timeout, func(doc OpsDocument, save func(map[string]string) (uint64, error)) error {
		if doc.Phases == nil {
			return ErrOpsCorrupt
		}
		orig := make(map[string]string, len(doc.Phases))
		phases := make(map[string]string, len(doc.Phases))
		for k, v := range doc.Phases {
			orig[k] = v
			phases[k] = v
		}
		o := operations{Last: deriveLast(phases), Phases: phases}
		if !change(&o) {
			out = o
			return nil
		}
		// ONLY entries whose previous on-disk phase was NOT already `preparing`
		// belong to this transaction; entries that were ALREADY `preparing`
		// before this lock (e.g. a concurrent same-ID winner's persisted reserve)
		// are NEVER touched by our cleanup.
		newlyPreparing := map[string]bool{}
		for k, v := range o.Phases {
			if v == "preparing" && orig[k] != "preparing" {
				newlyPreparing[k] = true
			}
		}
		if o.Last != "" && o.Phases[o.Last] == "" {
			return errOperation
		}
		if s.prodSaveHook != nil {
			if herr := s.prodSaveHook(); herr != nil {
				return s.rollbackInLockSave(save, o, orig, newlyPreparing, herr)
			}
		}
		if _, werr := save(o.Phases); werr != nil {
			return s.rollbackInLockSave(save, o, orig, newlyPreparing, werr)
		}
		out = o
		return nil
	})
	if err != nil {
		return zero, err
	}
	return out, nil
}

// rollbackInLockSave runs INSIDE the caller's held LOCK_EX callback (same held
// lock, never a second WithOpsLock) to produce a snapshot with NO stuck preparing
// introduced or stranded by this failed write, and persists it once:
//   - entries this call newly turned INTO `preparing` (orig[k] != "preparing") are
//     reverted to orig (removed if absent before) so we never erase or mutate a
//     concurrent same-ID record that was ALREADY `preparing` on disk;
//   - entries this call explicitly transitioned FROM `preparing` TO a terminal
//     phase (the failed finishPreparing write) are set to that terminal phase so
//     no stuck `preparing` is left behind on disk;
//   - every other entry is restored to exact orig (undoing any uncertain partial
//     write while holding the lock).
//
// In-memory `o` is updated too. If the rollback write also fails, returns
// errors.Join(origErr, cleanupErr); otherwise returns origErr (caller maps to 503).
func (s *operationStore) rollbackInLockSave(save func(map[string]string) (uint64, error), o operations, orig map[string]string, newlyPreparing map[string]bool, origErr error) error {
	back := make(map[string]string, len(orig))
	for k, v := range orig {
		back[k] = v
	}
	needSave := len(newlyPreparing) > 0
	for k := range newlyPreparing {
		if prev, ok := orig[k]; ok {
			back[k] = prev
		} else {
			delete(back, k)
		}
	}
	// Complete any explicit in-flight preparing->terminal intent that failed to
	// persist so the entry is never left stuck in `preparing` on disk.
	for k, prev := range orig {
		if prev == "preparing" {
			if next, ok := o.Phases[k]; ok && next != "preparing" {
				back[k] = next
				needSave = true
			}
		}
	}
	o.Phases = back
	o.Last = deriveLast(back)
	for k, v := range back {
		if v == "preparing" && newlyPreparing[k] {
			// Should never happen by construction above; guard fail-closed.
			return origErr
		}
	}
	if !needSave {
		return origErr
	}
	if _, cerr := save(back); cerr != nil {
		return errors.Join(origErr, cerr)
	}
	return origErr
}

// finishPreparing converts a non-terminal `preparing` placeholder for id into
// terminal phase (default aborted_rejected) and propagates any persist error.
// Idempotent, never clobbers a phase that already advanced beyond `preparing`.
func (s *operationStore) finishPreparing(id string, terminalPhase string) error {
	if id == "" {
		return nil
	}
	if terminalPhase == "" {
		terminalPhase = "aborted_rejected"
	}
	_, err := s.update(func(o *operations) bool {
		if o.Phases[id] != "preparing" {
			return false
		}
		o.Phases[id] = terminalPhase
		if o.Last == id {
			o.Last = deriveLast(o.Phases)
			if o.Last == "" || finished(o.Phases[o.Last]) {
				o.Last = id
			}
		}
		return true
	})
	return err
}

func (s *operationStore) clearStuckPreparing(id string) error {
	return s.finishPreparing(id, "aborted_rejected")
}

// clearManualLock clears failed_manual_required in the persisted operations
// journal (mapping it to terminal aborted_recovered while KEEPING the operation
// ID key for anti-replay) so locked() becomes false and subsequent NEW requests
// can enter acceptance. Verification of current phases AND write happen in ONE
// lock (WithOpsLock via updateProd on production): idempotent no-op when already
// unlocked; refuses with error if other non-terminal in-flight phases (e.g.
// `preparing`) exist. Any persist failure is returned verbatim (never swallowed).
func (s *operationStore) clearManualLock() error {
	var phaseGuardErr error
	_, err := s.update(func(o *operations) bool {
		hasManual := false
		for _, ph := range o.Phases {
			if ph == "failed_manual_required" {
				hasManual = true
				break
			}
		}
		if !hasManual {
			// No manual lock to clear: idempotent no-op even when a normal
			// `preparing` or terminal entries exist (never touch `preparing`).
			return false
		}
		for id, ph := range o.Phases {
			if ph == "failed_manual_required" {
				continue
			}
			if !finished(ph) && ph != "idle" {
				// Another non-terminal operation is in flight — never clobber.
				phaseGuardErr = fmt.Errorf("refusing clearManualLock: operation %s in non-terminal phase %s", id, ph)
				return false
			}
		}
		for id, ph := range o.Phases {
			if ph == "failed_manual_required" {
				o.Phases[id] = "aborted_recovered"
			}
		}
		o.Last = deriveLast(o.Phases)
		return true
	})
	if phaseGuardErr != nil {
		return phaseGuardErr
	}
	return err
}

func (s *operationStore) reserve(id string) bool {
	accepted, _ := s.reserveErr(id)
	return accepted
}

// reserveErr returns (false, nil) for ordinary busy/replay conflict and
// (false, err) for journal I/O/persistence failure (mapped to HTTP 503).
// syncManualLockWithVault reconciles a stale persisted failed_manual_required
// journal lock against the REAL vault: when a read-only vault probe confirms the
// vault has no manual seal and is clean idle (e.g. after external CLI
// clear-manual-failure), clears the journal's failed_manual_required lock via
// clearManualLock (keeping old operation IDs in phases for anti-replay).
func (s *operationStore) syncManualLockWithVault() error {
	if s == nil || s.prodOpen == nil || prodVaultCleanIdleProbeFn == nil {
		return nil
	}
	if prodVaultCleanIdleProbeFn() {
		return s.clearManualLock()
	}
	return nil
}

func (s *operationStore) reserveErr(id string) (bool, error) {
	if serr := s.syncManualLockWithVault(); serr != nil {
		return false, serr
	}
	accepted := false
	_, e := s.update(func(o *operations) bool {
		if o.locked() || o.Phases[id] != "" {
			return false
		}
		o.Last = id
		o.Phases[id] = "preparing"
		accepted = true
		return true
	})
	if e != nil {
		return false, e
	}
	return accepted, nil
}
