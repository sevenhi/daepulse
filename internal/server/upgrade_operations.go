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
	// ONE bounded exclusive lock across Load -> modify -> SaveNext (no nested
	// flock, no cross-lock lost update). Never call st.Load/st.SaveNext inside fn.
	out := zero
	cleanupTargets := map[string]bool{}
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
		for k, v := range o.Phases {
			if v == "preparing" && orig[k] != "preparing" {
				cleanupTargets[k] = true
			}
		}
		if o.Last != "" && o.Phases[o.Last] == "" {
			return errOperation
		}
		if s.prodSaveHook != nil {
			if herr := s.prodSaveHook(); herr != nil {
				return errOperation
			}
		}
		if _, werr := save(o.Phases); werr != nil {
			return werr
		}
		out = o
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrOpsLockTimeout) {
			return zero, err
		}
		if len(cleanupTargets) > 0 {
			healErr := st.WithOpsLock(DefaultOpsLockTimeout, func(doc OpsDocument, save func(map[string]string) (uint64, error)) error {
				if doc.Phases == nil {
					return nil
				}
				changed := false
				np := map[string]string{}
				for k, v := range doc.Phases {
					if v == "preparing" && cleanupTargets[k] {
						np[k] = "aborted_rejected"
						changed = true
					} else {
						np[k] = v
					}
				}
				if changed {
					_, serr := save(np)
					return serr
				}
				return nil
			})
			if healErr != nil {
				return zero, fmt.Errorf("%w (and journal cleanup failed: %v)", errOperation, healErr)
			}
		}
		return zero, errOperation
	}
	return out, nil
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
// can enter acceptance. Persisted via the same single-lock path so it survives
// restart. Idempotent and non-destructive when there is no manual lock.
func (s *operationStore) clearManualLock() error {
	_, err := s.update(func(o *operations) bool {
		changed := false
		for id, ph := range o.Phases {
			if ph == "failed_manual_required" {
				o.Phases[id] = "aborted_recovered"
				changed = true
			}
		}
		if !changed {
			return false
		}
		o.Last = deriveLast(o.Phases)
		return true
	})
	return err
}

func (s *operationStore) reserve(id string) bool {
	accepted, _ := s.reserveErr(id)
	return accepted
}

// reserveErr returns (false, nil) for ordinary busy/replay conflict and
// (false, err) for journal I/O/persistence failure (mapped to HTTP 503).
func (s *operationStore) reserveErr(id string) (bool, error) {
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
