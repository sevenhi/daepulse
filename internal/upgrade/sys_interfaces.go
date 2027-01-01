package upgrade

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
)

// System adapter hooks. Default values preserve the exact untagged behavior.
// The VM harness build tag (sys_linux_vm.go) replaces them at init time.

var vaultDirPerm = func(st syscall.Stat_t) bool {
	return st.Mode&0777 == 0700 && st.Uid == uint32(os.Geteuid())
}

var lockSafetyCheck = func(f, dir *os.File) error { return nil }

// monoNow returns a timestamp suitable for lease/timeout comparisons within
// one boot. Default keeps wall-clock time.Now.
var monoNow = time.Now

// monoNowE returns the current monotonic timestamp and an explicit error.
// Default (untagged) uses time.Now with nil error. The VM harness tag binds it
// to CLOCK_BOOTTIME and NEVER falls back to wall-clock time.Now() on error.
var monoNowE = func() (time.Time, error) { return time.Now(), nil }

// ErrMonoClockRead marks a failed or invalid monotonic clock sample.
// Callers must reject the current operation and MUST NOT persist any new state
// (no phase transition, no failed-<nonce> seal, no deadline rewrite) on this
// error, distinguishing clock-read faults from genuine lease expiry.
var ErrMonoClockRead = errors.New("monotonic clock sample failed or invalid: refuse advance without state write")

// ErrTornLeaseDomain marks a persisted lease whose clock domain is unknown
// (missing/empty BootID or mismatched Nonce/Until in job-deadline). Callers
// must not compare that lease value directly against current CLOCK_BOOTTIME;
// recovery either rebinds atomically under lock or refuses to advance.
var ErrTornLeaseDomain = errors.New("persisted lease clock domain is torn or missing")

// Operation-level sticky clock-fault latch. All lease/recovery writers run
// serialized under v.lock() (flock is per open-file-description, and critical
// sections do not overlap). Once any monotonic sample inside the active
// operation fails (e.g. a second internal read fails after the entry sample
// succeeded), persistMustNotWrite rejects every subsequent disk write for
// that operation WITHOUT re-reading the clock. This guarantees a mid-flow
// transient clock fault can never let m.fail/saveWithClock persist
// failed_manual_required with an epoch-0 reading and a recovered clock.
var (
	clockFaultMu      sync.Mutex
	clockFaultLatched bool
	clockOpDepth      int
)

func latchClockFault() {
	clockFaultMu.Lock()
	clockFaultLatched = true
	clockFaultMu.Unlock()
}

func clockOpActive() bool {
	return clockOpActiveDepth() > 0
}

func clockOpActiveDepth() int {
	clockFaultMu.Lock()
	defer clockFaultMu.Unlock()
	return clockOpDepth
}

// beginClockOp/endClockOp are reentrant: nested entry points (e.g. recover()
// falling through to m.rollback()) share ONE outer clock operation, so the
// fault latch is never cleared prematurely and CLOCK_BOOTTIME is not re-sampled.
func beginClockOp() {
	if nowBootID() == "" {
		return
	}
	clockFaultMu.Lock()
	if clockOpDepth == 0 {
		clockFaultLatched = false
	}
	clockOpDepth++
	clockFaultMu.Unlock()
}

func endClockOp() {
	if nowBootID() == "" {
		return
	}
	clockFaultMu.Lock()
	if clockOpDepth > 0 {
		clockOpDepth--
	}
	if clockOpDepth == 0 {
		clockFaultLatched = false
	}
	clockFaultMu.Unlock()
}

func clockOpFaultLatched() bool {
	clockFaultMu.Lock()
	defer clockFaultMu.Unlock()
	return clockFaultLatched
}

// persistMustNotWrite reports whether persistence is forbidden by a clock
// fault (either latched during the current operation or found by a fresh
// single sample when outside a guarded operation). When it returns an error,
// callers MUST NOT create, rename, or unlink any persistent file.
func persistMustNotWrite() error {
	if nowBootID() == "" {
		return nil
	}
	if clockOpActive() {
		// Inside a single-sample operation: trust the entry sample unless a
		// fault was latched mid-operation. Never sample the clock again here.
		if clockOpFaultLatched() {
			return ErrMonoClockRead
		}
		return nil
	}
	if clockOpFaultLatched() {
		return ErrMonoClockRead
	}
	_, err := sampleMonoNow()
	if err != nil {
		latchClockFault()
		return fmt.Errorf("%w (persistence blocked)", err)
	}
	return nil
}

// sampleMonoNow performs ONE monotonic clock read and rejects error or
// non-positive epoch readings (CLOCK_BOOTTIME is > 0 on any booted kernel).
func clearStandaloneLatch() {
	clockFaultMu.Lock()
	if clockOpDepth == 0 {
		clockFaultLatched = false
	}
	clockFaultMu.Unlock()
}

func sampleMonoNow() (time.Time, error) {
	t, err := monoNowE()
	if err != nil || t.IsZero() || t.UnixNano() <= 0 {
		latchClockFault()
		if err != nil {
			return time.Time{}, fmt.Errorf("%w: %v", ErrMonoClockRead, err)
		}
		return time.Time{}, ErrMonoClockRead
	}
	clearStandaloneLatch()
	return t, nil
}

// entryMonoSample acquires the single monotonic sample for a lease/recovery
// entry point. For untagged builds (nowBootID() == "") it delegates once to
// envNow() and reports nil error so legacy wall-clock behavior is preserved.
func entryMonoSample(envNow func() time.Time) (sample time.Time, ok bool, err error) {
	if nowBootID() == "" {
		return envNow(), false, nil
	}
	if clockOpActiveDepth() > 1 {
		// Nested entry point (depth >= 2, because caller already called
		// beginClockOp): reuse the outer pinned m.env.now() sample with zero
		// additional CLOCK_BOOTTIME reads.
		if clockOpFaultLatched() {
			return time.Time{}, true, ErrMonoClockRead
		}
		return envNow(), true, nil
	}
	sample, serr := sampleMonoNow()
	if serr != nil {
		return time.Time{}, true, serr
	}
	return sample, true, nil
}

// compareLeaseAt compares an ALREADY SAMPLED monotonic time against a lease
// WITHOUT reading the clock again. Returns expired and crossDomain. Torn or
// cross-domain leases are reported with crossDomain=true (never expired).
func compareLeaseAt(sample time.Time, leaseBootID string, leaseUntil time.Time) (expired, crossDomain bool) {
	cur := nowBootID()
	if cur == "" {
		return !sample.Before(leaseUntil), false
	}
	if leaseBootID == "" {
		return false, true
	}
	if cur != leaseBootID {
		return false, true
	}
	return !sample.Before(leaseUntil), false
}

// clockLeaseGuard performs ONE monotonic sample plus same-sample domain
// comparison (kept for simple callers). All lease/recovery writers prefer
// entryMonoSample + compareLeaseAt so the whole operation uses one sample.
func clockLeaseGuard(envNow func() time.Time, leaseBootID string, leaseUntil time.Time) (now time.Time, expired bool, crossDomain bool, err error) {
	if nowBootID() == "" {
		return envNow(), false, false, nil
	}
	sample, serr := sampleMonoNow()
	if serr != nil {
		return time.Time{}, false, false, serr
	}
	exp, cd := compareLeaseAt(sample, leaseBootID, leaseUntil)
	if cd && leaseBootID == "" {
		return sample, false, true, ErrTornLeaseDomain
	}
	return sample, exp, cd, nil
}

// clockBootID identifies the current kernel boot. Empty means untracked.
var clockBootID = func() string { return "" }

// nowBootID returns the current kernel boot_id for binding persisted lease
// deadlines to CLOCK_BOOTTIME. Untagged builds return "" (wall-clock behavior).
var nowBootID = func() string { return "" }

// bootLeaseExpired is a pure comparison helper retained for callers that only
// need a boolean answer (no state transition decision). It takes at most ONE
// monotonic sample and on clock error or invalid zero sample returns true
// (refuse). State-advancing/recovery paths MUST instead use clockLeaseGuard so
// clock faults abort with an error and zero state writes rather than expiring.
// Untagged builds nowBootID()=="" preserve exact !now.Before(leaseUntil).
func bootLeaseExpired(now time.Time, leaseBootID string, leaseUntil time.Time) bool {
	cur := nowBootID()
	if cur == "" {
		return !now.Before(leaseUntil)
	}
	sample, serr := sampleMonoNow()
	if serr != nil {
		return true
	}
	if leaseBootID == "" {
		return true
	}
	if cur != leaseBootID {
		return false
	}
	return !sample.Before(leaseUntil)
}

// wallNow is the wall clock source (used only for reporting/timestamps).
func wallNow() time.Time { return time.Now().Add(monoOffset()) }

var monoOffset = func() time.Duration { return 0 }

// syncAfterDirChange fsyncs the parent directory after renameat/unlinkat.
var syncAfterDirChange = func(dir *os.File) error { return dir.Sync() }

// pinnedNowEnv wraps environment for the duration of a single-sample lease
// or recovery operation so EVERY internal m.env.now() call (including inside
// m.persist and saveWithClock in protocol_linux.go) reuses the one validated
// monotonic sample without issuing another CLOCK_BOOTTIME read. advance()
// increments the pinned value arithmetically before delegating to the real
// environment sleep. Installed only when nowBootID() != "" (tag builds).
type pinnedNowEnv struct {
	environment
	nowVal time.Time
}

func (p *pinnedNowEnv) now() time.Time { return p.nowVal }

func (p *pinnedNowEnv) advance(d time.Duration) {
	p.nowVal = p.nowVal.Add(d)
	p.environment.advance(d)
}

func pinOperationNow(m *machine, sample time.Time) func() {
	if nowBootID() == "" {
		return func() {}
	}
	orig := m.env
	m.env = &pinnedNowEnv{environment: orig, nowVal: sample}
	return func() { m.env = orig }
}
