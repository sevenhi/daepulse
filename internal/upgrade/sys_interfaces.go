package upgrade

import (
	"errors"
	"os"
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

// sampleMonoNow performs ONE monotonic clock read and rejects error or
// non-positive epoch readings (CLOCK_BOOTTIME is > 0 on any booted kernel).
func sampleMonoNow() (time.Time, error) {
	t, err := monoNowE()
	if err != nil {
		return time.Time{}, err
	}
	if t.IsZero() || t.UnixNano() <= 0 {
		return time.Time{}, ErrMonoClockRead
	}
	return t, nil
}

// clockLeaseGuardUntaggedNote documents that bootLeaseExpired below is a pure
// comparison helper for non-persisting checks; all lease/recovery writers use
// clockLeaseGuard above (one sample, explicit error on fault/torn domain).

// clockLeaseGuard performs the single-sample monotonic clock pre-check used by
// every lease/recovery state-advance entry point BEFORE any state mutation.
// Untagged builds never call it with meaningful nowBootID() (no-op returning
// caller's legacy now and zero error).
func clockLeaseGuard(envNow func() time.Time, leaseBootID string, leaseUntil time.Time) (now time.Time, expired bool, crossDomain bool, err error) {
	if nowBootID() == "" {
		return envNow(), false, false, nil
	}
	sample, serr := sampleMonoNow()
	if serr != nil {
		return time.Time{}, false, false, serr
	}
	if leaseBootID == "" {
		return sample, false, true, ErrTornLeaseDomain
	}
	if cur := nowBootID(); cur != leaseBootID {
		return sample, false, true, nil
	}
	return sample, !sample.Before(leaseUntil), false, nil
}

// clockFaultGuard performs only the single-sample CLOCK_BOOTTIME error/zero
// check (no lease-domain interpretation). Used at entry to state-advancing
// functions so a clock fault rejects with zero state writes even if the job's
// deadline domain is also torn. Untagged builds do not call it on legacy paths.
func clockFaultGuard() error {
	if nowBootID() == "" {
		return nil
	}
	_, err := sampleMonoNow()
	return err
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
