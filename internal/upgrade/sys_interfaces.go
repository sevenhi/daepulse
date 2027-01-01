package upgrade

import (
	"errors"
	"fmt"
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

// sampleMonoNow performs ONE stateless monotonic clock read and rejects error
// or non-positive epoch readings (CLOCK_BOOTTIME is > 0 on any booted kernel).
// It keeps ZERO package-level latch/depth state: a failed sample never poisons
// any subsequent operation or goroutine.
func sampleMonoNow() (time.Time, error) {
	t, err := monoNowE()
	if err != nil || t.IsZero() || t.UnixNano() <= 0 {
		if err != nil {
			return time.Time{}, fmt.Errorf("%w: %v", ErrMonoClockRead, err)
		}
		return time.Time{}, ErrMonoClockRead
	}
	return t, nil
}

// leaseCrossDomain reports whether a persisted lease's BootID domain cannot be
// directly compared against the current monotonic clock in tagged builds:
// either the lease domain is torn (leaseBoot == "") or it belongs to a different
// boot (leaseBoot != current boot_id). Untagged builds always return false.
func leaseCrossDomain(leaseBoot string) (crossBoot, torn bool) {
	cur := nowBootID()
	if cur == "" {
		return false, false
	}
	if leaseBoot == "" {
		return true, true
	}
	if cur != leaseBoot {
		return true, false
	}
	return false, false
}

// checkLeaseExpired performs ONE fresh, stateless clock sample at a lease
// deadline checkpoint and compares it against the lease deadline.
//
//   - Untagged (nowBootID() == ""): calls envNow() ONCE and returns
//     (!sample.Before(until), nil) — identical to legacy wall-clock behavior
//     with live sampling at every checkpoint and nil error.
//   - Tagged (nowBootID() != ""): calls sampleMonoNow() ONCE. On any read error
//     or non-positive reading it returns (false, ErrMonoClockRead-wrapped err);
//     the caller MUST return err immediately and MUST NOT m.fail or persist.
//     On success, when leaseBoot matches the current boot_id it compares the
//     freshly sampled CLOCK_BOOTTIME against leaseUntil; when the lease domain
//     is cross-boot or torn (leaseBoot == "" or != current boot_id) it returns
//     (false, nil) so callers never mis-kill a lease on a cross-domain value and
//     instead route to cross-domain refusal or recover() rebind logic (see
//     leaseCrossDomain).
func checkLeaseExpired(envNow func() time.Time, leaseBoot string, until time.Time) (expired bool, err error) {
	// Production strict domain: verify boot_id readability FIRST so a kernel
	// boot_id read fault never falls through to the wall-clock (nowBootID()=="")
	// branch below.
	if strictBootIDCheck != nil {
		// Single-shot strict domain: read boot_id ONCE via strictBootIDCheck and
		// sample the monotonic clock ONCE via sampleMonoNow. NEVER re-read
		// nowBootID() a second time (whose failure returning "" would silently
		// fall through to wall-clock time comparison).
		bid, serr := strictBootIDCheck()
		if serr != nil || bid == "" {
			return false, fmt.Errorf("%w: boot_id read failed in lease check: %v", ErrMonoClockRead, serr)
		}
		sample, serr := sampleMonoNow()
		if serr != nil {
			return false, fmt.Errorf("%w (checkpoint lease check)", serr)
		}
		if leaseBoot == "" || bid != leaseBoot {
			// Cross-boot or torn lease domain: never compare same-domain expiry.
			return false, nil
		}
		return !sample.Before(until), nil
	}
	if nowBootID() == "" {
		now := envNow()
		return !now.Before(until), nil
	}
	sample, serr := sampleMonoNow()
	if serr != nil {
		return false, fmt.Errorf("%w (checkpoint lease check)", serr)
	}
	if crossBoot, _ := leaseCrossDomain(leaseBoot); crossBoot {
		// Cross-boot or torn lease domain: never compare old monotonic values
		// against this boot's CLOCK_BOOTTIME as a same-domain expiry.
		return false, nil
	}
	return !sample.Before(until), nil
}

// clockLeaseGuard performs ONE stateless monotonic sample plus same-sample
// domain comparison. Returns crossDomain=true (and err=nil) for cross-boot
// leases, or ErrTornLeaseDomain when leaseBootID is empty.
func clockLeaseGuard(envNow func() time.Time, leaseBootID string, leaseUntil time.Time) (now time.Time, expired bool, crossDomain bool, err error) {
	if nowBootID() == "" {
		return envNow(), false, false, nil
	}
	sample, serr := sampleMonoNow()
	if serr != nil {
		return time.Time{}, false, false, serr
	}
	crossBoot, torn := leaseCrossDomain(leaseBootID)
	if torn {
		return sample, false, true, ErrTornLeaseDomain
	}
	if crossBoot {
		return sample, false, true, nil
	}
	return sample, !sample.Before(leaseUntil), false, nil
}

// clockBootID identifies the current kernel boot. Empty means untracked.
var clockBootID = func() string { return "" }

// nowBootID returns the current kernel boot_id for binding persisted lease
// deadlines to CLOCK_BOOTTIME. Untagged builds return "" (wall-clock behavior).
var nowBootID = func() string { return "" }

// strictBootIDCheck, when non-nil (bound by BindProductionMonotonicHooks on
// Linux), forces lease checks to fail closed on boot_id read failure instead of
// entering the untagged `nowBootID() == ""` wall-clock branch. Declared here in
// the untagged file so cross-GOOS builds always see the symbol.
var strictBootIDCheck func() (string, error)

// bootLeaseExpired is a pure comparison helper retained for callers that only
// need a boolean answer (no state transition decision). It takes at most ONE
// monotonic sample and on clock error or invalid zero sample returns true
// (refuse). State-advancing/recovery paths MUST instead use checkLeaseExpired so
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
