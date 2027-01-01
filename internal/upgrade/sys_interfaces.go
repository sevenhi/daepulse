package upgrade

import (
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

// monoClockHealthy reports whether monotonic CLOCK_BOOTTIME reads succeed.
// In untagged builds it is always true (no monotonic clock requirement).
func monoClockHealthy() bool {
	_, err := monoNowE()
	return err == nil
}

// clockBootID identifies the current kernel boot. Empty means untracked.
var clockBootID = func() string { return "" }

// nowBootID returns the current kernel boot_id for binding persisted lease
// deadlines to CLOCK_BOOTTIME. Untagged builds return "" (wall-clock behavior).
var nowBootID = func() string { return "" }

// bootLeaseExpired compares a persisted lease deadline without using the wall
// clock within one boot_id. In untagged builds nowBootID() returns "" and this
// preserves the exact original wall-clock comparison `!now.Before(leaseUntil)`.
// VM tagged semantics (when cur := nowBootID() != ""):
//   - Clock read failure (monoClockHealthy()==false): fail-closed -> expired=true,
//     so no dangerous advance is permitted on an untrustworthy clock.
//   - Missing/empty leaseBootID (torn/interrupted deadline rebind or legacy
//     record lacking BootID): NEVER fall back to same-domain CLOCK_BOOTTIME
//     comparison (the deadline could belong to a previous boot or an unknown
//     coordinate domain). Treat as expired / fail-closed so callers enter the
//     safe failure/reboot-rebind path instead of comparing incomparable values.
//   - Different boot_id (cur != leaseBootID): false here so cross-boot reboot
//     recovery takes over and m.recover explicitly re-binds the deadline to the
//     current boot's CLOCK_BOOTTIME via rebindDeadline.
func bootLeaseExpired(now time.Time, leaseBootID string, leaseUntil time.Time) bool {
	cur := nowBootID()
	if cur == "" {
		return !now.Before(leaseUntil)
	}
	if !monoClockHealthy() {
		return true
	}
	if leaseBootID == "" {
		return true
	}
	if cur != leaseBootID {
		return false
	}
	return !now.Before(leaseUntil)
}

// wallNow is the wall clock source (used only for reporting/timestamps).
func wallNow() time.Time { return time.Now().Add(monoOffset()) }

var monoOffset = func() time.Duration { return 0 }

// syncAfterDirChange fsyncs the parent directory after renameat/unlinkat.
var syncAfterDirChange = func(dir *os.File) error { return dir.Sync() }
