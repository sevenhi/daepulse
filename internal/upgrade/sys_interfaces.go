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

// clockBootID identifies the current kernel boot. Empty means untracked.
var clockBootID = func() string { return "" }

// nowBootID returns the current kernel boot_id for binding persisted lease
// deadlines to CLOCK_BOOTTIME. Untagged builds return "" (wall-clock behavior).
var nowBootID = func() string { return "" }

// bootLeaseExpired compares a persisted lease deadline without using the wall
// clock within one boot_id. In untagged builds (or legacy records without a
// BootID) it preserves the exact original wall-clock comparison.
// Across different boot_ids, monotonic values must never be compared directly;
// the lease is treated as not wall-expired here so the reboot recovery path
// takes ownership and re-binds the deadline to the new boot's CLOCK_BOOTTIME.
func bootLeaseExpired(now time.Time, leaseBootID string, leaseUntil time.Time) bool {
	cur := nowBootID()
	if cur == "" || leaseBootID == "" {
		return !now.Before(leaseUntil)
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
