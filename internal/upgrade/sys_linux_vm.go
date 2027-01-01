//go:build daepulse_vm_harness && linux

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const HarnessSentinelPath = "/etc/daepulse-vm-harness.sentinel"
const HarnessSentinelToken = "daepulse-vm-harness-v1\n"

// VerifyHarnessSentinel checks the root-owned non-group/world-writable regular
// file opened with O_NOFOLLOW. Shared by every harness-tagged executable.
func VerifyHarnessSentinel() error {
	fd, err := syscall.Open(HarnessSentinelPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("harness sentinel open: %w", err)
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return errors.New("harness sentinel fstat")
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Mode&0022 != 0 {
		return fmt.Errorf("harness sentinel mode/uid unsafe: mode=%o uid=%d", st.Mode, st.Uid)
	}
	var buf [256]byte
	n, err := syscall.Read(fd, buf[:])
	if err != nil || string(buf[:n]) != HarnessSentinelToken {
		return errors.New("harness sentinel content mismatch")
	}
	return nil
}

// ErrClockBoottimeFailClosed is declared in system_linux.go (shared).

func init() {
	vaultDirPerm = func(st syscall.Stat_t) bool { return st.Uid == 0 && st.Mode&0022 == 0 }
	lockSafetyCheck = func(f, dir *os.File) error {
		dirName := dir.Name()
		if !filepath.IsAbs(dirName) || parentChainErr(dirName) != nil {
			return errors.New("lock parent chain untrusted")
		}
		var fst, lst syscall.Stat_t
		if syscall.Fstat(int(f.Fd()), &fst) != nil {
			return errors.New("lock fstat failed")
		}
		if err := vmFstatat(int(dir.Fd()), lockName, &lst); err != nil {
			return errors.New("lock fstatat via dirfd failed")
		}
		if fst.Dev != lst.Dev || fst.Ino != lst.Ino || fst.Nlink != 1 || lst.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return errors.New("lock identity mismatch")
		}
		return nil
	}
	// Bind monoNowE directly to shared CLOCK_BOOTTIME helper (mono_clock_linux.go).
	// Identical behavior to production BindProductionMonotonicHooks: one syscall
	// sample, non-positive/errno returns ErrMonoClockRead, never wall clock.
	monoNowE = func() (time.Time, error) { return sampleClockBoottime() }
	monoNow = sampleMonoNowForHooks
	clockBootID = readBootIDMonotonic
	nowBootID = readBootIDMonotonic
	// Bind strictBootIDCheck to the shared strict reader wrapper that delegates
	// to the current nowBootID hook (so harness tests injecting simulated boot_id
	// via nowBootID keep identical semantics, while real boot_id failures never
	// silently fall back to wall-clock inside checkLeaseExpired).
	strictBootIDCheck = func() (string, error) {
		s := nowBootID()
		if s == "" {
			return "", ErrBootIDRead
		}
		return s, nil
	}
	monoOffset = func() time.Duration { return 0 }
}

func init() {
	syncAfterDirChange = func(dir *os.File) error {
		// Fsync directory fd (covers renameat/unlinkat durability); also verify
		// the dirfd still matches a root-owned non-writable parent chain.
		st, err := dir.Stat()
		if err != nil {
			return err
		}
		if st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
			return errors.New("parent dir ownership changed")
		}
		return dir.Sync()
	}
}

// VMStatfs checks filesystem free/total space on a pinned dirfd and verifies
// the underlying device id via fstat of the same dirfd.
func VMStatfs(dirfd int) (free, total uint64, dev uint64, err error) {
	var st syscall.Statfs_t
	var fst syscall.Stat_t
	if err = syscall.Fstatfs(dirfd, &st); err != nil {
		return
	}
	if err = syscall.Fstat(dirfd, &fst); err != nil {
		return
	}
	if st.Bsize <= 0 {
		err = errors.New("bad bsize")
		return
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize), fst.Dev, nil
}

// VMMonoNow returns the monotonic clock timestamp in pure CLOCK_BOOTTIME
// nanoseconds (time.Unix(0, CLOCK_BOOTTIME_ns)) for this boot.
func VMMonoNow() time.Time { return monoNow() }

// VMProcProcess inspects /proc/<pid>/stat using shared procProcess.
func VMProcProcess(pid int) (VMProcess, error) {
	p, err := procProcess(pid)
	return toProc(p), err
}

func VMProcExePath(pid int) string              { return procExePath(pid) }
func VMProcTCPInodes(port int) []uint64         { return procTCPInodes(port) }
func VMFdSocketsForPID(pid int) map[uint64]bool { return fdSocketsForPID(pid) }

// VMParseProcStat is exported for unit tests of comm parsing with ')' inside.
func VMParseProcStat(raw string) (string, int64, error) { return parseProcStat(raw) }

// VMEnsureParentChain verifies uid==0 and mode&0022==0 for every parent dir.
func VMEnsureParentChain(path string) error { return EnsureParentChain(path) }

// VMRootDirFD opens a directory with O_DIRECTORY|O_NOFOLLOW after checking chain.
func VMRootDirFD(path string) (int, error) {
	if err := EnsureParentChain(filepath.Dir(path)); err != nil {
		return -1, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	return fd, err
}
