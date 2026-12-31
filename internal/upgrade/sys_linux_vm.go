//go:build daepulse_vm_harness && linux

package upgrade

import (
	"runtime"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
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

// EnsureParentChain walks every component of an absolute directory path from
// '/' and verifies each is owned by uid 0 and not group/world-writable.
func EnsureParentChain(path string) error { return parentChainErr(path) }

func parentChainErr(path string) error {
	clean := filepath.Clean(path)
	if !strings.HasPrefix(clean, "/") {
		return errors.New("path must be absolute")
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	cur := "/"
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if err != nil {
			return fmt.Errorf("openat %s: %w", cur+"/"+part, err)
		}
		fd = next
		cur = filepath.Join(cur, part)
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return fmt.Errorf("untrusted parent dir %s", cur)
		}
	}
	return nil
}

func clockBoottime() (int64, error) {
	var ts syscall.Timespec
	// CLOCK_BOOTTIME = 7 on Linux
	_, _, errno := syscall.RawSyscall(syscall.SYS_CLOCK_GETTIME, 7, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return 0, errno
	}
	return ts.Sec*int64(time.Second) + ts.Nsec, nil
}

var (
	monoMu      sync.Mutex
	monoBoot    string
	monoBaseNS  int64
	monoWallOff int64
)

func readBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func currentMonoNS() (int64, string) {
	ns, err := clockBoottime()
	if err != nil {
		return time.Now().UnixNano(), readBootID()
	}
	boot := readBootID()
	monoMu.Lock()
	defer monoMu.Unlock()
	if monoBoot != boot || monoBaseNS == 0 || ns < monoBaseNS {
		monoBoot = boot
		monoBaseNS = ns
		// Anchor wall offset only when boot_id changes (or first init).
		// Within one boot, wall offset stays fixed so `date -s` cannot stretch
		// the monotonic anchor relative to wall-clock timestamps stored on disk.
		monoWallOff = time.Now().UnixNano() - ns
	}
	return ns, boot
}

func init() {
	vaultDirPerm = func(st syscall.Stat_t) bool { return st.Uid == 0 && st.Mode&0022 == 0 }
	monoNow = func() time.Time {
		ns, _ := currentMonoNS()
		monoMu.Lock()
		off := monoWallOff
		monoMu.Unlock()
		return time.Unix(0, ns+off)
	}
	clockBootID = readBootID
	monoOffset = func() time.Duration {
		_, _ = currentMonoNS()
		monoMu.Lock()
		defer monoMu.Unlock()
		return time.Duration(monoWallOff)
	}
}

// vmFstatat is a tiny helper to keep syscall interface explicit.
func vmFstatat(dirfd int, path string, st *syscall.Stat_t) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	_, _, errno := syscall.RawSyscall6(sysFstatatTrap(), uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(st)), 0x100, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func init() {
	lockSafetyCheck = func(f *os.File) error {
		name := f.Name()
		if !filepath.IsAbs(name) {
			// vault.open sets relative Name; read actual path from /proc/self/fdinfo.
			info, rerr := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
			if rerr == nil {
				for _, ln := range strings.Split(string(info), "\n") {
					if strings.HasPrefix(ln, "Name:") {
						name = strings.TrimSpace(strings.TrimPrefix(ln, "Name:"))
					}
				}
			}
		}
		if !filepath.IsAbs(name) {
			return fmt.Errorf("not abs: %q", name)
		}
		if err := parentChainErr(filepath.Dir(name)); err != nil {
			return fmt.Errorf("chain %s: %v", filepath.Dir(name), err)
		}
		var fst, lst syscall.Stat_t
		if syscall.Fstat(int(f.Fd()), &fst) != nil {
			return errors.New("lock fstat failed")
		}
		if vmFstatat(-100, name, &lst) != nil {
			return errors.New("lock fstatat failed")
		}
		if fst.Dev != lst.Dev || fst.Ino != lst.Ino || fst.Nlink != 1 || lst.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return errors.New("lock identity mismatch")
		}
		return nil
	}
}

func parseProcStat(raw string) (comm string, startTicks int64, err error) {
	l := strings.IndexByte(raw, '(')
	r := strings.LastIndexByte(raw, ')')
	if l < 0 || r <= l+1 || r+2 >= len(raw) {
		return "", 0, errors.New("malformed proc stat")
	}
	fields := strings.Fields(raw[r+2:])
	// fields[0] is field 3 (state); starttime is field 22 -> index 19.
	if len(fields) <= 19 {
		return "", 0, errors.New("short proc stat")
	}
	ticks, err := strconv.ParseInt(fields[19], 10, 64)
	return raw[l+1 : r], ticks, err
}

func procProcess(pid int) (process, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return process{}, err
	}
	_, ticks, err := parseProcStat(string(b))
	if err != nil {
		return process{}, err
	}
	return process{Boot: readBootID(), PID: int64(pid), Ticks: ticks}, nil
}

func procExePath(pid int) string {
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(p, " (deleted)")
}

// procTCPInodes returns socket inodes listening on port for IPv4 or IPv6 tcp.
// Handles little-endian hex addresses on aarch64.
func procTCPInodes(port int) []uint64 {
	out := map[uint64]bool{}
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" { // 0A == TCP_LISTEN
				continue
			}
			parts := strings.Split(f[1], ":")
			if len(parts) != 2 {
				continue
			}
			p, err1 := strconv.ParseUint(parts[1], 16, 16)
			ino, err2 := strconv.ParseUint(f[9], 10, 64)
			if err1 == nil && err2 == nil && int(p) == port && ino != 0 {
				out[ino] = true
			}
		}
	}
	res := make([]uint64, 0, len(out))
	for ino := range out {
		res = append(res, ino)
	}
	return res
}

// fdSocketsForPID returns socket inodes held by pid via /proc/<pid>/fd.
func fdSocketsForPID(pid int) map[uint64]bool {
	res := map[uint64]bool{}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return res
	}
	for _, e := range entries {
		t, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, e.Name()))
		if err == nil && strings.HasPrefix(t, "socket:[") && strings.HasSuffix(t, "]") {
			if ino, err := strconv.ParseUint(t[8:len(t)-1], 10, 64); err == nil {
				res[ino] = true
			}
		}
	}
	return res
}

func fsyncFileAndParent(fileFD int, dir *os.File) error {
	if err := syscall.Fsync(fileFD); err != nil {
		return err
	}
	return dir.Sync()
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

// VMMonoNow returns the boot-anchored monotonic clock as a wall-comparable
// timestamp. Its rate is CLOCK_BOOTTIME and its offset is fixed for a boot_id.
func VMMonoNow() time.Time { return monoNow() }

// ProcProcess inspects /proc/<pid>/stat using the last ')' for comm end.
func VMProcProcess(pid int) (VMProcess, error) {
	p, err := procProcess(pid)
	return toProc(p), err
}

func VMProcExePath(pid int) string { return procExePath(pid) }
func VMProcTCPInodes(port int) []uint64 { return procTCPInodes(port) }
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

func sysFstatatTrap() uintptr {
	// arm64: SYS_FSTATAT = 79 (newfstatat); amd64: SYS_NEWFSTATAT = 262.
	if runtime.GOARCH == "arm64" {
		return 79
	}
	return 262
}
