//go:build linux

package upgrade

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Shared production Linux system primitives. Both the untagged production
// code and the daepulse_vm_harness tagged harness delegate to these helpers so
// dirfd/O_NOFOLLOW/fsync/renameat/clock/proc semantics have one implementation.

const (
	maxSecureNameLen = 255
	rootUID          = 0
)

var ErrUnsafeFS = errors.New("unsafe filesystem target")

// ValidateName rejects empty, dot, dot-dot, slash-containing or NUL names for
// single-component dirfd operations.
func ValidateName(name string) error {
	if name == "" || name == "." || name == ".." || len(name) > maxSecureNameLen {
		return ErrUnsafeFS
	}
	if strings.ContainsAny(name, "/\x00") {
		return ErrUnsafeFS
	}
	return nil
}

func fstatFD(fd int) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	err := syscall.Fstat(fd, &st)
	return st, err
}

func checkRootDirMode(st syscall.Stat_t, perm uint32) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return ErrUnsafeFS
	}
	if st.Uid != rootUID || uint32(st.Mode&0777) != perm || st.Mode&0022 != 0 {
		return ErrUnsafeFS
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
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(rootFD)
	curFD := rootFD
	cur := "/"
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if curFD != rootFD {
			syscall.Close(curFD)
		}
		if err != nil {
			return fmt.Errorf("openat %s: %w", cur+"/"+part, err)
		}
		curFD = next
		cur = filepath.Join(cur, part)
		st, err := fstatFD(curFD)
		if err != nil || st.Uid != rootUID || st.Mode&0022 != 0 {
			if curFD != rootFD {
				syscall.Close(curFD)
			}
			return fmt.Errorf("untrusted parent dir %s (uid=%d mode=%o)", cur, st.Uid, st.Mode&07777)
		}
	}
	if curFD != rootFD {
		syscall.Close(curFD)
	}
	return nil
}

// OpenRootChainDir opens an absolute directory by walking component-by-component
// with O_RDONLY|O_DIRECTORY|O_NOFOLLOW from "/" and requires each component
// (including the final directory) to be uid 0 with exact permission perm
// (e.g. 0700) and no group/world write bits.
func OpenRootChainDir(path string, perm uint32) (*os.File, error) {
	clean := filepath.Clean(path)
	if !strings.HasPrefix(clean, "/") {
		return nil, ErrUnsafeFS
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	curFD := fd
	if clean != "/" {
		for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
			if part == "" {
				continue
			}
			if err := ValidateName(part); err != nil {
				return nil, err
			}
			next, err := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if curFD != fd {
				syscall.Close(curFD)
			}
			if err != nil {
				return nil, fmt.Errorf("openat %s: %w", part, err)
			}
			curFD = next
			st, err := fstatFD(curFD)
			if err != nil || st.Uid != rootUID || st.Mode&0022 != 0 {
				syscall.Close(curFD)
				return nil, ErrUnsafeFS
			}
		}
	}
	st, err := fstatFD(curFD)
	if err != nil || checkRootDirMode(st, perm) != nil {
		if curFD != fd {
			syscall.Close(curFD)
		}
		return nil, ErrUnsafeFS
	}
	return os.NewFile(uintptr(curFD), clean), nil
}

// OpenChainDirUID opens an absolute directory via component-by-component
// O_NOFOLLOW|O_DIRECTORY walk, requiring each component to be owned by wantUID
// and free of group/world write, with the final directory at exact perm.
// This supports both root-owned production paths (wantUID=0) and non-root test roots.
func OpenChainDirUID(path string, perm uint32, wantUID uint32) (*os.File, error) {
	clean := filepath.Clean(path)
	if !strings.HasPrefix(clean, "/") {
		return nil, ErrUnsafeFS
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	curFD := fd
	if clean != "/" {
		for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
			if part == "" {
				continue
			}
			if err := ValidateName(part); err != nil {
				return nil, err
			}
			next, err := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if curFD != fd {
				syscall.Close(curFD)
			}
			if err != nil {
				return nil, fmt.Errorf("openat %s: %w", part, err)
			}
			curFD = next
			st, err := fstatFD(curFD)
			if err != nil || (uint32(st.Uid) != wantUID && uint32(st.Uid) != rootUID) || (st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0) {
				syscall.Close(curFD)
				return nil, ErrUnsafeFS
			}
		}
	}
	st, err := fstatFD(curFD)
	if err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || uint32(st.Uid) != wantUID || st.Mode&0777 != perm {
		if curFD != fd {
			syscall.Close(curFD)
		}
		return nil, ErrUnsafeFS
	}
	return os.NewFile(uintptr(curFD), clean), nil
}

// OpenDirAt opens a child directory relative to a pinned parent dirfd with
// O_RDONLY|O_DIRECTORY|O_NOFOLLOW.
func OpenDirAt(parent *os.File, name string) (*os.File, error) {
	if parent == nil || ValidateName(name) != nil {
		return nil, ErrUnsafeFS
	}
	fd, err := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// ReadFileAtNoFollow reads a regular single-link file under a pinned dirfd using
// O_RDONLY|O_NOFOLLOW|O_CLOEXEC, checking owner UID, optional exact perm and size
// bound without creating or mutating any file.
func ReadFileAtNoFollow(dir *os.File, name string, maxBytes int64, wantUID uint32, exactPerm uint32) ([]byte, error) {
	if dir == nil || ValidateName(name) != nil || maxBytes <= 0 {
		return nil, ErrUnsafeFS
	}
	fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := fstatFD(fd)
	if err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || uint32(st.Uid) != wantUID || uint64(st.Size) > uint64(maxBytes) {
		return nil, ErrUnsafeFS
	}
	if exactPerm != 0xFFFFFFFF && st.Mode&07777 != exactPerm {
		return nil, ErrUnsafeFS
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, ErrUnsafeFS
	}
	return b, nil
}

// RenameAtDir atomically renames oldName to newName within one pinned dirfd and
// fsyncs the directory so the rename is durable.
func RenameAtDir(dir *os.File, oldName, newName string) error {
	if dir == nil || ValidateName(oldName) != nil || ValidateName(newName) != nil {
		return ErrUnsafeFS
	}
	if err := syscall.Renameat(int(dir.Fd()), oldName, int(dir.Fd()), newName); err != nil {
		return err
	}
	return FsyncDir(dir)
}

// UnlinkAtDir unlinks a single-component name via dirfd and fsyncs the dir.
func UnlinkAtDir(dir *os.File, name string) error {
	if dir == nil || ValidateName(name) != nil {
		return ErrUnsafeFS
	}
	if err := syscall.Unlinkat(int(dir.Fd()), name); err != nil {
		return err
	}
	return FsyncDir(dir)
}

// FsyncDir fsyncs a pinned directory fd.
func FsyncDir(dir *os.File) error {
	if dir == nil {
		return ErrUnsafeFS
	}
	return syscall.Fsync(int(dir.Fd()))
}

// AtomicInstallAt writes data into a fresh O_CREAT|O_EXCL|O_NOFOLLOW temporary
// file in dir, fsyncs, applies finalPerm, fsyncs again, atomically renames it to
// finalName and fsyncs dir. Never follows or truncates symlinks in place.
func AtomicInstallAt(dir *os.File, finalName string, data []byte, finalPerm uint32) error {
	if dir == nil || ValidateName(finalName) != nil || finalPerm == 0 {
		return ErrUnsafeFS
	}
	// Refuse if an existing target is a symlink or directory (do not follow).
	var tst syscall.Stat_t
	if err := fstatatNoFollow(int(dir.Fd()), finalName, &tst); err == nil {
		if tst.Mode&syscall.S_IFMT != syscall.S_IFREG || tst.Nlink != 1 {
			return ErrUnsafeFS
		}
	} else if !errors.Is(err, syscall.ENOENT) {
		return err
	}
	var rb [16]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return err
	}
	tmp := ".tmp-" + hex.EncodeToString(rb[:])
	fd, err := syscall.Openat(int(dir.Fd()), tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer func() {
		f.Close()
		syscall.Unlinkat(int(dir.Fd()), tmp)
	}()
	if err := f.Chmod(os.FileMode(0600)); err != nil {
		return err
	}
	n, err := f.Write(data)
	if err != nil || n != len(data) {
		return ErrUnsafeFS
	}
	if err := syscall.Fsync(fd); err != nil {
		return err
	}
	if err := f.Chmod(os.FileMode(finalPerm)); err != nil {
		return err
	}
	if err := syscall.Fsync(fd); err != nil {
		return err
	}
	if err := syscall.Renameat(int(dir.Fd()), tmp, int(dir.Fd()), finalName); err != nil {
		return err
	}
	return syscall.Fsync(int(dir.Fd()))
}

// MkdirAtDir creates a child directory via mkdirat on a pinned parent dirfd,
// chmods it to exact perm (0700), fsyncs both and returns the opened child dir.
func MkdirAtDir(parent *os.File, name string, perm uint32) (*os.File, error) {
	if parent == nil || ValidateName(name) != nil || perm&0022 != 0 {
		return nil, ErrUnsafeFS
	}
	pfd := int(parent.Fd())
	if err := syscall.Mkdirat(pfd, name, perm); err != nil {
		if !errors.Is(err, syscall.EEXIST) {
			return nil, err
		}
	}
	fd, err := syscall.Openat(pfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), name)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		d.Close()
		return nil, ErrUnsafeFS
	}
	if st.Mode&0777 != perm {
		if err := syscall.Fchmod(fd, perm); err != nil {
			d.Close()
			return nil, err
		}
	}
	if err := syscall.Fsync(fd); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func fstatatNoFollow(dirfd int, path string, st *syscall.Stat_t) error {
	return vmFstatat(dirfd, path, st)
}

// StatfsSample is a pure snapshot of fstatfs + dirfd fstat device id.
type StatfsSample struct {
	Dev    uint64
	Bsize  int64
	Bavail uint64
	Favail uint64
}

// StatfsAtDir collects Fstatfs + Fstat on a pinned dirfd so space and inode
// accounting is tied to the actual target filesystem device (st.Dev).
func StatfsAtDir(dir *os.File) (StatfsSample, error) {
	if dir == nil {
		return StatfsSample{}, ErrUnsafeFS
	}
	fd := int(dir.Fd())
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &st); err != nil {
		return StatfsSample{}, err
	}
	fst, err := fstatFD(fd)
	if err != nil {
		return StatfsSample{}, err
	}
	if st.Bsize <= 0 {
		return StatfsSample{}, errors.New("invalid statfs block size")
	}
	return StatfsSample{Dev: fst.Dev, Bsize: st.Bsize, Bavail: st.Bavail, Favail: st.Ffree}, nil
}

// CheckFSRequirements checks available bytes (Bavail*Bsize) and available inodes
// (Favail), deduplicating multiple paths on the same st_dev (using the minimum
// observed available space/inodes for that device). minBytes must already
// include rollback redundancy (old backup + new binary + safety margin).
func CheckFSRequirements(samples []StatfsSample, minBytes uint64, minInodes uint64) error {
	if len(samples) == 0 || minBytes == 0 {
		return errors.New("no filesystem samples or invalid requirement")
	}
	byDev := map[uint64]StatfsSample{}
	for _, s := range samples {
		if s.Bsize <= 0 {
			return errors.New("invalid block size")
		}
		if prev, ok := byDev[s.Dev]; !ok {
			byDev[s.Dev] = s
		} else {
			if s.Bavail < prev.Bavail {
				prev.Bavail = s.Bavail
			}
			if s.Favail < prev.Favail {
				prev.Favail = s.Favail
			}
			byDev[s.Dev] = prev
		}
	}
	for dev, s := range byDev {
		availBytes := s.Bavail * uint64(s.Bsize)
		if availBytes < minBytes {
			return fmt.Errorf("filesystem dev=%d insufficient space: avail=%d required=%d (includes rollback redundancy)", dev, availBytes, minBytes)
		}
		if s.Favail < minInodes {
			return fmt.Errorf("filesystem dev=%d insufficient inodes: avail=%d required=%d", dev, s.Favail, minInodes)
		}
	}
	return nil
}

func clockBoottime() (int64, error) {
	var ts syscall.Timespec
	// CLOCK_BOOTTIME = 7 on Linux; single syscall sample, no caching/latch.
	_, _, errno := syscall.RawSyscall(syscall.SYS_CLOCK_GETTIME, 7, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return 0, errno
	}
	return ts.Sec*int64(time.Second) + ts.Nsec, nil
}

func readBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// clockBoottimeHook is replaceable in unit tests to simulate clock_gettime
// failure. Production value is clockBoottime (CLOCK_BOOTTIME syscall).
var clockBoottimeHook = clockBoottime

// ErrClockBoottimeFailClosed is returned when CLOCK_BOOTTIME cannot be read.
// Callers must NEVER fall back to wall-clock time.Now() on clock failure.
var ErrClockBoottimeFailClosed = errors.New("CLOCK_BOOTTIME read failed: fail-closed")

// currentMonoNS returns raw kernel CLOCK_BOOTTIME nanoseconds and current
// boot_id with a single error-propagating sample (no global latch/pin).
func currentMonoNS() (int64, string, error) {
	ns, err := clockBoottimeHook()
	if err != nil {
		return 0, readBootID(), fmt.Errorf("%w: %v", ErrClockBoottimeFailClosed, err)
	}
	return ns, readBootID(), nil
}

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
	return FsyncDir(dir)
}

func sysFstatatTrap() uintptr {
	// arm64: SYS_FSTATAT = 79 (newfstatat); amd64: SYS_NEWFSTATAT = 262.
	if runtime.GOARCH == "arm64" {
		return 79
	}
	return 262
}

// ReadFileAtNoFollowAnyUID reads a regular single-link non-group/world-writable
// file relative to a pinned dirfd via O_RDONLY|O_NOFOLLOW, returning its bytes
// and UID. It accepts uid 0 or the current euid (for non-root temp tests).
func ReadFileAtNoFollowAnyUID(dir *os.File, name string, maxBytes int64) ([]byte, uint32, error) {
	if dir == nil || ValidateName(name) != nil || maxBytes <= 0 {
		return nil, 0, ErrUnsafeFS
	}
	fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := fstatFD(fd)
	if err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return nil, 0, ErrUnsafeFS
	}
	uid := uint32(st.Uid)
	if uid != rootUID && uid != uint32(os.Geteuid()) {
		return nil, 0, ErrUnsafeFS
	}
	if st.Mode&0022 != 0 || uint64(st.Size) > uint64(maxBytes) {
		return nil, 0, ErrUnsafeFS
	}
	b := make([]byte, 0, st.Size)
	buf := make([]byte, 32768)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			b = append(b, buf[:n]...)
			if int64(len(b)) > maxBytes {
				return nil, 0, ErrUnsafeFS
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, 0, rerr
		}
	}
	if int64(len(b)) != st.Size {
		return nil, 0, ErrUnsafeFS
	}
	return b, uid, nil
}

// OpenDirWalkNoFollow opens an absolute directory component-by-component with
// O_NOFOLLOW|O_DIRECTORY and verifies each component is not group/world-writable
// and is owned by uid 0 or current euid, with final dir at one of allowPerms.
func OpenDirWalkNoFollow(path string, allowPerms ...uint32) (*os.File, error) {
	clean := filepath.Clean(path)
	if !strings.HasPrefix(clean, "/") {
		return nil, ErrUnsafeFS
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	curFD := fd
	if clean != "/" {
		for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
			if part == "" {
				continue
			}
			if err := ValidateName(part); err != nil {
				return nil, err
			}
			next, err := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if curFD != fd {
				syscall.Close(curFD)
			}
			if err != nil {
				return nil, err
			}
			curFD = next
			st, err := fstatFD(curFD)
			if err != nil || (uint32(st.Uid) != rootUID && uint32(st.Uid) != uint32(os.Geteuid())) || (st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0) {
				syscall.Close(curFD)
				return nil, ErrUnsafeFS
			}
		}
	}
	st, err := fstatFD(curFD)
	if err != nil {
		if curFD != fd {
			syscall.Close(curFD)
		}
		return nil, err
	}
	ok := len(allowPerms) == 0
	for _, p := range allowPerms {
		if uint32(st.Mode&0777) == p {
			ok = true
		}
	}
	if !ok {
		if curFD != fd {
			syscall.Close(curFD)
		}
		return nil, ErrUnsafeFS
	}
	return os.NewFile(uintptr(curFD), clean), nil
}

func safeWalkDirMode(st syscall.Stat_t, wantUID uint32) bool {
	if uint32(st.Uid) != wantUID || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	// Group/world writable is only safe on sticky directories (e.g. /tmp).
	if st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0 {
		return false
	}
	return true
}
