//go:build linux

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Confined filesystem resolution flags.
//
// The first phase walks from "/" to the trusted parent directory without
// RESOLVE_NO_XDEV: crossing the root mount (e.g. into /tmp or /etc on a
// separate filesystem) is legitimate. The second phase opens the trusted
// directory itself and every entry below it while forcing NO_XDEV so a bind
// mount cannot substitute the vault, material directory or any entry.
const (
	confinedResolveRoot    = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS
	confinedResolveBeneath = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV
)

// Test seams for syscall-level failure injection.
var (
	openat2Fn      = unix.Openat2
	statxMountIDFn = unix.Statx
)

// openat2Confined is the single low-level confined open primitive. It never
// falls back to openat/open for any error (including ENOSYS/EINVAL/EPERM/EXDEV).
func openat2Confined(dirfd int, name string, flags int, mode uint32, resolve uint64) (int, error) {
	if dirfd < 0 {
		return -1, ErrUnsafeFS
	}
	if err := ValidateName(name); err != nil {
		return -1, err
	}
	if flags&unix.O_TMPFILE == unix.O_TMPFILE {
		return -1, fmt.Errorf("%w: O_TMPFILE is forbidden", ErrUnsafeFS)
	}
	if flags&syscall.O_CREAT != 0 {
		if flags&syscall.O_EXCL == 0 {
			return -1, fmt.Errorf("%w: O_CREAT requires O_EXCL", ErrUnsafeFS)
		}
		if mode == 0 || mode&^uint32(0777) != 0 {
			return -1, fmt.Errorf("%w: invalid create mode", ErrUnsafeFS)
		}
	} else {
		if flags&syscall.O_EXCL != 0 {
			return -1, fmt.Errorf("%w: O_EXCL requires O_CREAT", ErrUnsafeFS)
		}
		// openat2 returns EINVAL when how.Mode != 0 for a non-creating open.
		// The ABI requires Mode=0 whenever O_CREAT/O_TMPFILE are absent.
		mode = 0
	}
	how := &unix.OpenHow{
		Flags:   uint64(flags | syscall.O_CLOEXEC | syscall.O_NOFOLLOW),
		Mode:    uint64(mode),
		Resolve: resolve,
	}
	fd, err := openat2Fn(dirfd, name, how)
	if err != nil {
		// Deliberately no fallback path: all openat2 failures propagate.
		// Return the raw syscall error so os.IsNotExist and errors.Is keep
		// working for callers that historically received syscall.Openat errors.
		return -1, err
	}
	return fd, nil
}

// openConfinedEntryFD opens one whitelisted single-component entry relative to
// an already-trusted directory fd, forcing BENEATH|NO_SYMLINKS|NO_MAGICLINKS|
// NO_XDEV plus O_CLOEXEC|O_NOFOLLOW.
func openConfinedEntryFD(dirfd int, name string, flags int, mode uint32) (int, error) {
	return openat2Confined(dirfd, name, flags, mode, confinedResolveBeneath)
}

// trustedAncestorDirOK validates an ancestor directory component strictly:
// directory type, owner (root or expected euid), owner rwx, and no group/world
// write unless the component is sticky (e.g. /tmp). No test-only relaxation is
// permitted here; production callers always use this strict policy.
func trustedAncestorDirOK(st syscall.Stat_t, wantUID uint32) bool {
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	uid := uint32(st.Uid)
	if uid != 0 && uid != wantUID {
		return false
	}
	if st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0 {
		return false
	}
	return st.Mode&0700 == 0700
}

// trustedLeafDirOK validates the target leaf/direct-parent directory strictly:
// it must be owned by wantUID, have no group/world write bits (sticky does not
// exempt a target directory), and grant the owner rwx.
func trustedLeafDirOK(st syscall.Stat_t, wantUID uint32) bool {
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	if uint32(st.Uid) != wantUID {
		return false
	}
	if st.Mode&0022 != 0 {
		return false
	}
	return st.Mode&0700 == 0700
}

// openTrustedParentDir walks from "/" component-by-component with openat2
// (RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS, no NO_XDEV) and verifies owner and
// permission trust for "/" and every ancestor directory.
func openTrustedParentDir(path string, wantUID uint32) (*os.File, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || clean != path {
		return nil, ErrUnsafeFS
	}
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var rootSt syscall.Stat_t
	if syscall.Fstat(rootFD, &rootSt) != nil || !trustedAncestorDirOK(rootSt, wantUID) {
		_ = unix.Close(rootFD)
		return nil, ErrUnsafeFS
	}
	if clean == "/" {
		return os.NewFile(uintptr(rootFD), "/"), nil
	}
	curFD := rootFD
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if part == "" {
			continue
		}
		next, oerr := openat2Confined(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY, 0, confinedResolveRoot)
		if oerr != nil {
			_ = unix.Close(curFD)
			return nil, oerr
		}
		_ = unix.Close(curFD)
		curFD = next
		var st syscall.Stat_t
		if syscall.Fstat(curFD, &st) != nil || !trustedAncestorDirOK(st, wantUID) {
			_ = unix.Close(curFD)
			return nil, ErrUnsafeFS
		}
	}
	return os.NewFile(uintptr(curFD), clean), nil
}

// trustedRootDirectParentOK validates "/" when it is itself the direct parent
// of a target entry (e.g. /file): root must be owned by uid 0, be a directory,
// grant owner rwx, and have no group/world write bits (sticky does not exempt
// the direct parent of the target from the strict policy).
func trustedRootDirectParentOK(st syscall.Stat_t) bool {
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || uint32(st.Uid) != 0 || st.Mode&0022 != 0 {
		return false
	}
	return st.Mode&0700 == 0700
}

// openConfinedDir opens an absolute directory as the leaf below its trusted
// parent using the two-phase boundary walk. The root "/", all ancestors, and
// the leaf itself are validated with the strict production policy. The leaf is
// opened with RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS|NO_XDEV.
func openConfinedDir(path string) (*os.File, error) {
	clean := filepath.Clean(path)
	if path == "" || !filepath.IsAbs(path) || clean != path || clean == "/" {
		return nil, ErrUnsafeFS
	}
	base := filepath.Base(clean)
	if err := ValidateName(base); err != nil {
		return nil, err
	}
	wantUID := uint32(os.Geteuid())
	parent, err := openTrustedParentDir(filepath.Dir(clean), wantUID)
	if err != nil {
		return nil, err
	}
	fd, oerr := openConfinedEntryFD(int(parent.Fd()), base, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	_ = parent.Close()
	if oerr != nil {
		return nil, oerr
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || !trustedLeafDirOK(st, wantUID) {
		_ = unix.Close(fd)
		return nil, ErrUnsafeFS
	}
	return os.NewFile(uintptr(fd), clean), nil
}

// openConfinedDirStrict is retained for existing callers; both entry points
// enforce the same strict production policy.
func openConfinedDirStrict(path string) (*os.File, error) {
	return openConfinedDir(path)
}

// openConfinedPathEntry opens the final component of an absolute path after
// first pinning its parent directory with the two-phase boundary walk.
func openConfinedPathEntry(path string, flags int, mode uint32) (*os.File, error) {
	clean := filepath.Clean(path)
	if path == "" || !filepath.IsAbs(path) || clean != path || clean == "/" {
		return nil, ErrUnsafeFS
	}
	dirPath := filepath.Dir(clean)
	base := filepath.Base(clean)
	if err := ValidateName(base); err != nil {
		return nil, err
	}
	var dir *os.File
	var err error
	if dirPath == "/" {
		dir, err = openTrustedParentDir("/", uint32(os.Geteuid()))
		if err == nil {
			var st syscall.Stat_t
			if syscall.Fstat(int(dir.Fd()), &st) != nil || !trustedRootDirectParentOK(st) {
				_ = dir.Close()
				err = ErrUnsafeFS
			}
		}
	} else {
		dir, err = openConfinedDir(dirPath)
	}
	if err != nil {
		return nil, err
	}
	fd, oerr := openConfinedEntryFD(int(dir.Fd()), base, flags, mode)
	_ = dir.Close()
	if oerr != nil {
		return nil, oerr
	}
	return os.NewFile(uintptr(fd), clean), nil
}

// OpenConfinedLockAt opens or creates a single-component lock file relative to
// a trusted directory fd using the confined openat2 primitive and O_NONBLOCK
// (so a FIFO at the lock name never blocks the open). Creation is strictly
// O_CREAT|O_EXCL; EEXIST is followed by a non-creating reopen with Mode=0.
func OpenConfinedLockAt(dir *os.File, name string, writable, create bool) (*os.File, error) {
	if dir == nil {
		return nil, ErrUnsafeFS
	}
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	baseFlags := syscall.O_RDONLY
	if writable {
		baseFlags = syscall.O_RDWR
	}
	baseFlags |= syscall.O_NONBLOCK
	if !create {
		fd, err := openConfinedEntryFD(int(dir.Fd()), name, baseFlags, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	for attempt := 0; attempt < 4; attempt++ {
		fd, err := openConfinedEntryFD(int(dir.Fd()), name, baseFlags|syscall.O_CREAT|syscall.O_EXCL, 0600)
		if err == nil {
			return os.NewFile(uintptr(fd), name), nil
		}
		if !errors.Is(err, syscall.EEXIST) {
			return nil, err
		}
		// File already exists: reopen without O_CREAT so Mode is forced to 0.
		fd, err = openConfinedEntryFD(int(dir.Fd()), name, baseFlags, 0)
		if err == nil {
			return os.NewFile(uintptr(fd), name), nil
		}
		if !errors.Is(err, syscall.ENOENT) {
			return nil, err
		}
		// EEXIST raced with unlink: retry exclusive creation.
	}
	return nil, syscall.EAGAIN
}

// ValidateConfinedLockFile verifies that an opened lock FD is a regular
// single-link file with the expected UID and exact mode (including special
// bits). It never blocks or reads the file.
func ValidateConfinedLockFile(f *os.File, wantUID, wantMode uint32) error {
	if f == nil {
		return ErrUnsafeFS
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil ||
		st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Nlink != 1 || uint32(st.Uid) != wantUID ||
		st.Mode&07777 != wantMode {
		return ErrUnsafeFS
	}
	return nil
}

type mountIdentity struct {
	id     uint64
	unique bool
}

// statxMountIdentity identifies the containing mount point via statx rather
// than st_dev. On OverlayFS (`xino=off`) a directory and a regular file in the
// same mount can legitimately report different st_dev values.
func statxMountIdentity(fd int) (mountIdentity, error) {
	var stx unix.Statx_t
	if err := statxMountIDFn(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID_UNIQUE|unix.STATX_MNT_ID, &stx); err != nil {
		return mountIdentity{}, err
	}
	if stx.Mask&unix.STATX_MNT_ID_UNIQUE != 0 {
		return mountIdentity{id: stx.Mnt_id, unique: true}, nil
	}
	if stx.Mask&unix.STATX_MNT_ID != 0 {
		return mountIdentity{id: stx.Mnt_id, unique: false}, nil
	}
	return mountIdentity{}, errors.New("statx returned no mount id mask bit")
}

func sameMountIdentity(a, b mountIdentity) bool {
	return a.unique == b.unique && a.id == b.id
}

func sameMountFDs(fdA, fdB int) (bool, error) {
	a, err := statxMountIdentity(fdA)
	if err != nil {
		return false, err
	}
	b, err := statxMountIdentity(fdB)
	if err != nil {
		return false, err
	}
	return sameMountIdentity(a, b), nil
}

// verifySameMount enforces same-mount identity using statx mount IDs and never
// compares st_dev: overlayfs can report st_dev=20 for a directory and st_dev=21
// for files in the same mount. Same st_dev from different mounts (e.g. a bind
// mount) is still rejected because the mount IDs differ.
func verifySameMount(dirSt, fileSt syscall.Stat_t, dirFD, fileFD int) error {
	_ = dirSt
	_ = fileSt
	ok, err := sameMountFDs(dirFD, fileFD)
	if err != nil {
		return fmt.Errorf("%w: mount identity unavailable: %v", denied, err)
	}
	if !ok {
		return fmt.Errorf("%w: cross-mount object rejected", denied)
	}
	return nil
}

// VerifyReopenedIdentityAt reopens name by (dirfd, name) after flock has been
// acquired and verifies the locked and reopened descriptors are regular
// single-link files, the reopened FD matches the expected UID and exact mode,
// and its (dev, ino) matches the locked FD. Reopening through dirfd with
// O_NOFOLLOW, O_NONBLOCK and confined resolution rejects rename/replace/symlink
// races without blocking on FIFO entries.
func VerifyReopenedIdentityAt(dir *os.File, name string, locked *os.File, wantUID, wantMode uint32) error {
	if dir == nil || locked == nil {
		return ErrUnsafeFS
	}
	fd, err := openConfinedEntryFD(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var lockedSt, reopenedSt syscall.Stat_t
	if syscall.Fstat(int(locked.Fd()), &lockedSt) != nil || syscall.Fstat(fd, &reopenedSt) != nil {
		return ErrUnsafeFS
	}
	if lockedSt.Mode&syscall.S_IFMT != syscall.S_IFREG || reopenedSt.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		lockedSt.Nlink != 1 || reopenedSt.Nlink != 1 ||
		uint32(reopenedSt.Uid) != wantUID || reopenedSt.Mode&07777 != wantMode ||
		lockedSt.Dev != reopenedSt.Dev || lockedSt.Ino != reopenedSt.Ino {
		return denied
	}
	return nil
}
