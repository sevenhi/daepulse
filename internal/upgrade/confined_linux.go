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

func trustedAncestorDirOK(st syscall.Stat_t, wantUID uint32, allowOwnGroupWrite bool) bool {
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	uid := uint32(st.Uid)
	if uid != 0 && uid != wantUID {
		return false
	}
	if st.Mode&0002 != 0 && st.Mode&syscall.S_ISVTX == 0 {
		return false
	}
	if st.Mode&0020 != 0 && st.Mode&syscall.S_ISVTX == 0 {
		// Go's testing.T.TempDir creates 0777 (masked by umask, commonly 0775)
		// directories owned by the test euid. Permit own-group write only on a
		// non-root directory owned by wantUID with that euid's primary gid;
		// root-owned or foreign-group writable ancestors remain rejected.
		if !allowOwnGroupWrite || wantUID == 0 || uid != wantUID || uint32(st.Gid) != uint32(os.Getegid()) {
			return false
		}
	}
	return st.Mode&0700 == 0700
}

// openTrustedParentDir walks from "/" component-by-component with openat2
// (RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS, no NO_XDEV) and verifies owner and
// permission trust for every ancestor directory.
func openTrustedParentDir(path string, wantUID uint32, allowOwnGroupWrite bool) (*os.File, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) || clean != path {
		return nil, ErrUnsafeFS
	}
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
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
		if syscall.Fstat(curFD, &st) != nil || !trustedAncestorDirOK(st, wantUID, allowOwnGroupWrite) {
			_ = unix.Close(curFD)
			return nil, ErrUnsafeFS
		}
	}
	return os.NewFile(uintptr(curFD), clean), nil
}

// openConfinedDir opens an absolute directory as the leaf below its trusted
// parent using the two-phase boundary walk. The leaf itself is opened with
// RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS|NO_XDEV.
func openConfinedDir(path string) (*os.File, error) {
	return openConfinedDirWithPolicy(path, true)
}

func openConfinedDirWithPolicy(path string, allowOwnGroupWrite bool) (*os.File, error) {
	clean := filepath.Clean(path)
	if path == "" || !filepath.IsAbs(path) || clean != path || clean == "/" {
		return nil, ErrUnsafeFS
	}
	base := filepath.Base(clean)
	if err := ValidateName(base); err != nil {
		return nil, err
	}
	parent, err := openTrustedParentDir(filepath.Dir(clean), uint32(os.Geteuid()), allowOwnGroupWrite)
	if err != nil {
		return nil, err
	}
	fd, oerr := openConfinedEntryFD(int(parent.Fd()), base, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	_ = parent.Close()
	if oerr != nil {
		return nil, oerr
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		_ = unix.Close(fd)
		return nil, ErrUnsafeFS
	}
	return os.NewFile(uintptr(fd), clean), nil
}

// openConfinedDirStrict opens a directory with strict ancestor permission
// checks (no group/world write even for euid-owned test directories).
func openConfinedDirStrict(path string) (*os.File, error) {
	return openConfinedDirWithPolicy(path, false)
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
		dir, err = openTrustedParentDir("/", uint32(os.Geteuid()), true)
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
// acquired and verifies the locked descriptor's live fstat still matches the
// reopened O_RDONLY descriptor by dev+ino. Reopening through dirfd with
// O_NOFOLLOW and confined resolution rejects rename/replace/symlink races.
func VerifyReopenedIdentityAt(dir *os.File, name string, locked *os.File) error {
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
		lockedSt.Dev != reopenedSt.Dev || lockedSt.Ino != reopenedSt.Ino {
		return denied
	}
	return nil
}
