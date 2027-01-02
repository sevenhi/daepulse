//go:build linux

package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The production directory policy forbids group/world write bits on every
// ancestor and on the target leaf. Test temp directories are created with the
// process umask, so pin umask 022 in the test binary to keep t.TempDir()
// directories owner-only writable (never relax production checks).
func init() {
	syscall.Umask(022)
}

func testConfinedDir(t *testing.T) (*os.File, string) {
	t.Helper()
	dir := t.TempDir()
	f, err := openConfinedDir(dir)
	if err != nil {
		t.Fatalf("openConfinedDir(%s): %v", dir, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, dir
}

func TestOpenat2NonCreateForcesModeZero(t *testing.T) {
	dirFile, dir := testConfinedDir(t)
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	orig := openat2Fn
	defer func() { openat2Fn = orig }()
	var got unix.OpenHow
	calls := 0
	openat2Fn = func(dirfd int, path string, how *unix.OpenHow) (int, error) {
		calls++
		got = *how
		return orig(dirfd, path, how)
	}
	fd, err := openConfinedEntryFD(int(dirFile.Fd()), "file", syscall.O_RDONLY, 0600)
	if err != nil {
		t.Fatalf("non-create open failed (kernel EINVAL if how.Mode != 0): %v", err)
	}
	_ = unix.Close(fd)
	if calls != 1 {
		t.Fatalf("openat2 calls=%d want 1", calls)
	}
	if got.Mode != 0 {
		t.Fatalf("non-create openat2 Mode=%d want 0", got.Mode)
	}
	if got.Flags&uint64(syscall.O_CLOEXEC) == 0 || got.Flags&uint64(syscall.O_NOFOLLOW) == 0 {
		t.Fatalf("confined flags missing CLOEXEC/NOFOLLOW: %#x", got.Flags)
	}
	if got.Resolve != confinedResolveBeneath {
		t.Fatalf("confined resolve=%#x want %#x", got.Resolve, confinedResolveBeneath)
	}
}

func TestOpenat2ArgumentValidationAndCreationPolicy(t *testing.T) {
	dirFile, dir := testConfinedDir(t)
	for _, name := range []string{"", ".", "..", "a/b", "bad\x00name"} {
		if _, err := openConfinedEntryFD(int(dirFile.Fd()), name, syscall.O_RDONLY, 0); !errors.Is(err, ErrUnsafeFS) {
			t.Fatalf("name %q: err=%v want ErrUnsafeFS", name, err)
		}
	}
	// Illegal create/mode combinations are rejected explicitly before the
	// syscall; Linux openat2 would otherwise return EINVAL for some of them.
	if _, err := openConfinedEntryFD(int(dirFile.Fd()), "created", syscall.O_RDWR|syscall.O_CREAT, 0600); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("O_CREAT without O_EXCL: err=%v", err)
	}
	if _, err := openConfinedEntryFD(int(dirFile.Fd()), "created", syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL, 0); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("create with zero mode: err=%v", err)
	}
	if _, err := openConfinedEntryFD(int(dirFile.Fd()), "created", syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL, 07777); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("create with invalid mode bits: err=%v", err)
	}
	if _, err := openConfinedEntryFD(int(dirFile.Fd()), "created", syscall.O_RDONLY|syscall.O_EXCL, 0); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("O_EXCL without O_CREAT: err=%v", err)
	}
	if _, err := openConfinedEntryFD(int(dirFile.Fd()), "created", unix.O_TMPFILE|syscall.O_RDWR, 0600); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("O_TMPFILE: err=%v", err)
	}
	fd, err := openConfinedEntryFD(int(dirFile.Fd()), "created", syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		t.Fatalf("O_CREAT|O_EXCL create failed: %v", err)
	}
	_ = unix.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(int(dirFile.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "created")); err != nil || fi.IsDir() {
		t.Fatalf("created file missing: %v", err)
	}
}

func fakeStatxMountHook(id uint64, unique bool) func(int, string, int, int, *unix.Statx_t) error {
	return func(fd int, path string, flags int, mask int, stx *unix.Statx_t) error {
		if path != "" || flags&unix.AT_EMPTY_PATH == 0 || mask != unix.STATX_MNT_ID_UNIQUE|unix.STATX_MNT_ID {
			return syscall.EINVAL
		}
		if unique {
			stx.Mask = unix.STATX_MNT_ID_UNIQUE
		} else {
			stx.Mask = unix.STATX_MNT_ID
		}
		stx.Mnt_id = id
		return nil
	}
}

func TestSameMountIdentityOverlayDevDifferenceAndCrossMount(t *testing.T) {
	dirFile, dir := testConfinedDir(t)
	file, err := os.OpenFile(filepath.Join(dir, "file"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	orig := statxMountIDFn
	defer func() { statxMountIDFn = orig }()

	// OverlayFS dir st_dev=20, regular file st_dev=21 on the same mount: accept.
	statxMountIDFn = fakeStatxMountHook(4242, true)
	if err := verifySameMount(syscall.Stat_t{Dev: 20}, syscall.Stat_t{Dev: 21}, int(dirFile.Fd()), int(file.Fd())); err != nil {
		t.Fatalf("dir dev=20 / file dev=21 same mount rejected: %v", err)
	}
	// Classic STATX_MNT_ID mask is also honored when UNIQUE is unavailable.
	statxMountIDFn = fakeStatxMountHook(77, false)
	if err := verifySameMount(syscall.Stat_t{Dev: 20}, syscall.Stat_t{Dev: 21}, int(dirFile.Fd()), int(file.Fd())); err != nil {
		t.Fatalf("STATX_MNT_ID classic mount match rejected: %v", err)
	}
	// Same st_dev on two different mounts (e.g. bind mount) must be rejected.
	statxMountIDFn = func(fd int, path string, flags int, mask int, stx *unix.Statx_t) error {
		stx.Mask = unix.STATX_MNT_ID_UNIQUE
		if fd == int(dirFile.Fd()) {
			stx.Mnt_id = 100
		} else {
			stx.Mnt_id = 200
		}
		return nil
	}
	if err := verifySameMount(syscall.Stat_t{Dev: 21}, syscall.Stat_t{Dev: 21}, int(dirFile.Fd()), int(file.Fd())); !errors.Is(err, denied) {
		t.Fatalf("same Dev cross-mount error=%v want denied", err)
	}
	// A statx response without either mount-id mask bit must fail closed.
	statxMountIDFn = func(fd int, path string, flags int, mask int, stx *unix.Statx_t) error {
		stx.Mask = 0
		return nil
	}
	if err := verifySameMount(syscall.Stat_t{Dev: 21}, syscall.Stat_t{Dev: 21}, int(dirFile.Fd()), int(file.Fd())); !errors.Is(err, denied) {
		t.Fatalf("missing statx mask error=%v want denied", err)
	}
}

func TestOpenat2ErrorsNeverFallback(t *testing.T) {
	dirFile, dir := testConfinedDir(t)
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	orig := openat2Fn
	defer func() { openat2Fn = orig }()
	for _, errno := range []syscall.Errno{syscall.ENOSYS, syscall.EINVAL, syscall.EPERM, syscall.EXDEV} {
		calls := 0
		openat2Fn = func(int, string, *unix.OpenHow) (int, error) {
			calls++
			return -1, errno
		}
		_, err := openConfinedEntryFD(int(dirFile.Fd()), "file", syscall.O_RDONLY, 0)
		if !errors.Is(err, errno) {
			t.Fatalf("openat2 %v: got err=%v", errno, err)
		}
		if calls != 1 {
			t.Fatalf("openat2 %v: calls=%d want 1 (no fallback)", errno, calls)
		}
	}
	// The directory boundary walk must also propagate openat2 failure rather
	// than falling back to openat.
	calls := 0
	openat2Fn = func(int, string, *unix.OpenHow) (int, error) {
		calls++
		return -1, syscall.ENOSYS
	}
	if _, err := openConfinedDir(dir); !errors.Is(err, syscall.ENOSYS) || calls == 0 {
		t.Fatalf("openConfinedDir ENOSYS err=%v calls=%d", err, calls)
	}
}

func TestPostFlockReopenIdentityRejectsReplace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "locks")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dirFile, err := openConfinedDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()
	lockPath := filepath.Join(dir, "upgrade.lock")
	lfd, err := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	locked := os.NewFile(uintptr(lfd), "upgrade.lock")
	defer locked.Close()
	if err := syscall.Flock(lfd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(lfd, syscall.LOCK_UN)

	uid := uint32(os.Geteuid())
	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked, uid, 0600); err != nil {
		t.Fatalf("unchanged lock rejected: %v", err)
	}
	// Expected UID and mode mismatches are negative cases even before replacement.
	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked, uid+1, 0600); !errors.Is(err, denied) {
		t.Fatalf("UID mismatch error=%v want denied", err)
	}
	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked, uid, 0644); !errors.Is(err, denied) {
		t.Fatalf("mode mismatch error=%v want denied", err)
	}
	// A second link changes nlink to 2 on both descriptors and must fail closed.
	hard := lockPath + ".hard"
	if err := os.Link(lockPath, hard); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked, uid, 0600); !errors.Is(err, denied) {
		t.Fatalf("nlink mismatch error=%v want denied", err)
	}
	if err := os.Remove(hard); err != nil {
		t.Fatal(err)
	}
	// Replace the directory entry after flock: rename old aside and create a
	// new inode at the same name.
	if err := os.Rename(lockPath, lockPath+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked, uid, 0600); !errors.Is(err, denied) {
		t.Fatalf("post-flock replacement error=%v want denied", err)
	}
	// Removing the entry entirely also fails closed.
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked, uid, 0600); err == nil {
		t.Fatal("post-flock missing entry must be rejected")
	}
}

func TestVaultOpenRejectsSymlinkHardlinkMagiclinkFIFOAndEscape(t *testing.T) {
	v, err := newVault()
	if err != nil {
		t.Fatal(err)
	}
	root := v.dir.Name()
	t.Cleanup(func() {
		v.close()
		_ = os.RemoveAll(root)
	})

	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "sym")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.open("sym", syscall.O_RDONLY, 0600); err == nil {
		t.Fatal("symlink entry must be rejected")
	}
	if err := os.Symlink("/proc/self/fd/0", filepath.Join(root, "magic")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.open("magic", syscall.O_RDONLY, 0600); err == nil {
		t.Fatal("magiclink/symlink entry must be rejected")
	}

	if err := os.WriteFile(filepath.Join(root, "src"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "src"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "src"), filepath.Join(root, "hard")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.open("hard", syscall.O_RDONLY, 0600); !errors.Is(err, denied) {
		t.Fatalf("hardlink entry error=%v want denied", err)
	}

	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.open("fifo", syscall.O_RDONLY, 0600); !errors.Is(err, denied) {
		t.Fatalf("FIFO entry error=%v want denied", err)
	}

	for _, bad := range []string{"../escape", "a/b", "", ".", "..", "bad\x00name"} {
		if _, err := openConfinedEntryFD(v.fd(), bad, syscall.O_RDONLY, 0); !errors.Is(err, ErrUnsafeFS) {
			t.Fatalf("escape name %q: err=%v want ErrUnsafeFS", bad, err)
		}
		if _, _, err := v.open(bad, syscall.O_RDONLY, 0600); err == nil {
			t.Fatalf("escape name %q accepted", bad)
		}
	}

	// Directory path containing symlink component rejected by boundary walk.
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := openConfinedDir(linkDir); err == nil {
		t.Fatal("symlink directory path must be rejected")
	}

	// World-writable ancestor rejected by trusted parent checks.
	if err := os.Chmod(base, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := openConfinedDir(realDir); err == nil {
		t.Fatal("world-writable ancestor must be rejected")
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
}

func TestConfinedDirBoundaryAndTimeoutSafety(t *testing.T) {
	// Ensure VerifyReopenedIdentityAt never blocks forever on a named pipe
	// planted at the lock name.
	dir := filepath.Join(t.TempDir(), "dir")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dirFile, err := openConfinedDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()
	if err := syscall.Mkfifo(filepath.Join(dir, "upgrade.lock"), 0600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, "upgrade.lock")
	lfd, err := syscall.Open(lockPath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	locked := os.NewFile(uintptr(lfd), "upgrade.lock")
	defer locked.Close()
	uid := uint32(os.Geteuid())
	done := make(chan error, 1)
	go func() { done <- VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked, uid, 0600) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO lock reopen must be rejected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("VerifyReopenedIdentityAt blocked on FIFO")
	}

	// OpenConfinedLockAt must not block on a FIFO for either the non-creating
	// read-only path or the create-then-reopen path; validation rejects it.
	for _, tc := range []struct {
		name     string
		writable bool
		create   bool
	}{
		{name: "ro-noncreate", writable: false, create: false},
		{name: "rw-create", writable: true, create: true},
	} {
		type fifoResult struct {
			openErr     error
			validateErr error
		}
		got := make(chan fifoResult, 1)
		go func() {
			f, err := OpenConfinedLockAt(dirFile, "upgrade.lock", tc.writable, tc.create)
			res := fifoResult{openErr: err}
			if err == nil {
				res.validateErr = ValidateConfinedLockFile(f, uid, 0600)
				_ = f.Close()
			}
			got <- res
		}()
		select {
		case res := <-got:
			if res.openErr == nil && res.validateErr == nil {
				t.Fatalf("%s: FIFO lock accepted by open+validate", tc.name)
			}
			err := res.openErr
			if err == nil {
				err = res.validateErr
			}
			if !errors.Is(err, ErrUnsafeFS) && !errors.Is(err, syscall.ENXIO) && !errors.Is(err, syscall.EEXIST) {
				t.Fatalf("%s: FIFO rejection err=%v want ErrUnsafeFS/ENXIO/EEXIST", tc.name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: OpenConfinedLockAt blocked on FIFO", tc.name)
		}
	}
}

func TestConfinedDirStrictLeafAndAncestorPermissions(t *testing.T) {
	base := t.TempDir()
	leaf := filepath.Join(base, "leaf")
	if err := os.Mkdir(leaf, 0700); err != nil {
		t.Fatal(err)
	}
	// Direct parent leaf with group write (even owned by us and sticky) is
	// rejected by the strict production leaf policy.
	if err := os.Chmod(leaf, 0775); err != nil {
		t.Fatal(err)
	}
	if _, err := openConfinedDir(leaf); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("group-writable leaf err=%v want ErrUnsafeFS", err)
	}
	if err := os.Chmod(leaf, os.ModeSticky|0775); err != nil {
		t.Fatal(err)
	}
	var stickySt syscall.Stat_t
	if err := syscall.Stat(leaf, &stickySt); err != nil || stickySt.Mode&syscall.S_ISVTX == 0 {
		t.Fatalf("sticky test setup failed: st=%+v err=%v", stickySt, err)
	}
	if _, err := openConfinedDir(leaf); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("sticky group-writable leaf err=%v want ErrUnsafeFS", err)
	}
	if err := os.Chmod(leaf, 0755); err != nil {
		t.Fatal(err)
	}
	f, err := openConfinedDir(leaf)
	if err != nil {
		t.Fatalf("strict 0755 leaf rejected: %v", err)
	}
	_ = f.Close()

	// An ancestor with group write that is not sticky is rejected.
	anc := filepath.Join(base, "anc")
	sub := filepath.Join(anc, "sub")
	if err := os.Mkdir(anc, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(anc, 0775); err != nil {
		t.Fatal(err)
	}
	if _, err := openConfinedDir(sub); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("group-writable ancestor err=%v want ErrUnsafeFS", err)
	}
	if err := os.Chmod(anc, 0700); err != nil {
		t.Fatal(err)
	}
	f, err = openConfinedDir(sub)
	if err != nil {
		t.Fatalf("strict ancestor rejected: %v", err)
	}
	_ = f.Close()
}

func TestTrustedRootDirectParentStrict(t *testing.T) {
	cases := []struct {
		name string
		st   syscall.Stat_t
		want bool
	}{
		{name: "root0755", st: syscall.Stat_t{Mode: syscall.S_IFDIR | 0755, Uid: 0}, want: true},
		{name: "root0750", st: syscall.Stat_t{Mode: syscall.S_IFDIR | 0750, Uid: 0}, want: true},
		{name: "rootgroupwrite", st: syscall.Stat_t{Mode: syscall.S_IFDIR | 0775, Uid: 0}, want: false},
		{name: "rootstickyworldwrite", st: syscall.Stat_t{Mode: syscall.S_IFDIR | syscall.S_ISVTX | 0777, Uid: 0}, want: false},
		{name: "rootnonrootowner", st: syscall.Stat_t{Mode: syscall.S_IFDIR | 0755, Uid: 1000}, want: false},
		{name: "rootnoteecutexec", st: syscall.Stat_t{Mode: syscall.S_IFDIR | 0655, Uid: 0}, want: false},
		{name: "rootnotdir", st: syscall.Stat_t{Mode: syscall.S_IFREG | 0755, Uid: 0}, want: false},
	}
	for _, tc := range cases {
		if got := trustedRootDirectParentOK(tc.st); got != tc.want {
			t.Fatalf("%s: trustedRootDirectParentOK=%v want %v (st=%+v)", tc.name, got, tc.want, tc.st)
		}
	}
}

func TestOpenConfinedLockAtCreateAndReopen(t *testing.T) {
	dirFile, dir := testConfinedDir(t)
	uid := uint32(os.Geteuid())
	f, err := OpenConfinedLockAt(dirFile, "operations.lock", true, true)
	if err != nil {
		t.Fatalf("create lock: %v", err)
	}
	if err := ValidateConfinedLockFile(f, uid, 0600); err != nil {
		t.Fatalf("created lock validation: %v", err)
	}
	_ = f.Close()
	// Existing file path must reopen non-creating (openat2 Mode=0).
	orig := openat2Fn
	defer func() { openat2Fn = orig }()
	type openCall struct {
		create bool
		mode   uint64
		flags  uint64
	}
	var calls []openCall
	openat2Fn = func(dirfd int, path string, how *unix.OpenHow) (int, error) {
		calls = append(calls, openCall{create: how.Flags&uint64(syscall.O_CREAT) != 0, mode: how.Mode, flags: how.Flags})
		return orig(dirfd, path, how)
	}
	f2, err := OpenConfinedLockAt(dirFile, "operations.lock", true, true)
	if err != nil {
		t.Fatalf("reopen existing lock: %v", err)
	}
	_ = f2.Close()
	if len(calls) != 2 {
		t.Fatalf("openat2 calls=%d want 2 (exclusive create then non-create reopen): %+v", len(calls), calls)
	}
	if !calls[0].create || calls[0].flags&uint64(syscall.O_EXCL) == 0 || calls[0].mode != 0600 {
		t.Fatalf("first open want O_CREAT|O_EXCL mode 0600: %+v", calls[0])
	}
	if calls[1].create || calls[1].mode != 0 {
		t.Fatalf("second open want non-create Mode=0: %+v", calls[1])
	}
	for _, c := range calls {
		if c.flags&uint64(syscall.O_NONBLOCK) == 0 {
			t.Fatalf("open missing O_NONBLOCK: %+v", c)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "operations.lock")); err != nil {
		t.Fatalf("lock file missing: %v", err)
	}
}
