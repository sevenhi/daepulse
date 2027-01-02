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

	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked); err != nil {
		t.Fatalf("unchanged lock rejected: %v", err)
	}
	// Replace the directory entry after flock: rename old aside and create a
	// new inode at the same name.
	if err := os.Rename(lockPath, lockPath+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked); !errors.Is(err, denied) {
		t.Fatalf("post-flock replacement error=%v want denied", err)
	}
	// Removing the entry entirely also fails closed.
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked); err == nil {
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
	done := make(chan error, 1)
	go func() { done <- VerifyReopenedIdentityAt(dirFile, "upgrade.lock", locked) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO lock reopen must be rejected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("VerifyReopenedIdentityAt blocked on FIFO")
	}
}
