//go:build linux

package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestStatfsRequirementsDedupAndLimits(t *testing.T) {
	samples := []StatfsSample{
		{Dev: 100, Bsize: 4096, Bavail: 1000, Favail: 100},
		// Same st_dev mounted/pointed from a second path must NOT be summed with the first.
		{Dev: 100, Bsize: 4096, Bavail: 1200, Favail: 120},
		{Dev: 200, Bsize: 4096, Bavail: 2000, Favail: 50},
	}
	// If same-dev were summed, dev=100 would appear to have 2200 blocks and pass minBytes of 900 blocks.
	// Correct dedupe uses minimum available on dev 100 = 1000 blocks (4,096,000 bytes).
	minBytes := uint64(1100 * 4096)
	if err := CheckFSRequirements(samples, minBytes, 40); err == nil {
		t.Fatal("expected insufficient space rejection on deduped st_dev")
	}
	// minBytes below dev 100 min but dev 200 inodes below minInodes -> reject inode.
	if err := CheckFSRequirements(samples, uint64(900*4096), 60); err == nil {
		t.Fatal("expected low inode rejection on dev 200")
	}
	// All satisfied (dev100 1000 blocks >= 900, dev200 50 >= 40).
	if err := CheckFSRequirements(samples, uint64(900*4096), 40); err != nil {
		t.Fatalf("expected pass: %v", err)
	}
}

func TestDirfdAtomicOpsAndNoFollow(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	fd, err := OpenDirWalkNoFollow(dir, 0700)
	if err != nil {
		cur := dir
		for cur != "/" {
			fi, _ := os.Stat(cur)
			t.Logf("comp %s mode=%v uid=%v", cur, fi.Mode().Perm(), fi.Sys().(*syscall.Stat_t).Uid)
			cur = filepath.Dir(cur)
		}
		t.Fatalf("open walk failed err=%v", err)
	}
	defer fd.Close()

	if err := AtomicInstallAt(fd, "app", []byte("v1"), 0755); err != nil {
		t.Fatal(err)
	}
	b, _, err := ReadFileAtNoFollowAnyUID(fd, "app", 1024)
	if err != nil || string(b) != "v1" {
		t.Fatalf("read back mismatch: %q %v", b, err)
	}
	// Replace with v2 atomically and verify old fd identity is replaced cleanly.
	if err := AtomicInstallAt(fd, "app", []byte("v2"), 0755); err != nil {
		t.Fatal(err)
	}
	b, _, err = ReadFileAtNoFollowAnyUID(fd, "app", 1024)
	if err != nil || string(b) != "v2" {
		t.Fatalf("atomic replace mismatch: %q %v", b, err)
	}
	// Symlink target must never be followed or replaced in place.
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := AtomicInstallAt(fd, "link", []byte("bad"), 0755); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("symlink target must be rejected, got %v", err)
	}
	if _, _, err := ReadFileAtNoFollowAnyUID(fd, "link", 1024); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("O_NOFOLLOW read on symlink must return ELOOP, got %v", err)
	}
	// Rename and unlink helpers fsync directory cleanly.
	if err := AtomicInstallAt(fd, "old", []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RenameAtDir(fd, "old", "new"); err != nil {
		t.Fatal(err)
	}
	if err := UnlinkAtDir(fd, "new"); err != nil {
		t.Fatal(err)
	}
}

func countOpenFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func TestChainDirInvalidComponentNoFDLeak(t *testing.T) {
	// Warm up.
	for i := 0; i < 20; i++ {
		_, _ = OpenRootChainDir("/tmp/../invalid", 0700)
		_, _ = OpenChainDirUID("/tmp/nonexistent-dir-xyz/sub", 0700, 0)
		_, _ = OpenDirWalkNoFollow("/tmp//nonexistent-abc", 0755)
	}
	runtime.GC()
	before := countOpenFDs(t)
	for i := 0; i < 500; i++ {
		if f, err := OpenRootChainDir("/nonexistent-root-dir-zzz", 0700); err == nil {
			f.Close()
		}
		if f, err := OpenRootChainDir("/tmp", 0700); err == nil {
			f.Close()
		}
		if f, err := OpenChainDirUID("/nonexistent-uid-dir-zzz", 0700, 0); err == nil {
			f.Close()
		}
		if f, err := OpenDirWalkNoFollow("/nonexistent-walk-dir-zzz", 0755); err == nil {
			f.Close()
		}
	}
	runtime.GC()
	after := countOpenFDs(t)
	if after-before > 2 {
		t.Fatalf("FD count grew from %d to %d across invalid path walks", before, after)
	}
}
