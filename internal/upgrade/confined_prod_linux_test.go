//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestInstallPanelBinaryPinnedParentAndIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "daepulse")
	if err := installPanelBinary(target, []byte("panel-bytes"), 0755); err != nil {
		t.Fatalf("installPanelBinary: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, []byte("panel-bytes")) {
		t.Fatalf("installed target content=%q err=%v", got, err)
	}
	fi, err := os.Stat(target)
	if err != nil || fi.Mode().Perm() != 0755 {
		t.Fatalf("installed mode=%v err=%v", fi.Mode().Perm(), err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "daepulse" {
		t.Fatalf("temporary file residue: %v", ents)
	}

	// Symlink in the parent path is rejected by the two-phase walk.
	realDir := filepath.Join(t.TempDir(), "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(filepath.Dir(realDir), "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := installPanelBinary(filepath.Join(linkDir, "daepulse"), []byte("x"), 0755); err == nil {
		t.Fatal("symlinked parent path must be rejected")
	}

	// World-writable parent is rejected before any temp file creation.
	badDir := filepath.Join(t.TempDir(), "bad")
	if err := os.Mkdir(badDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badDir, 0777); err != nil {
		t.Fatal(err)
	}
	if err := installPanelBinary(filepath.Join(badDir, "daepulse"), []byte("x"), 0755); err == nil {
		t.Fatal("world-writable parent must be rejected")
	}
	if ents, _ := os.ReadDir(badDir); len(ents) != 0 {
		t.Fatalf("rejected install left files: %v", ents)
	}

	// Owned direct parent with group write (or sticky group write) is rejected.
	for _, mode := range []os.FileMode{0775, os.ModeSticky | 0775} {
		groupDir := filepath.Join(t.TempDir(), "group")
		if err := os.Mkdir(groupDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(groupDir, mode); err != nil {
			t.Fatal(err)
		}
		var st syscall.Stat_t
		if err := syscall.Stat(groupDir, &st); err != nil {
			t.Fatal(err)
		}
		if mode&os.ModeSticky != 0 && st.Mode&syscall.S_ISVTX == 0 {
			t.Fatalf("sticky test setup failed mode=%v st=%+v", mode, st)
		}
		if err := installPanelBinary(filepath.Join(groupDir, "daepulse"), []byte("x"), 0755); !errors.Is(err, ErrUnsafeFS) {
			t.Fatalf("direct parent mode %#o err=%v want ErrUnsafeFS", mode, err)
		}
		if ents, _ := os.ReadDir(groupDir); len(ents) != 0 {
			t.Fatalf("rejected install mode %#o left files: %v", mode, ents)
		}
	}
}

func TestInstallPanelBinaryRejectsPostRenameReplacement(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "daepulse")
	origHook := installPanelAfterRenameHook
	t.Cleanup(func() { installPanelAfterRenameHook = origHook })
	hookCalled := false
	installPanelAfterRenameHook = func(d *os.File) {
		hookCalled = true
		// The temp FD must remain open across renameat and the post-rename
		// identity verification (P2: tmp.Close is deferred until afterwards).
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Errorf("read /proc/self/fd: %v", err)
		} else {
			tempOpen := false
			for _, ent := range entries {
				if link, err := os.Readlink(filepath.Join("/proc/self/fd", ent.Name())); err == nil && link == target {
					tempOpen = true
					break
				}
			}
			if !tempOpen {
				t.Errorf("temp fd closed before post-rename verification")
			}
		}
		name := "daepulse"
		_ = syscall.Unlinkat(int(d.Fd()), name)
		fd, err := syscall.Openat(int(d.Fd()), name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0755)
		if err != nil {
			t.Errorf("inject replacement: %v", err)
			return
		}
		_, _ = syscall.Write(fd, []byte("attacker-replacement"))
		_ = syscall.Close(fd)
	}
	if err := installPanelBinary(target, []byte("panel-bytes"), 0755); !errors.Is(err, ErrUnsafeFS) {
		t.Fatalf("post-rename replacement err=%v want ErrUnsafeFS", err)
	}
	if !hookCalled {
		t.Fatal("replacement hook was not invoked")
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		link, err := os.Readlink(filepath.Join("/proc/self/fd", ent.Name()))
		if err == nil && (link == target || strings.HasPrefix(link, target+" ")) {
			t.Fatalf("temp fd leaked after error path: %s -> %s", ent.Name(), link)
		}
	}
	// The injected replacement must not be reported as a successful install;
	// it remains at target only because the hook deliberately swapped it.
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "attacker-replacement" {
		t.Fatalf("replacement fixture not exercised: content=%q err=%v", got, err)
	}
}

func TestReadManagedPanelBinaryRejectsSymlinkAndEscape(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "daepulse")
	if err := os.WriteFile(real, []byte("panel"), 0755); err != nil {
		t.Fatal(err)
	}
	if b, err := readManagedPanelBinary(real); err != nil || string(b) != "panel" {
		t.Fatalf("valid panel read=%q err=%v", b, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readManagedPanelBinary(link); err == nil {
		t.Fatal("symlink panel path must be rejected")
	}
	// Symlinked directory component is rejected too.
	linkDir := filepath.Join(t.TempDir(), "linkdir")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := readManagedPanelBinary(filepath.Join(linkDir, "daepulse")); err == nil {
		t.Fatal("symlinked parent directory must be rejected")
	}
}
