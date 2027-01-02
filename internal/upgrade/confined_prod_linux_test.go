//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"os"
	"path/filepath"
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
