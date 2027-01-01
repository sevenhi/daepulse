package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFirstInstallBackupInstallRollbackAtomic(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	usrBin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(usrBin, 0755)
	orig := []byte("OLD_DAEPULSE_BINARY")
	if err := os.WriteFile(filepath.Join(usrBin, "daepulse"), orig, 0755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "new-bin")
	newBin := []byte("NEW_DAEPULSE_BINARY")
	if err := os.WriteFile(src, newBin, 0755); err != nil {
		t.Fatal(err)
	}

	oldSHA := shaHex(orig)
	newSHA := shaHex(newBin)
	// Without --confirm-target install must refuse and leave target unchanged.
	if code, err := run(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "", root); err == nil || code == 0 {
		t.Fatal("install without confirm-target must refuse")
	}
	// Inspect is read-only.
	if code, err := run(modeInspect, "/usr/bin/daepulse", "", "", "", "", root); err != nil || code != 0 {
		t.Fatalf("inspect failed: %d %v", code, err)
	}

	// Install with explicit confirmation.
	if code, err := run(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "/usr/bin/daepulse", root); err != nil || code != 0 {
		t.Fatalf("install failed: %d %v", code, err)
	}
	got, _ := os.ReadFile(filepath.Join(usrBin, "daepulse"))
	if string(got) != string(newBin) {
		t.Fatalf("installed content mismatch: %q", got)
	}

	// Rollback directly from local backup (never touches daepulse-upgrader).
	if code, err := run(modeRollback, "/usr/bin/daepulse", "", "", oldSHA, "/usr/bin/daepulse", root); err != nil || code != 0 {
		t.Fatalf("rollback failed: %d %v", code, err)
	}
	got, _ = os.ReadFile(filepath.Join(usrBin, "daepulse"))
	if string(got) != string(orig) {
		t.Fatalf("rolled back content mismatch: %q", got)
	}
}
