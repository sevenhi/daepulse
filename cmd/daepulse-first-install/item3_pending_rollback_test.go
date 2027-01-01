package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func setupItem3Root(t *testing.T) (tRoot string) {
	t.Helper()
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	tRoot = filepath.Join(base, "root")
	usrBin := filepath.Join(tRoot, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tRoot, "usr", "libexec"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tRoot, defaultDataDir), 0700); err != nil {
		t.Fatal(err)
	}
	return tRoot
}

func writeItem3Src(t *testing.T, tRoot string, content []byte) string {
	t.Helper()
	srcDir := filepath.Join(tRoot, "srcdir")
	if err := os.MkdirAll(srcDir, 0700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(srcDir, "payload")
	if err := os.WriteFile(src, content, 0755); err != nil {
		t.Fatal(err)
	}
	return src
}

// TestInstallPendingRejectedBeforeBackupsDir verifies that a new install with
// pre-existing pending-generation.json fails at the FIRST step after the
// maintenance lock — BEFORE creating backups/<install_id> — and leaves pending
// bytes unchanged.
func TestInstallPendingRejectedBeforeBackupsDir(t *testing.T) {
	tRoot := setupItem3Root(t)
	_ = os.WriteFile(filepath.Join(tRoot, "usr", "bin", "daepulse"), []byte("orig-panel"), 0755)
	newPayload := []byte("new-payload")
	src := writeItem3Src(t, tRoot, newPayload)

	pendDir := filepath.Join(tRoot, "usr", "bin", backupsRootName)
	if err := os.MkdirAll(pendDir, 0700); err != nil {
		t.Fatal(err)
	}
	pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: "existinggen01", PayloadSHA: shaHex(newPayload)})
	pendPath := filepath.Join(pendDir, pendingGenName)
	if err := os.WriteFile(pendPath, pendRaw, 0600); err != nil {
		t.Fatal(err)
	}

	const newID = "brandnewgen99"
	code, err := runFull(modeInstall, targetPanel, src, "", shaHex(newPayload), targetPanel, tRoot, defaultDataDir, newID)
	if err == nil || code == 0 {
		t.Fatalf("install with pending must fail, got code=%d err=%v", code, err)
	}
	if _, serr := os.Stat(filepath.Join(pendDir, newID)); !errors.Is(serr, syscall.ENOENT) {
		t.Fatalf("backups/%s must NOT be created when pending exists: serr=%v", newID, serr)
	}
	after, rerr := os.ReadFile(pendPath)
	if rerr != nil || string(after) != string(pendRaw) {
		t.Fatalf("pending bytes modified: %s %v", after, rerr)
	}
}

// TestFirstInstallStrictInstalledSHAAndReappearedAbsent covers:
//  1. Missing / non-strict-hex64 __installed_sha__ on a NON-absent (present-original) rollback fails closed.
//  2. Repeat rollback (active.state=="rolled_back") with origTarget==__absent__ and
//     the target file REAPPEARED on disk returns non-zero error.
func TestFirstInstallStrictInstalledSHAAndReappearedAbsent(t *testing.T) {
	// Case 1: present-original missing or non-hex64 __installed_sha__.
	tRoot := setupItem3Root(t)
	origBytes := []byte("original-present-binary")
	_ = os.WriteFile(filepath.Join(tRoot, "usr", "bin", "daepulse"), origBytes, 0755)
	newBytes := []byte("installed-payload-binary")
	src := writeItem3Src(t, tRoot, newBytes)

	instID := "presinstalled01"
	if code, err := runFull(modeInstall, targetPanel, src, "", shaHex(newBytes), targetPanel, tRoot, defaultDataDir, instID); err != nil || code != 0 {
		t.Fatalf("install: code=%d err=%v", code, err)
	}
	omPath := filepath.Join(tRoot, "usr", "bin", backupsRootName, instID, "original.json")
	rawOm, _ := os.ReadFile(omPath)
	var om map[string]string
	_ = json.Unmarshal(rawOm, &om)
	delete(om, "__installed_sha__")
	modOm, _ := json.Marshal(om)
	_ = os.WriteFile(omPath, modOm, 0600)
	if code, err := runFull(modeRollback, targetPanel, "", "", shaHex(origBytes), targetPanel, tRoot, defaultDataDir, instID); err == nil || code == 0 {
		t.Fatalf("present-original rollback without __installed_sha__ must fail: code=%d err=%v", code, err)
	}
	om["__installed_sha__"] = strings.ToUpper(shaHex(newBytes))
	modOm, _ = json.Marshal(om)
	_ = os.WriteFile(omPath, modOm, 0600)
	if code, err := runFull(modeRollback, targetPanel, "", "", shaHex(origBytes), targetPanel, tRoot, defaultDataDir, instID); err == nil || code == 0 {
		t.Fatalf("uppercase __installed_sha__ must fail: code=%d err=%v", code, err)
	}

	// Case 2: __absent__ repeat rollback with reappeared target file.
	tRoot3 := setupItem3Root(t)
	newPanel := []byte("new-panel-absent-case")
	src3 := writeItem3Src(t, tRoot3, newPanel)
	instID3 := "absreappear02"
	if code, err := runFull(modeInstall, targetUpgrader, src3, "", shaHex(newPanel), targetUpgrader, tRoot3, defaultDataDir, instID3); err != nil || code != 0 {
		t.Fatalf("install3: code=%d err=%v", code, err)
	}
	if code, err := runFull(modeRollback, targetUpgrader, "", "", targetAbsentMark, targetUpgrader, tRoot3, defaultDataDir, instID3); err != nil || code != 0 {
		t.Fatalf("first absent rollback: code=%d err=%v", code, err)
	}
	// Reappear target on disk -> repeat rollback must fail non-zero.
	if err := os.WriteFile(filepath.Join(tRoot3, "usr", "libexec", "daepulse-upgrader"), newPanel, 0755); err != nil {
		t.Fatal(err)
	}
	if code, err := runFull(modeRollback, targetUpgrader, "", "", targetAbsentMark, targetUpgrader, tRoot3, defaultDataDir, instID3); err == nil || code == 0 {
		t.Fatalf("repeat rollback with reappeared __absent__ target must fail: code=%d err=%v", code, err)
	}
}

// TestRolledBackActivePlusSameGenPendingReadOnly verifies power-cut window:
// active.state=="rolled_back" + leftover same-gen pending + modified private
// state -> rollback returns 0, removes pending, and NEVER touches private state.
func TestRolledBackActivePlusSameGenPendingReadOnly(t *testing.T) {
	tRoot := setupItem3Root(t)
	origPanel := []byte("orig-daepulse-panel")
	_ = os.WriteFile(filepath.Join(tRoot, "usr", "bin", "daepulse"), origPanel, 0755)
	privFile := filepath.Join(tRoot, defaultDataDir, "quality", "history.json")
	_ = os.MkdirAll(filepath.Dir(privFile), 0700)
	_ = os.WriteFile(privFile, []byte(`{"runs":["original"]}`), 0600)

	newPanel := []byte("installed-040-panel")
	src := writeItem3Src(t, tRoot, newPanel)
	instID := "powercutrb01"
	if code, err := runFull(modeInstall, targetPanel, src, "", shaHex(newPanel), targetPanel, tRoot, defaultDataDir, instID); err != nil || code != 0 {
		t.Fatalf("install: code=%d err=%v", code, err)
	}
	if code, err := runFull(modeRollback, targetPanel, "", "", shaHex(origPanel), targetPanel, tRoot, defaultDataDir, instID); err != nil || code != 0 {
		t.Fatalf("first rollback: code=%d err=%v", code, err)
	}
	// Simulate power-cut state: active.state=="rolled_back" + recreate same-gen pending + private state modified.
	pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: instID, PayloadSHA: shaHex(newPanel)})
	pendPath := filepath.Join(tRoot, "usr", "bin", backupsRootName, pendingGenName)
	if err := os.WriteFile(pendPath, pendRaw, 0600); err != nil {
		t.Fatal(err)
	}
	modifiedPriv := []byte(`{"runs":["post-rollback-new-run-do-not-delete"]}`)
	_ = os.WriteFile(privFile, modifiedPriv, 0600)

	code, err := runFull(modeRollback, targetPanel, "", "", shaHex(origPanel), targetPanel, tRoot, defaultDataDir, instID)
	if err != nil || code != 0 {
		t.Fatalf("rolled_back+same-gen pending must return 0, got code=%d err=%v", code, err)
	}
	if _, serr := os.Stat(pendPath); !errors.Is(serr, syscall.ENOENT) {
		t.Fatalf("same-gen pending must be removed, serr=%v", serr)
	}
	gotPriv, rerr := os.ReadFile(privFile)
	if rerr != nil || string(gotPriv) != string(modifiedPriv) {
		t.Fatalf("private state must be untouched, got %s err=%v", gotPriv, rerr)
	}
}
