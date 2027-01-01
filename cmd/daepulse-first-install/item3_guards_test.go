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

func setupSimpleGen(t *testing.T, instID string) (root, dataDir, targetAbs, bdirPath, sum, origSHA string) {
	t.Helper()
	root = t.TempDir()
	_ = os.Chmod(root, 0700)
	usrBin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0755); err != nil {
		t.Fatal(err)
	}
	orig := []byte("ORIG_0_3_1_BYTES")
	_ = os.WriteFile(filepath.Join(usrBin, "daepulse"), orig, 0755)
	origSHA = shaHex(orig)
	payload := []byte("NEW_PAYLOAD_" + instID)
	src := filepath.Join(root, "src-"+instID)
	_ = os.WriteFile(src, payload, 0755)
	sum = shaHex(payload)
	dataDir = defaultDataDir
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", sum, "/usr/bin/daepulse", root, dataDir, instID); err != nil || code != 0 {
		t.Fatalf("install failed: %d %v", code, err)
	}
	targetAbs = filepath.Join(usrBin, "daepulse")
	bdirPath = filepath.Join(usrBin, backupsRootName, instID)
	return
}

func TestRollbackRequiresActiveGenerationAndRefusesPendingIntent(t *testing.T) {
	root, dataDir, targetAbs, bdirPath, sum, origSHA := setupSimpleGen(t, "gen-1")
	backupsRoot := filepath.Dir(bdirPath)

	// 1. Leftover pending-generation.json (simulating power loss mid-next-gen) -> refuse.
	pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: "gen-2", PayloadSHA: strings.Repeat("b", 64)})
	if err := os.WriteFile(filepath.Join(backupsRoot, pendingGenName), pendRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, dataDir, "gen-1"); err == nil || code == 0 {
		t.Fatalf("rollback with leftover pending-generation.json must fail, got %d %v", code, err)
	}
	if string(mustRead(t, targetAbs)) != "NEW_PAYLOAD_gen-1" {
		t.Fatal("refused pending-intent rollback must not touch live target")
	}
	_ = os.Remove(filepath.Join(backupsRoot, pendingGenName))

	// 2. active-generation.json missing (ENOENT) -> refuse.
	actPath := filepath.Join(backupsRoot, activeGenName)
	savedAct := mustRead(t, actPath)
	if err := os.Remove(actPath); err != nil {
		t.Fatal(err)
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, dataDir, "gen-1"); err == nil || code == 0 {
		t.Fatalf("rollback with missing active-generation.json must fail, got %d %v", code, err)
	}
	// Non-ENOENT read failure (directory in place of file) -> refuse.
	if err := os.Mkdir(actPath, 0700); err != nil {
		t.Fatal(err)
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, dataDir, "gen-1"); err == nil || code == 0 {
		t.Fatal("rollback with unreadable active-generation.json must fail")
	}
	_ = os.Remove(actPath)
	_ = os.WriteFile(actPath, savedAct, 0600)

	// 3. First rollback succeeds and restores 0.3.1 original; repeat rollback is
	// idempotent, never destroys the restored original, never errors non-zero.
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, dataDir, "gen-1"); err != nil || code != 0 {
		t.Fatalf("first rollback failed: %d %v", code, err)
	}
	if string(mustRead(t, targetAbs)) != "ORIG_0_3_1_BYTES" {
		t.Fatal("first rollback did not restore 0.3.1 original")
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, dataDir, "gen-1"); err != nil || code != 0 {
		t.Fatalf("repeat idempotent rollback failed: %d %v", code, err)
	}
	if string(mustRead(t, targetAbs)) != "ORIG_0_3_1_BYTES" {
		t.Fatal("repeat rollback must not clobber restored original")
	}
	_ = sum
}

func TestRollbackRefusesExternallyModifiedInPlaceTarget(t *testing.T) {
	root, dataDir, targetAbs, _, _, origSHA := setupSimpleGen(t, "gen-ext")
	// Replace live target with a THIRD unrelated sha (neither installed nor orig).
	_ = os.WriteFile(targetAbs, []byte("EXTERNAL_CLOBBER"), 0755)
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, dataDir, "gen-ext"); err == nil || code == 0 {
		t.Fatalf("rollback over externally modified target must refuse, got %d %v", code, err)
	}
	if string(mustRead(t, targetAbs)) != "EXTERNAL_CLOBBER" {
		t.Fatal("externally modified target must remain untouched on refusal")
	}
}

func TestReservedPathsArchiveManifestRestoreRejected(t *testing.T) {
	// 1. Unit check on reserved predicate.
	for _, rel := range []string{
		opsFileName, filepath.Join("upgrade", opsFileName), maintLockName,
		filepath.Join(opsRelativeDir, maintLockName), "enablement.json",
		"../state.json", "quality/../../operations.json", "/etc/passwd",
		"sub/enablement.json", "./state.json",
	} {
		if !isReservedStateRel(rel) {
			t.Fatalf("isReservedStateRel(%q) must be true", rel)
		}
	}
	for _, okRel := range []string{"state.json", "studio/routing-ab.json", "quality/policy.json"} {
		if isReservedStateRel(okRel) {
			t.Fatalf("isReservedStateRel(%q) must be false", okRel)
		}
	}

	// 2. End-to-end: inject reserved key into state-manifest.json (with matching
	// original.json + matching archive file) -> rollback rejects at PHASE 1 before
	// any live mutation, and protected target paths never created/restored.
	root, dataDir, targetAbs, bdirPath, sum, origSHA := setupSimpleGen(t, "gen-res")
	reserved := "enablement.json"
	_ = os.MkdirAll(filepath.Join(bdirPath, "state"), 0700)
	_ = os.WriteFile(filepath.Join(bdirPath, "state", reserved), []byte("{\"evil\":1}"), 0600)
	smPath := filepath.Join(bdirPath, "state-manifest.json")
	sm := map[string]string{}
	_ = json.Unmarshal(mustRead(t, smPath), &sm)
	sm[reserved] = shaHex([]byte("{\"evil\":1}"))
	rawSM, _ := json.Marshal(sm)
	_ = os.WriteFile(smPath, rawSM, 0600)
	omPath := filepath.Join(bdirPath, "original.json")
	om := map[string]string{}
	_ = json.Unmarshal(mustRead(t, omPath), &om)
	for k, v := range sm {
		om[k] = v
	}
	rawOM, _ := json.Marshal(om)
	_ = os.WriteFile(omPath, rawOM, 0600)
	// Also put .first-install.lock as an archive file name.
	lockRel := filepath.Join(opsRelativeDir, maintLockName)
	_ = os.MkdirAll(filepath.Join(bdirPath, "state", opsRelativeDir), 0700)
	_ = os.WriteFile(filepath.Join(bdirPath, "state", lockRel), []byte("LOCK"), 0600)

	beforeLive := string(mustRead(t, targetAbs))
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, dataDir, "gen-res"); err == nil || code == 0 {
		t.Fatalf("rollback with reserved key in state manifest must fail, got %d %v", code, err)
	}
	if string(mustRead(t, targetAbs)) != beforeLive {
		t.Fatal("failed reserved-manifest rollback must leave live target untouched")
	}
	effData := prefixedPath(root, dataDir)
	if _, err := os.Lstat(filepath.Join(effData, reserved)); !errors.Is(err, syscall.ENOENT) {
		t.Fatal("reserved enablement.json must never be restored into live dataDir")
	}
	// Also crossCheckOriginalManifest direct rejection.
	dir := bdirSafeOpen(t, bdirPath)
	defer dir.Close()
	if err := crossCheckOriginalManifest(dir, om); err == nil {
		t.Fatal("crossCheckOriginalManifest must reject reserved keys")
	}
	_ = sum
}

func bdirSafeOpen(t *testing.T, p string) *os.File {
	t.Helper()
	d, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestMaintenanceLockFixedPathCannotBeBypassedByDataDir(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	// Different effectiveData arguments with the same rootClean share ONE lock path.
	u1, err := acquireMaintenanceLock(root, filepath.Join(root, "custom-a"), modeInstall)
	if err != nil {
		t.Fatal(err)
	}
	defer u1()
	if _, err := acquireMaintenanceLock(root, filepath.Join(root, "custom-b"), modeInstall); err == nil {
		t.Fatal("different dataDir bypassed the shared fixed maintenance lock")
	}
	wantLock := filepath.Join(root, "etc", "daepulse", "upgrade", maintLockName)
	if _, err := os.Lstat(wantLock); err != nil {
		t.Fatalf("fixed maintenance lock path missing: %v", err)
	}
	// Release install lock, then corrupt lock inode mode -> rollback lock open
	// must reject non-0600 (S_IFREG/nlink/uid/mode verified).
	u1()
	if err := os.Chmod(wantLock, 0666); err != nil {
		t.Fatal(err)
	}
	// Verify rollback refuses 0666 lock inode attributes (mode&07777 != 0600) once
	// flock is not held by us (release u1 and reopen via rollback branch).
	if _, err := acquireMaintenanceLock(root, filepath.Join(root, "custom-b"), modeRollback); err == nil {
		t.Fatal("rollback accepted mode 0666 maintenance lock inode")
	}
	_ = os.Chmod(wantLock, 0600)
	// Rollback from a nonexistent rootClean path never creates lock dir/file.
	emptyRoot := t.TempDir()
	if _, err := acquireMaintenanceLock(emptyRoot, filepath.Join(emptyRoot, "etc/daepulse"), modeRollback); err == nil {
		t.Fatal("rollback lock on missing fixed dir must fail without creating")
	}
	if _, err := os.Lstat(filepath.Join(emptyRoot, "etc")); !errors.Is(err, syscall.ENOENT) {
		t.Fatal("rollback lock attempt must not create directories")
	}
}

func TestStrictGenerationMarkerSHAWhitespaceAndHex(t *testing.T) {
	goodSHA := strings.Repeat("a", 64)
	for _, badSHA := range []string{
		" " + goodSHA, goodSHA + "\n", strings.ToUpper(goodSHA), goodSHA[:63], goodSHA + "0",
		strings.Repeat("g", 64),
	} {
		raw := []byte(`{"install_id":"A","payload_sha256":"` + badSHA + `"}`)
		if _, _, err := parseGenerationMarker(raw); err == nil {
			t.Fatalf("parseGenerationMarker accepted bad sha %q", badSHA)
		}
	}
}
