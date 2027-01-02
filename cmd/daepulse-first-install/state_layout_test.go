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

func setupDualInstallEnv(t *testing.T) (root, targetAbs, effectiveData, src, newSHA, origSHA string) {
	t.Helper()
	root = t.TempDir()
	_ = os.Chmod(root, 0700)
	usrBin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0755); err != nil {
		t.Fatal(err)
	}
	orig := []byte("OLD_BINARY_DUAL_LAYOUT")
	targetAbs = filepath.Join(usrBin, "daepulse")
	if err := os.WriteFile(targetAbs, orig, 0755); err != nil {
		t.Fatal(err)
	}
	origSHA = shaHex(orig)
	effectiveData = filepath.Join(root, "etc", "daepulse")
	if err := os.MkdirAll(effectiveData, 0700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("NEW_BINARY_DUAL_LAYOUT")
	src = filepath.Join(root, "src-dual")
	if err := os.WriteFile(src, payload, 0755); err != nil {
		t.Fatal(err)
	}
	newSHA = shaHex(payload)
	return root, targetAbs, effectiveData, src, newSHA, origSHA
}

func readJSONMap(t *testing.T, path string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return m
}

func TestDualLayoutBackupInstallRollbackAndPolicyNonOverwrite(t *testing.T) {
	root, targetAbs, effectiveData, src, newSHA, origSHA := setupDualInstallEnv(t)

	legacySeed := map[string][]byte{
		"state.json":                                []byte(`{"layout":"legacy"}`),
		filepath.Join("quality", "watch.json"):      []byte(`["00:00-01:00"]`),
		filepath.Join("quality", "runs", "l1.json"): []byte(`{"legacy_run":1}`),
	}
	dataSeed := map[string][]byte{
		filepath.Join("data", "quality", "scores.json"):      []byte(`{"scores":true}`),
		filepath.Join("data", "quality", "runs", "d1.json"):  []byte(`{"data_run":1}`),
		filepath.Join("data", "studio", "routing-data.json"): []byte(`{"routing":"data"}`),
		filepath.Join("data", "studio", "state.json"):        []byte(`{"studio":"data"}`),
		filepath.Join("data", "telemetry", "config.json"):    []byte(`{"enabled":true}`),
	}
	for rel, body := range legacySeed {
		writeStateFile(t, effectiveData, rel, body)
	}
	for rel, body := range dataSeed {
		writeStateFile(t, effectiveData, rel, body)
	}
	policyPath := filepath.Join(effectiveData, "data", policyRel)
	policyOrig := []byte(`{"mode":"policy-original"}`)
	writeStateFile(t, effectiveData, filepath.Join("data", policyRel), policyOrig)
	if st, err := os.Stat(policyPath); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("seed policy stat: %v %v", st, err)
	}

	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "/usr/bin/daepulse", root, defaultDataDir, "gen-dual"); err != nil || code != 0 {
		t.Fatalf("dual-layout install failed: %d %v", code, err)
	}
	if got := mustRead(t, targetAbs); string(got) != "NEW_BINARY_DUAL_LAYOUT" {
		t.Fatalf("installed target content mismatch: %q", got)
	}
	// Install must never touch quality/policy.json.
	if got := mustRead(t, policyPath); string(got) != string(policyOrig) {
		t.Fatalf("policy changed by install: %q", got)
	}
	if st, err := os.Stat(policyPath); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("policy mode changed by install: %v %v", st, err)
	}

	bdirPath := filepath.Join(root, "usr", "bin", backupsRootName, "gen-dual")
	manifest := readJSONMap(t, filepath.Join(bdirPath, "state-manifest.json"))
	layouts := readJSONMap(t, filepath.Join(bdirPath, "state-layout.json"))
	for rel := range legacySeed {
		if _, ok := manifest[rel]; !ok {
			t.Fatalf("legacy state %s missing from manifest", rel)
		}
		if layouts[rel] != stateLayoutLegacy {
			t.Fatalf("legacy state %s layout=%q want legacy", rel, layouts[rel])
		}
	}
	for rel := range dataSeed {
		canonical := strings.TrimPrefix(filepath.ToSlash(rel), "data/")
		if _, ok := manifest[canonical]; !ok {
			t.Fatalf("data-layout state %s missing from manifest", canonical)
		}
		if layouts[canonical] != stateLayoutData {
			t.Fatalf("data-layout state %s layout=%q want data", canonical, layouts[canonical])
		}
	}
	if _, ok := manifest[policyRel]; ok {
		t.Fatal("policy.json must never be archived in state-manifest.json")
	}
	if _, err := os.Lstat(filepath.Join(bdirPath, "state", policyRel)); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("policy.json must never be archived under state/: err=%v", err)
	}
	evRaw, err := os.ReadFile(filepath.Join(bdirPath, "policy-evidence.json"))
	if err != nil {
		t.Fatalf("policy-evidence.json missing: %v", err)
	}
	var ev policyEvidence
	if err := json.Unmarshal(evRaw, &ev); err != nil {
		t.Fatalf("parse policy evidence: %v", err)
	}
	if !ev.Before.Present || ev.Before.Layout != stateLayoutData || ev.Before.SHA256 != shaHex(policyOrig) {
		t.Fatalf("policy evidence Before mismatch: %+v", ev.Before)
	}
	if ev.After == nil || !ev.After.Present || ev.After.SHA256 != shaHex(policyOrig) || ev.Unchanged == nil || !*ev.Unchanged {
		t.Fatalf("policy evidence After/Unchanged mismatch: %+v after=%+v", ev, ev.After)
	}

	// Mutate all backed-up state plus policy (external/user policy edit must be preserved).
	for rel := range legacySeed {
		_ = os.WriteFile(filepath.Join(effectiveData, rel), []byte("MUTATED_LEGACY"), 0600)
	}
	for rel := range dataSeed {
		_ = os.WriteFile(filepath.Join(effectiveData, rel), []byte("MUTATED_DATA"), 0600)
	}
	policyUser := []byte(`{"mode":"policy-user-changed"}`)
	if err := os.WriteFile(policyPath, policyUser, 0600); err != nil {
		t.Fatal(err)
	}

	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, defaultDataDir, "gen-dual"); err != nil || code != 0 {
		t.Fatalf("dual-layout rollback failed: %d %v", code, err)
	}
	if got := mustRead(t, targetAbs); string(got) != "OLD_BINARY_DUAL_LAYOUT" {
		t.Fatalf("rollback target content mismatch: %q", got)
	}
	for rel, want := range legacySeed {
		got, err := os.ReadFile(filepath.Join(effectiveData, rel))
		if err != nil || string(got) != string(want) {
			t.Fatalf("legacy state %s not restored correctly: %q err=%v", rel, got, err)
		}
	}
	for rel, want := range dataSeed {
		got, err := os.ReadFile(filepath.Join(effectiveData, rel))
		if err != nil || string(got) != string(want) {
			t.Fatalf("data-layout state %s not restored correctly: %q err=%v", rel, got, err)
		}
		// Must not have been restored into the opposite layout.
		canonical := strings.TrimPrefix(filepath.ToSlash(rel), "data/")
		if _, err := os.Lstat(filepath.Join(effectiveData, filepath.FromSlash(canonical))); !errors.Is(err, syscall.ENOENT) {
			// Some canonical names may intentionally exist in legacySeed? Here none overlap.
			t.Fatalf("data-layout state %s unexpectedly restored at legacy path: %v", canonical, err)
		}
	}
	if got := mustRead(t, policyPath); string(got) != string(policyUser) {
		t.Fatalf("rollback must NOT overwrite policy.json by default: got %q", got)
	}
	if st, err := os.Stat(policyPath); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("policy mode changed by rollback: %v %v", st, err)
	}
	// Rollback must remain strictly read-only on backup directories.
	evAfterRollback := mustRead(t, filepath.Join(bdirPath, "policy-evidence.json"))
	if string(evAfterRollback) != string(evRaw) {
		t.Fatal("rollback modified policy-evidence.json inside backup dir")
	}
	// Repeat rollback stays idempotent and preserves policy.
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, defaultDataDir, "gen-dual"); err != nil || code != 0 {
		t.Fatalf("repeat dual-layout rollback failed: %d %v", code, err)
	}
	if got := mustRead(t, policyPath); string(got) != string(policyUser) {
		t.Fatalf("repeat rollback overwrote policy.json: %q", got)
	}
}

func TestDualLayoutSameNameConflictRefused(t *testing.T) {
	root, targetAbs, effectiveData, src, newSHA, _ := setupDualInstallEnv(t)
	writeStateFile(t, effectiveData, "state.json", []byte(`{"layout":"legacy"}`))
	writeStateFile(t, effectiveData, filepath.Join("data", "state.json"), []byte(`{"layout":"data"}`))
	// Also verify scan reports the typed conflict error directly.
	if _, err := scanPrivateStateEntries(effectiveData); !errors.Is(err, ErrStateLayoutConflict) {
		t.Fatalf("scanPrivateStateEntries must fail with ErrStateLayoutConflict, got %v", err)
	}
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "/usr/bin/daepulse", root, defaultDataDir, "gen-conflict"); err == nil || code == 0 || !errors.Is(err, ErrStateLayoutConflict) {
		t.Fatalf("conflicting layouts install must fail with ErrStateLayoutConflict, got %d %v", code, err)
	}
	if got := mustRead(t, targetAbs); string(got) != "OLD_BINARY_DUAL_LAYOUT" {
		t.Fatalf("conflict refusal must leave target untouched: %q", got)
	}

	// Policy same-name conflict also refused fail-closed.
	root2, _, eff2, _, _, _ := setupDualInstallEnv(t)
	writeStateFile(t, eff2, policyRel, []byte(`{"legacy_policy":true}`))
	writeStateFile(t, eff2, filepath.Join("data", policyRel), []byte(`{"data_policy":true}`))
	if _, err := capturePolicySnapshot(eff2); !errors.Is(err, ErrStateLayoutConflict) {
		t.Fatalf("policy dual-layout conflict must fail with ErrStateLayoutConflict, got %v", err)
	}
	_ = root2
}

func TestStateHardlinkOutOfBoundsAndScanChangeFailClosed(t *testing.T) {
	root, targetAbs, effectiveData, src, newSHA, _ := setupDualInstallEnv(t)

	// 1. Whitelist / out-of-bounds predicates.
	if !isWhitelistedStateRel("state.json") || !isWhitelistedStateRel(policyRel) ||
		!isWhitelistedStateRel(filepath.Join("quality", "runs", "r1.json")) ||
		!isWhitelistedStateRel(filepath.Join("studio", "routing-x.json")) ||
		!isWhitelistedStateRel(filepath.Join("studio", "route-x.json")) {
		t.Fatal("whitelisted state paths must be accepted")
	}
	for _, rel := range []string{
		"../evil", "/etc/passwd", "data/state.json", "quality/other.json",
		"studio/evil.json", filepath.Join("quality", "runs", "..", "x.json"), "operations.json",
	} {
		if isWhitelistedStateRel(rel) {
			t.Fatalf("out-of-bounds state path %q must be rejected", rel)
		}
	}
	if _, err := stateLivePath(effectiveData, stateLayoutData, "../evil"); !errors.Is(err, ErrStatePathOutOfBounds) {
		t.Fatalf("stateLivePath traversal must fail ErrStatePathOutOfBounds, got %v", err)
	}

	// 2. Hardlink rejection in scan/backup and install target stays untouched.
	writeStateFile(t, effectiveData, "state.json", []byte(`{"hardlink":"target"}`))
	hardDir := filepath.Join(effectiveData, "quality", "runs")
	if err := os.MkdirAll(hardDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(effectiveData, "state.json"), filepath.Join(hardDir, "hard.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := scanPrivateStateEntries(effectiveData); !errors.Is(err, ErrStateHardlink) {
		t.Fatalf("hardlinked state must fail ErrStateHardlink, got %v", err)
	}
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "/usr/bin/daepulse", root, defaultDataDir, "gen-hard"); err == nil || code == 0 || !errors.Is(err, ErrStateHardlink) {
		t.Fatalf("install with hardlinked state must fail ErrStateHardlink, got %d %v", code, err)
	}
	if got := mustRead(t, targetAbs); string(got) != "OLD_BINARY_DUAL_LAYOUT" {
		t.Fatalf("hardlink refusal must leave target untouched: %q", got)
	}
	_ = os.Remove(filepath.Join(hardDir, "hard.json"))

	// 3. Scan-change detection: identity check catches in-place mutation and
	// helper rejects added/removed/modified entries between two scans.
	entries, err := scanPrivateStateEntries(effectiveData)
	if err != nil {
		t.Fatal(err)
	}
	writeStateFile(t, effectiveData, "state.json", []byte(`{"hardlink":"target-mutated-longer"}`))
	if _, err := readStateEntryChecked(entries["state.json"]); !errors.Is(err, ErrStateScanChanged) {
		t.Fatalf("readStateEntryChecked must detect changed entry, got %v", err)
	}
	after, err := scanPrivateStateEntries(effectiveData)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyStateScanUnchanged(entries, after); !errors.Is(err, ErrStateScanChanged) {
		t.Fatalf("verifyStateScanUnchanged must detect changed entry, got %v", err)
	}
	writeStateFile(t, effectiveData, "quality/runs/new.json", []byte(`{"new":1}`))
	after2, err := scanPrivateStateEntries(effectiveData)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyStateScanUnchanged(after, after2); !errors.Is(err, ErrStateScanChanged) {
		t.Fatalf("verifyStateScanUnchanged must detect new entry, got %v", err)
	}

	// 4. Out-of-bounds manifest rejected by archive integrity verification.
	bdirPath := filepath.Join(root, "evilbdir")
	if err := os.MkdirAll(filepath.Join(bdirPath, "state", "evil"), 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(bdirPath, "state", "evil", "secret.json"), []byte(`{"x":1}`), 0600)
	sm := map[string]string{"evil/secret.json": shaHex([]byte(`{"x":1}`))}
	rawSM, _ := json.Marshal(sm)
	_ = os.WriteFile(filepath.Join(bdirPath, "state-manifest.json"), rawSM, 0600)
	rawLayout, _ := json.Marshal(map[string]string{"evil/secret.json": stateLayoutLegacy})
	_ = os.WriteFile(filepath.Join(bdirPath, "state-layout.json"), rawLayout, 0600)
	bdir := bdirSafeOpen(t, bdirPath)
	defer bdir.Close()
	if err := verifyBackupArchiveIntegrity(bdir); !errors.Is(err, ErrStatePathOutOfBounds) {
		t.Fatalf("out-of-bounds state manifest must fail ErrStatePathOutOfBounds, got %v", err)
	}
}

func TestPolicyBoundaryEvidenceOldBackupRestoreAndFinalize(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	dataDir := filepath.Join(root, "etc", "daepulse")
	_ = os.MkdirAll(filepath.Join(dataDir, "data", "quality"), 0700)
	policyPath := filepath.Join(dataDir, "data", policyRel)
	policyOrig := []byte(`{"policy":"keep-me"}`)
	if err := os.WriteFile(policyPath, policyOrig, 0600); err != nil {
		t.Fatal(err)
	}

	// atomicWriteStatePath and writeStateInBackup must refuse policy paths.
	if err := atomicWriteStatePath(policyPath, []byte(`{"overwrite":true}`)); !errors.Is(err, ErrPolicyProtected) {
		t.Fatalf("atomicWriteStatePath policy must return ErrPolicyProtected, got %v", err)
	}
	if got := mustRead(t, policyPath); string(got) != string(policyOrig) {
		t.Fatalf("policy overwritten despite protection: %q", got)
	}
	absentPolicy := filepath.Join(root, "absent", "quality", "policy.json")
	if err := atomicWriteStatePath(absentPolicy, []byte(`{}`)); !errors.Is(err, ErrPolicyProtected) {
		t.Fatalf("atomicWriteStatePath absent policy must return ErrPolicyProtected, got %v", err)
	}
	if _, err := os.Lstat(absentPolicy); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("policy path must not be created: %v", err)
	}
	bdirPath := filepath.Join(root, "bdir")
	_ = os.MkdirAll(bdirPath, 0700)
	bdir := bdirSafeOpen(t, bdirPath)
	defer bdir.Close()
	if err := writeStateInBackup(bdir, policyRel, []byte(`{}`)); !errors.Is(err, ErrPolicyProtected) {
		t.Fatalf("writeStateInBackup policy must return ErrPolicyProtected, got %v", err)
	}

	// Finalize detects policy mutation between backup evidence and completion.
	manifest, err := backupPrivateState(bdir, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest) != 0 {
		t.Fatalf("policy must not appear in state manifest: %v", manifest)
	}
	if _, err := os.Lstat(filepath.Join(bdirPath, "state", policyRel)); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("policy must not be archived in state/: %v", err)
	}
	ev, ok, err := readPolicyEvidence(bdir)
	if err != nil || !ok || !ev.Before.Present || ev.Before.SHA256 != shaHex(policyOrig) {
		t.Fatalf("policy evidence Before invalid: ok=%v err=%v ev=%+v", ok, err, ev)
	}
	policyChanged := []byte(`{"policy":"changed-during-install"}`)
	if err := os.WriteFile(policyPath, policyChanged, 0600); err != nil {
		t.Fatal(err)
	}
	if err := finalizePolicyEvidenceAfterInstall(bdir, dataDir); !errors.Is(err, ErrPolicyMutated) {
		t.Fatalf("finalize must detect policy mutation with ErrPolicyMutated, got %v", err)
	}
	ev, _, _ = readPolicyEvidence(bdir)
	if ev.Unchanged == nil || *ev.Unchanged || ev.After == nil || ev.After.SHA256 != shaHex(policyChanged) {
		t.Fatalf("policy evidence must record changed after-snapshot: %+v", ev)
	}

	// Legacy 0.4.0 backup containing quality/policy.json (no state-layout.json):
	// restorePrivateState restores state.json to legacy layout but NEVER restores
	// or overwrites policy.json.
	legacyRoot := t.TempDir()
	_ = os.Chmod(legacyRoot, 0700)
	legacyData := filepath.Join(legacyRoot, "etc", "daepulse")
	_ = os.MkdirAll(legacyData, 0700)
	stateOrig := []byte(`{"legacy":"state-original"}`)
	if err := os.WriteFile(filepath.Join(legacyData, "state.json"), []byte("MUTATED_LIVE"), 0600); err != nil {
		t.Fatal(err)
	}
	livePolicy := filepath.Join(legacyData, "data", policyRel)
	_ = os.MkdirAll(filepath.Dir(livePolicy), 0700)
	livePolicyOrig := []byte(`{"live_policy":"keep"}`)
	if err := os.WriteFile(livePolicy, livePolicyOrig, 0600); err != nil {
		t.Fatal(err)
	}
	oldBdirPath := filepath.Join(legacyRoot, "old-bdir")
	_ = os.MkdirAll(filepath.Join(oldBdirPath, "state", "quality"), 0700)
	_ = os.WriteFile(filepath.Join(oldBdirPath, "state", "state.json"), stateOrig, 0600)
	_ = os.WriteFile(filepath.Join(oldBdirPath, "state", policyRel), []byte(`{"old_archived_policy":true}`), 0600)
	oldManifest := map[string]string{
		"state.json": shaHex(stateOrig),
		policyRel:    shaHex([]byte(`{"old_archived_policy":true}`)),
	}
	rawOldManifest, _ := json.Marshal(oldManifest)
	_ = os.WriteFile(filepath.Join(oldBdirPath, "state-manifest.json"), rawOldManifest, 0600)
	oldBdir := bdirSafeOpen(t, oldBdirPath)
	defer oldBdir.Close()
	if err := restorePrivateState(oldBdir, legacyData); err != nil {
		t.Fatalf("legacy backup restore with policy must succeed while skipping policy: %v", err)
	}
	if got := mustRead(t, filepath.Join(legacyData, "state.json")); string(got) != string(stateOrig) {
		t.Fatalf("legacy state.json not restored: %q", got)
	}
	if got := mustRead(t, livePolicy); string(got) != string(livePolicyOrig) {
		t.Fatalf("legacy backup rollback overwrote live policy.json: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(legacyData, policyRel)); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("legacy policy must not be restored into legacy layout either: %v", err)
	}
}

func TestFstatfsIdentityAndCapacityPreflight(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	cap, err := filesystemCapacityAt(dir)
	if err != nil {
		t.Fatalf("filesystemCapacityAt failed: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	if cap.Dev != uint64(st.Dev) {
		t.Fatalf("Fstatfs dev=%d want stat dev=%d", cap.Dev, uint64(st.Dev))
	}
	if cap.BlockSize == 0 || cap.TotalBlocks == 0 || cap.TotalBytes == 0 || cap.AvailBytes > cap.TotalBytes ||
		cap.TotalBlocks < cap.AvailBlocks || cap.TotalInodes < cap.AvailInodes {
		t.Fatalf("nonsensical Fstatfs capacity: %+v", cap)
	}
	if err := preflightFilesystemSpace([]string{dir}, 1, 1); err != nil {
		t.Fatalf("normal capacity preflight failed: %v", err)
	}
	if err := preflightFilesystemSpace([]string{dir}, ^uint64(0), 1); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("huge bytes preflight must fail ErrInsufficientSpace, got %v", err)
	}
	if err := preflightFilesystemSpace([]string{dir}, 1, ^uint64(0)); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("huge inode preflight must fail ErrInsufficientSpace, got %v", err)
	}
	// Missing path falls back to nearest existing ancestor using Go syscalls.
	missing := filepath.Join(dir, "does", "not", "exist")
	cap2, err := filesystemCapacityAt(missing)
	if err != nil || cap2.Dev != cap.Dev {
		t.Fatalf("missing path ancestor Fstatfs mismatch: err=%v cap=%+v", err, cap2)
	}
	// scan identity uses Fstatat: scan entries carry st_dev/st_ino from the file.
	root, _, effectiveData, _, _, _ := setupDualInstallEnv(t)
	writeStateFile(t, effectiveData, "state.json", []byte(`{"id":1}`))
	entries, err := scanPrivateStateEntries(effectiveData)
	if err != nil {
		t.Fatal(err)
	}
	e := entries["state.json"]
	var fst syscall.Stat_t
	if err := syscall.Stat(filepath.Join(effectiveData, "state.json"), &fst); err != nil {
		t.Fatal(err)
	}
	if e.Dev != uint64(fst.Dev) || e.Ino != uint64(fst.Ino) {
		t.Fatalf("scan identity mismatch: entry=%+v stat=%+v", e, fst)
	}
	_ = root
}
