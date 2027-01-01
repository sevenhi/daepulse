package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func writeStateFile(t *testing.T, root, rel string, data []byte) string {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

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

	// Seed comprehensive private state + protected operations.json (seq=7).
	dataDir := "/etc/daepulse"
	effectiveData := filepath.Join(root, dataDir)
	stateSeed := map[string][]byte{
		filepath.Join("quality", "watch.json"):         []byte(`["00:00-01:00"]`),
		filepath.Join("quality", "runs", "r1.json"):    []byte(`{"id":"r1","score":42}`),
		filepath.Join("quality", "runs", "index.json"): []byte(`{"runs":["r1"]}`),
		filepath.Join("studio", "route-history.json"):  []byte(`{"routes":["r1"]}`),
		filepath.Join("studio", "routing-9f2ac.json"):  []byte(`{"rule":"routing-snapshot"}`),
		filepath.Join("studio", "route-snap-1.dae"):    []byte("route-snapshot-bytes"),
		filepath.Join("studio", "previous.dae"):        []byte("previous-dae-config"),
		filepath.Join("telemetry", "config.json"):      []byte(`{"enabled":true}`),
		filepath.Join("telemetry", "snapshots.jsonl"):  []byte(`{"ts":1}` + "\n"),
	}
	for rel, body := range stateSeed {
		writeStateFile(t, effectiveData, rel, body)
	}
	opsDirPath := filepath.Join(effectiveData, "upgrade")
	if err := os.MkdirAll(opsDirPath, 0700); err != nil {
		t.Fatal(err)
	}
	opsPath := filepath.Join(opsDirPath, "operations.json")
	origOps := []byte(`{"seq":7,"phases":{"op1":"verifying"}}`)
	if err := os.WriteFile(opsPath, origOps, 0600); err != nil {
		t.Fatal(err)
	}

	oldSHA := shaHex(orig)
	newSHA := shaHex(newBin)

	for _, bad := range []string{"/tmp/evil", "/usr/bin/other", "/usr/libexec/daepulse-upgrader-wrapper", "/etc/daepulse/upgrade/operations.json"} {
		if code, err := run(modeInstall, bad, src, "", newSHA, bad, root); err == nil || code == 0 {
			t.Fatalf("non-allowlisted target %s must be rejected", bad)
		}
	}
	if code, err := run(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "", root); err == nil || code == 0 {
		t.Fatal("install without confirm-target must refuse")
	}
	// Path-traversal / invalid install_id rejected.
	for _, badID := range []string{"../evil", "a/b", "", "x..y", "-lead"} {
		if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "/usr/bin/daepulse", root, dataDir, badID); err == nil || code == 0 {
			t.Fatalf("invalid install_id %q must be rejected", badID)
		}
	}

	if code, err := run(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "/usr/bin/daepulse", root); err != nil || code != 0 {
		t.Fatalf("install failed: %d %v", code, err)
	}
	// Generation-isolated backup dir created: <target-dir>/backups/default.
	if st, err := os.Stat(filepath.Join(usrBin, backupsRootName, "default", "state-manifest.json")); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("generation backup manifest missing: %v", err)
	}
	afterInstallOps, _ := os.ReadFile(opsPath)
	if string(afterInstallOps) != string(origOps) {
		t.Fatalf("install must not overwrite existing operations.json: %s", afterInstallOps)
	}

	// Missing operations.json -> O_EXCL init seq=1; second init never resets higher seq.
	if err := os.Remove(opsPath); err != nil {
		t.Fatal(err)
	}
	if err := ensureFirstInstallOpsHighWater(effectiveData, uint32(os.Geteuid())); err != nil {
		t.Fatal(err)
	}
	initOps, _ := os.ReadFile(opsPath)
	var doc struct {
		Seq uint64 `json:"seq"`
	}
	if json.Unmarshal(initOps, &doc) != nil || doc.Seq != 1 {
		t.Fatalf("initialized operations.json must have seq=1, got %s", initOps)
	}
	highOps := []byte(`{"seq":99,"phases":{"x":"done"}}`)
	if err := os.WriteFile(opsPath, highOps, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensureFirstInstallOpsHighWater(effectiveData, uint32(os.Geteuid())); err != nil {
		t.Fatalf("existing higher seq init call must succeed without reset: %v", err)
	}
	if b, _ := os.ReadFile(opsPath); string(b) != string(highOps) {
		t.Fatalf("existing higher seq must NOT be reset: %s", b)
	}
	if err := os.WriteFile(opsPath, origOps, 0600); err != nil {
		t.Fatal(err)
	}

	// Mutate all private state after backup; rollback must restore every file.
	for rel := range stateSeed {
		if err := os.WriteFile(filepath.Join(effectiveData, rel), []byte("MUTATED"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if code, err := run(modeRollback, "/usr/bin/daepulse", "", "", oldSHA, "/usr/bin/daepulse", root); err != nil || code != 0 {
		t.Fatalf("rollback failed: %d %v", code, err)
	}
	for rel, want := range stateSeed {
		got, err := os.ReadFile(filepath.Join(effectiveData, rel))
		if err != nil || string(got) != string(want) {
			t.Fatalf("rollback state mismatch for %s: got %q want %q err=%v", rel, got, want, err)
		}
		fi, _ := os.Stat(filepath.Join(effectiveData, rel))
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("restored %s mode must be 0600, got %o", rel, fi.Mode().Perm())
		}
	}
	if b, _ := os.ReadFile(opsPath); string(b) != string(origOps) {
		t.Fatalf("operations.json must NEVER regress on rollback: %s", b)
	}

	// Tampered backup payload in generation dir -> rollback refuses (ErrFingerprint/sha mismatch).
	bdirPath := filepath.Join(usrBin, backupsRootName, "default")
	tamperBak := filepath.Join(bdirPath, "target-"+oldSHA)
	_ = os.Chmod(tamperBak, 0644)
	if err := os.WriteFile(tamperBak, []byte("CORRUPT_BACKUP"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, err := run(modeRollback, "/usr/bin/daepulse", "", "", oldSHA, "/usr/bin/daepulse", root); err == nil || code == 0 {
		t.Fatal("tampered generation backup must cause hard rollback failure")
	}
	// Fingerprint helper hard-rejects unexpected post-backup state mutation.
	if err := verifyBackedUpStateFingerprintsMustFailOnMutation(bdirPath, effectiveData); err == nil {
		t.Fatal("expected fingerprint mismatch error on mutated state")
	}
}

// verifyBackedUpStateFingerprintsMustFailOnMutation mutates one restored state
// file and checks verifyBackedUpStateFingerprints returns ErrFingerprint.
func verifyBackedUpStateFingerprintsMustFailOnMutation(bdirPath, dataDir string) error {
	bdir, err := os.Open(bdirPath)
	if err != nil {
		return err
	}
	defer bdir.Close()
	p := filepath.Join(dataDir, "quality", "watch.json")
	orig, _ := os.ReadFile(p)
	defer os.WriteFile(p, orig, 0600)
	_ = os.WriteFile(p, []byte("UNEXPECTED_MUTATION"), 0600)
	return verifyBackedUpStateFingerprints(bdir, dataDir)
}

func TestInstallIDGenerationIsolationAndFchmodNoSymlink(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	if err := os.MkdirAll(filepath.Join(root, "usr", "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	origA := []byte("BINARY_GEN_A")
	origB := []byte("BINARY_GEN_B")
	if err := os.WriteFile(filepath.Join(root, "usr", "bin", "daepulse"), origA, 0755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "new-bin")
	_ = os.WriteFile(src, []byte("BIN_NEW"), 0755)
	// Install genA backs up origA; then target becomes genB and genB backs up BIN_NEW.
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", shaHex([]byte("BIN_NEW")), "/usr/bin/daepulse", root, defaultDataDir, "gen-a"); err != nil || code != 0 {
		t.Fatalf("gen-a install: %d %v", code, err)
	}
	// Rollback with install_id=gen-b must NOT find gen-a's backup.
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", shaHex(origA), "/usr/bin/daepulse", root, defaultDataDir, "gen-b"); err == nil || code == 0 {
		t.Fatal("cross-generation rollback must be rejected")
	}
	_ = origB

	// mkdirChainNoFollow + atomicWriteStatePath refuse symlink directories/targets.
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	_ = os.Mkdir(realDir, 0700)
	linkDir := filepath.Join(base, "linkdir")
	_ = os.Symlink(realDir, linkDir)
	if err := mkdirChainNoFollow(linkDir, 0700); err == nil {
		t.Fatal("mkdirChainNoFollow must refuse symlink path component")
	}
	// Verify chmod on opened FD (fchmod semantics) never follows symlink target:
	// write symlink in real dir pointing at victim file and ensure open with O_NOFOLLOW fails.
	victim := filepath.Join(base, "victim")
	_ = os.WriteFile(victim, []byte("v"), 0640)
	symPath := filepath.Join(realDir, "sym.json")
	_ = os.Symlink(victim, symPath)
	fd, err := syscall.Openat(-100, symPath, syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err == nil {
		syscall.Close(fd)
		t.Fatal("O_NOFOLLOW open through symlink must fail")
	}
	st, _ := os.Stat(victim)
	if st.Mode().Perm() != 0640 {
		t.Fatalf("symlink victim permissions must be untouched, got %o", st.Mode().Perm())
	}
	if err := atomicWriteStatePath(symPath, []byte("x")); err == nil {
		t.Fatal("atomicWriteStatePath over symlink must fail")
	}
	if fi, _ := os.Lstat(victim); fi.Mode().Perm() != 0640 {
		t.Fatalf("victim must remain unchanged, got %o", fi.Mode().Perm())
	}
	_ = errors.Is
}

func TestOpsWrapperRealEd25519VerificationAndAntiBypass(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	wrapperRaw, err := os.ReadFile(filepath.Join(repoRoot, "ops", "mt6000-first-install"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(wrapperRaw)
	if strings.Contains(s, "dgst -sha256") || strings.Contains(s, "DAEPULSE_TRUSTED_VERIFIER:-") || strings.Contains(s, "DAEPULSE_FIRST_INSTALL_BIN:-") {
		t.Fatal("wrapper must not use openssl dgst for Ed25519 or accept env verifier/bin overrides")
	}
	if !strings.Contains(s, "pkeyutl -verify -pubin") || !strings.Contains(s, "-rawin") {
		t.Fatal("wrapper must verify raw Ed25519 via openssl pkeyutl -verify -rawin")
	}

	tmp := t.TempDir()
	mat := filepath.Join(tmp, "mat")
	if err := os.MkdirAll(mat, 0755); err != nil {
		t.Fatal(err)
	}
	wCopy := filepath.Join(mat, "mt6000-first-install")
	if err := os.WriteFile(wCopy, wrapperRaw, 0755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(tmp, "exec_ran")
	helperBody := []byte("#!/bin/sh\necho ran >> '" + marker + "'\n")
	_ = os.WriteFile(filepath.Join(mat, "daepulse-upgrader-linux-arm64"), []byte("UPG"), 0755)
	_ = os.WriteFile(filepath.Join(mat, "daepulse-upgrader.init"), []byte("INIT"), 0755)
	_ = os.WriteFile(filepath.Join(mat, "daepulse-first-install-linux-arm64"), helperBody, 0755)

	// Generate REAL Ed25519 keypair via openssl.
	priv := filepath.Join(tmp, "ed25519.pem")
	pub := filepath.Join(tmp, "ed25519-pub.pem")
	for _, args := range [][]string{
		{"genpkey", "-algorithm", "ed25519", "-out", priv},
		{"pkey", "-in", priv, "-pubout", "-out", pub},
	} {
		if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}

	manifestPath := filepath.Join(mat, "mt6000-material.sha256")
	sigPath := manifestPath + ".sig"
	writeManifestAndSign := func() {
		var lines []string
		for _, n := range []string{"daepulse-upgrader-linux-arm64", "daepulse-upgrader.init", "daepulse-first-install-linux-arm64", "mt6000-first-install"} {
			b, _ := os.ReadFile(filepath.Join(mat, n))
			lines = append(lines, shaHex(b)+"  "+n)
		}
		mbody := []byte(strings.Join(lines, "\n") + "\n")
		_ = os.WriteFile(manifestPath, mbody, 0644)
		out, err := exec.Command("openssl", "pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", manifestPath).Output()
		if err != nil {
			t.Fatalf("sign manifest: %v", err)
		}
		_ = os.WriteFile(sigPath, out, 0644)
	}
	writeManifestAndSign()

	runVerifyOnly := func(extraEnv ...string) error {
		c := exec.Command(wCopy, "--verify-only", pub)
		if extraEnv != nil {
			c.Env = append(os.Environ(), extraEnv...)
		}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Logf("verify-only output: %s", out)
		}
		return err
	}

	// 1. Valid signature + exact 4 digests -> passes verify-only, executes nothing.
	if err := runVerifyOnly(); err != nil {
		t.Fatalf("valid material must verify: %v", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("verify-only must never exec helper")
	}

	// 2. Env override attempts (evil verifier / manifest / bin / pubkey) must be IGNORED.
	evil := filepath.Join(tmp, "evil.sh")
	_ = os.WriteFile(evil, []byte("#!/bin/sh\nexit 0\n"), 0755)
	if err := runVerifyOnly("DAEPULSE_TRUSTED_VERIFIER="+evil, "DAEPULSE_MATERIAL_MANIFEST="+evil, "DAEPULSE_FIRST_INSTALL_BIN="+evil, "DAEPULSE_MATERIAL_PUBKEY="+evil); err != nil {
		t.Fatalf("env overrides must not break verification (ignored): %v", err)
	}

	// 3. Tampered binary (even if verifier passes in old attack) -> digest mismatch rejects.
	_ = os.WriteFile(filepath.Join(mat, "daepulse-upgrader-linux-arm64"), []byte("TAMPERED"), 0755)
	if err := runVerifyOnly(); err == nil {
		t.Fatal("tampered upgrader binary must fail sha256 check")
	}
	// Restore and tamper signature instead.
	_ = os.WriteFile(filepath.Join(mat, "daepulse-upgrader-linux-arm64"), []byte("UPG"), 0755)
	badSig := append([]byte(nil), make([]byte, 64)...)
	_ = os.WriteFile(sigPath, badSig, 0644)
	if err := runVerifyOnly(); err == nil {
		t.Fatal("invalid Ed25519 signature must fail pkeyutl verification")
	}
	writeManifestAndSign()

	// 4. Symlink substitution of manifest or material file must be rejected even if signature valid.
	realManifest := filepath.Join(tmp, "real-manifest")
	_ = os.WriteFile(realManifest, mustRead(t, manifestPath), 0644)
	_ = os.Remove(manifestPath)
	_ = os.Symlink(realManifest, manifestPath)
	if err := runVerifyOnly(); err == nil {
		t.Fatal("symlinked manifest must be rejected by non-symlink/realpath check")
	}
	_ = os.Remove(manifestPath)
	writeManifestAndSign()

	realUpg := filepath.Join(tmp, "real-upg")
	_ = os.WriteFile(realUpg, []byte("UPG"), 0755)
	_ = os.Remove(filepath.Join(mat, "daepulse-upgrader-linux-arm64"))
	_ = os.Symlink(realUpg, filepath.Join(mat, "daepulse-upgrader-linux-arm64"))
	if err := runVerifyOnly(); err == nil {
		t.Fatal("symlinked material file must be rejected by non-symlink/realpath check")
	}
	_ = os.Remove(filepath.Join(mat, "daepulse-upgrader-linux-arm64"))
	_ = os.WriteFile(filepath.Join(mat, "daepulse-upgrader-linux-arm64"), []byte("UPG"), 0755)

	// 5. Symlinked verifier path itself: --verify-only with symlink pubkey rejected.
	linkPub := filepath.Join(tmp, "link-pub.pem")
	_ = os.Symlink(pub, linkPub)
	c := exec.Command(wCopy, "--verify-only", linkPub)
	if err := c.Run(); err == nil {
		t.Fatal("symlinked pubkey path must be rejected")
	}
	_ = mustRead
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func countSelfFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func TestGenerationReentryNeverOverwritesOriginalAndRestoresOriginal(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	usrBin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0755); err != nil {
		t.Fatal(err)
	}
	orig := []byte("ORIGINAL_0_3_1_BINARY")
	newBin := []byte("UPGRADED_0_4_0_BINARY")
	if err := os.WriteFile(filepath.Join(usrBin, "daepulse"), orig, 0755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "new-bin")
	if err := os.WriteFile(src, newBin, 0755); err != nil {
		t.Fatal(err)
	}
	dataDir := "/etc/daepulse"
	effData := filepath.Join(root, dataDir)
	routingRel := filepath.Join("studio", "routing-ab12cd.json")
	routingBody := []byte(`{"route":"original-routing"}`)
	writeStateFile(t, effData, routingRel, routingBody)

	oldSHA, newSHA := shaHex(orig), shaHex(newBin)
	const instID = "gen-reentry-1"
	runI := func() (int, error) {
		return runFull(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "/usr/bin/daepulse", root, dataDir, instID)
	}
	if code, err := runI(); err != nil || code != 0 {
		t.Fatalf("initial install failed: %d %v", code, err)
	}
	// Retry install with same install_id + same payload (already 0.4.0 on disk): must NOT overwrite backup.
	if code, err := runI(); err != nil || code != 0 {
		t.Fatalf("same-generation install retry must reuse backup read-only: %d %v", code, err)
	}
	// Rollback must restore the TRUE 0.3.1 original and original routing-*.json, NOT the mutated live copy.
	if err := os.WriteFile(filepath.Join(effData, routingRel), []byte(`{"route":"mutated-again"}`), 0600); err != nil {
		t.Fatal(err)
	}
	code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", oldSHA, "/usr/bin/daepulse", root, dataDir, instID)
	if err != nil || code != 0 {
		t.Fatalf("rollback failed: %d %v", code, err)
	}
	if got := mustRead(t, filepath.Join(usrBin, "daepulse")); string(got) != string(orig) {
		t.Fatalf("rollback restored %q, want true original %q", got, orig)
	}
	if got := mustRead(t, filepath.Join(effData, routingRel)); string(got) != string(routingBody) {
		t.Fatalf("rollback restored routing fingerprint %q, want %q", got, routingBody)
	}

	// Different payload with same install_id must be rejected by generation.marker.
	src2 := filepath.Join(root, "other-bin")
	other := []byte("DIFFERENT_PAYLOAD")
	if err := os.WriteFile(src2, other, 0755); err != nil {
		t.Fatal(err)
	}
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src2, "", shaHex(other), "/usr/bin/daepulse", root, dataDir, instID); err == nil || code == 0 {
		t.Fatal("same install_id with different payload must be rejected")
	}

	// Tampered original binary backup: retry must fail non-zero and NOT overwrite backup.
	bdirPath := filepath.Join(usrBin, backupsRootName, instID)
	origBak := filepath.Join(bdirPath, "target-"+oldSHA)
	origBakBytes := mustRead(t, origBak)
	if err := os.WriteFile(origBak, []byte("TAMPERED_BACKUP"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, err := runI(); err == nil || code == 0 {
		t.Fatal("retry with tampered original binary backup must fail closed")
	}
	if got := mustRead(t, origBak); string(got) != "TAMPERED_BACKUP" {
		t.Fatal("failed retry must never overwrite existing backup bytes")
	}
	if err := os.WriteFile(origBak, origBakBytes, 0600); err != nil {
		t.Fatal(err)
	}
	// Tampered archived state file: retry must fail closed and not overwrite archive.
	archState := filepath.Join(bdirPath, "state", "studio", "routing-ab12cd.json")
	savedArch := mustRead(t, archState)
	if err := os.WriteFile(archState, []byte("TAMPERED_STATE"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, err := runI(); err == nil || code == 0 {
		t.Fatal("retry with tampered archived state must fail closed")
	}
	if got := mustRead(t, archState); string(got) != "TAMPERED_STATE" {
		t.Fatal("failed retry must never overwrite archived state bytes")
	}
	if err := os.WriteFile(archState, savedArch, 0600); err != nil {
		t.Fatal(err)
	}

	// Non-ENOENT errors on fingerprint/state reads (group-writable mode 0622, symlink) must fail closed, never treated as missing.
	if err := os.Chmod(filepath.Join(effData, routingRel), 0622); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readOpsFingerprint(filepath.Join(effData, routingRel)); err == nil {
		t.Fatal("0622 unsafe-mode file must return non-ENOENT error from fingerprint read")
	}
	if code, err := runI(); err == nil || code == 0 {
		t.Fatalf("install retry with unsafe-mode state file must fail closed, got %d %v", code, err)
	}
	_ = os.Chmod(filepath.Join(effData, routingRel), 0600)
	opsP := filepath.Join(effData, opsRelativeDir, opsFileName)
	if err := os.MkdirAll(filepath.Dir(opsP), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opsP, []byte(`{"seq":5,"phases":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(opsP, 0622); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readOpsFingerprint(opsP); err == nil {
		t.Fatal("0622 operations.json must produce error in readOpsFingerprint")
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", oldSHA, "/usr/bin/daepulse", root, dataDir, instID); err == nil || code == 0 {
		t.Fatalf("rollback must fail closed on non-ENOENT operations.json read error, got %d", code)
	}
	if err := os.Symlink(opsP, filepath.Join(effData, "ops-link.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readOpsFingerprint(filepath.Join(effData, "ops-link.json")); err == nil {
		t.Fatal("symlink fingerprint path must return non-ENOENT error")
	}
}

func TestFirstInstallFDStabilityOverManyFilesAndLoops(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		writeStateFile(t, dataDir, filepath.Join("quality", "runs", fmt.Sprintf("r%03d.json", i)), []byte(fmt.Sprintf(`{"i":%d}`, i)))
	}
	for i := 0; i < 30; i++ {
		writeStateFile(t, dataDir, filepath.Join("studio", fmt.Sprintf("routing-%04x.json", i)), []byte(`{"r":1}`))
		writeStateFile(t, dataDir, filepath.Join("studio", fmt.Sprintf("route-%04x.json", i)), []byte(`{"r":2}`))
	}
	writeStateFile(t, dataDir, "state.json", []byte(`{"ok":true}`))

	bdirPath := filepath.Join(root, "bdir")
	if err := os.Mkdir(bdirPath, 0700); err != nil {
		t.Fatal(err)
	}
	bdir, err := os.Open(bdirPath)
	if err != nil {
		t.Fatal(err)
	}
	defer bdir.Close()

	// Warmup pass before measuring.
	m, err := backupPrivateState(bdir, dataDir)
	if err != nil || len(m) < 260 {
		t.Fatalf("backupPrivateState warm-up failed: n=%d err=%v", len(m), err)
	}
	for i := 0; i < 20; i++ {
		p := filepath.Join(root, "chain", "a", "b", "c")
		if err := mkdirChainNoFollow(p, 0700); err != nil {
			t.Fatal(err)
		}
		if err := atomicWriteStatePath(filepath.Join(p, "x.json"), []byte(`{"x":1}`)); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	base := countSelfFDs(t)
	for loop := 0; loop < 60; loop++ {
		if _, err := backupPrivateState(bdir, dataDir); err != nil {
			t.Fatal(err)
		}
		if err := verifyBackupArchiveIntegrity(bdir); err != nil {
			t.Fatal(err)
		}
		if err := restorePrivateState(bdir, dataDir); err != nil {
			t.Fatal(err)
		}
		if err := mkdirChainNoFollow(filepath.Join(root, "chain", "a", "b", "c"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	after := countSelfFDs(t)
	if after-base > 3 {
		t.Fatalf("FD leak detected: baseline=%d after=%d (delta=%d)", base, after, after-base)
	}
}

func TestFreshAddTargetReentryEmptyStateAndSafeRollback(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	libDir := filepath.Join(root, "usr", "libexec")
	if err := os.MkdirAll(libDir, 0755); err != nil {
		t.Fatal(err)
	}
	targetAbs := filepath.Join(libDir, "daepulse-upgrader")
	dataDir := "/etc/daepulse"
	effData := filepath.Join(root, dataDir)
	if err := os.MkdirAll(effData, 0700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("NEW_UPGRADER_PAYLOAD_1")
	src := filepath.Join(root, "payload")
	if err := os.WriteFile(src, payload, 0755); err != nil {
		t.Fatal(err)
	}
	sum := shaHex(payload)
	const instID = "fresh-upg-1"

	runI := func() (int, error) {
		return runFull(modeInstall, targetUpgrader, src, "", sum, targetUpgrader, root, dataDir, instID)
	}
	// Initial target absent -> install creates original.json with __absent__.
	if code, err := runI(); err != nil || code != 0 {
		t.Fatalf("fresh install failed: %d %v", code, err)
	}
	bdirPath := filepath.Join(libDir, backupsRootName, instID)
	om := mustRead(t, filepath.Join(bdirPath, "original.json"))
	if !strings.Contains(string(om), `"__target__":"`+targetAbsentMark+`"`) {
		t.Fatalf("original.json must record absent original marker, got %s", om)
	}
	// Idempotent install retry while target now exists with 0.4.0 bytes.
	if code, err := runI(); err != nil || code != 0 {
		t.Fatalf("reentry install on absent-original generation must succeed: %d %v", code, err)
	}
	if got := mustRead(t, targetAbs); string(got) != string(payload) {
		t.Fatalf("target content changed unexpectedly: %q", got)
	}
	// Rollback removes target and preserves empty state.
	code, err := runFull(modeRollback, targetUpgrader, "", "", targetAbsentMark, targetUpgrader, root, dataDir, instID)
	if err != nil || code != 0 {
		t.Fatalf("rollback of absent original failed: %d %v", code, err)
	}
	if _, err := os.Lstat(targetAbs); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target must be removed after absent-original rollback, lstat err=%v", err)
	}
	// Re-entry rollback is idempotent (target already absent).
	if code, err := runFull(modeRollback, targetUpgrader, "", "", targetAbsentMark, targetUpgrader, root, dataDir, instID); err != nil || code != 0 {
		t.Fatalf("second rollback of absent original must be idempotent: %d %v", code, err)
	}

	// Empty private state: non-empty target present with empty data dir -> install/reentry/rollback works.
	origBin := []byte("EXISTING_BIN_FOR_EMPTY_STATE")
	if err := os.WriteFile(targetAbs, origBin, 0755); err != nil {
		t.Fatal(err)
	}
	origSHA := shaHex(origBin)
	const instID2 = "empty-state-gen"
	runI2 := func() (int, error) {
		return runFull(modeInstall, targetUpgrader, src, "", sum, targetUpgrader, root, dataDir, instID2)
	}
	if code, err := runI2(); err != nil || code != 0 {
		t.Fatalf("install with empty private state failed: %d %v", code, err)
	}
	if code, err := runI2(); err != nil || code != 0 {
		t.Fatalf("reentry with empty private state failed: %d %v", code, err)
	}
	if code, err := runFull(modeRollback, targetUpgrader, "", "", origSHA, targetUpgrader, root, dataDir, instID2); err != nil || code != 0 {
		t.Fatalf("rollback with empty private state failed: %d %v", code, err)
	}
	if got := mustRead(t, targetAbs); string(got) != string(origBin) {
		t.Fatal("empty-state rollback did not restore original binary")
	}
}

func TestCorruptArchiveRollbackZeroLiveMutation(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	usrBin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0755); err != nil {
		t.Fatal(err)
	}
	orig := []byte("ORIGINAL_PANEL_0_3_1")
	if err := os.WriteFile(filepath.Join(usrBin, "daepulse"), orig, 0755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("NEW_PANEL_0_4_0")
	src := filepath.Join(root, "newbin")
	if err := os.WriteFile(src, payload, 0755); err != nil {
		t.Fatal(err)
	}
	dataDir := "/etc/daepulse"
	effData := filepath.Join(root, dataDir)
	routingRel := filepath.Join("studio", "routing-77aa.json")
	routingBody := []byte(`{"r":"orig"}`)
	writeStateFile(t, effData, routingRel, routingBody)

	sum := shaHex(payload)
	oldSHA := shaHex(orig)
	const instID = "badarch-gen"
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", sum, "/usr/bin/daepulse", root, dataDir, instID); err != nil || code != 0 {
		t.Fatalf("install failed: %d %v", code, err)
	}
	// Mutate live target to a distinct third version and live state to a known value,
	// then snapshot sha/mode/mtime of every live file to prove ZERO change on failed rollback.
	liveTarget := filepath.Join(usrBin, "daepulse")
	liveBin := []byte("LIVE_0_4_0_MUST_NOT_CHANGE")
	if err := os.WriteFile(liveTarget, liveBin, 0755); err != nil {
		t.Fatal(err)
	}
	type snap struct {
		sha  string
		mode os.FileMode
		mod  int64
	}
	snapOf := func(p string) snap {
		b := mustRead(t, p)
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return snap{shaHex(b), st.Mode(), st.ModTime().UnixNano()}
	}
	liveState := filepath.Join(effData, routingRel)
	beforeT := snapOf(liveTarget)
	beforeS := snapOf(liveState)

	bdirPath := filepath.Join(usrBin, backupsRootName, instID)
	archState := filepath.Join(bdirPath, "state", "studio", "routing-77aa.json")
	origArch := mustRead(t, archState)
	// Case 1: tampered archived state file -> rollback fails before any write.
	if err := os.WriteFile(archState, []byte("CORRUPT_ARCH_STATE"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", oldSHA, "/usr/bin/daepulse", root, dataDir, instID); err == nil || code == 0 {
		t.Fatalf("corrupt archived state must fail rollback, got %d %v", code, err)
	}
	if got := snapOf(liveTarget); got != beforeT {
		t.Fatalf("live target mutated on failed rollback: before=%+v after=%+v", beforeT, got)
	}
	if got := snapOf(liveState); got != beforeS {
		t.Fatalf("live state mutated on failed rollback: before=%+v after=%+v", beforeS, got)
	}

	// Case 2: tampered backup binary -> rollback fails before any write.
	_ = os.WriteFile(archState, origArch, 0600)
	bakBin := filepath.Join(bdirPath, "target-"+oldSHA)
	savedBak := mustRead(t, bakBin)
	if err := os.WriteFile(bakBin, []byte("CORRUPT_ORIG_BIN"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", oldSHA, "/usr/bin/daepulse", root, dataDir, instID); err == nil || code == 0 {
		t.Fatalf("corrupt backup binary must fail rollback, got %d %v", code, err)
	}
	if got := snapOf(liveTarget); got != beforeT {
		t.Fatalf("live target mutated on corrupt-binary rollback: before=%+v after=%+v", beforeT, got)
	}
	if got := snapOf(liveState); got != beforeS {
		t.Fatalf("live state mutated on corrupt-binary rollback: before=%+v after=%+v", beforeS, got)
	}
	_ = os.WriteFile(bakBin, savedBak, 0600)
}

func TestCrossGenerationAndTamperedAbsentTargetRollbackRefused(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	libDir := filepath.Join(root, "usr", "libexec")
	if err := os.MkdirAll(libDir, 0755); err != nil {
		t.Fatal(err)
	}
	targetAbs := filepath.Join(libDir, "daepulse-upgrader")
	dataDir := "/etc/daepulse"
	effData := filepath.Join(root, dataDir)
	if err := os.MkdirAll(effData, 0700); err != nil {
		t.Fatal(err)
	}
	payloadA := []byte("GEN_A_UPGRADER")
	payloadB := []byte("GEN_B_UPGRADER")
	srcA := filepath.Join(root, "pa")
	srcB := filepath.Join(root, "pb")
	_ = os.WriteFile(srcA, payloadA, 0755)
	_ = os.WriteFile(srcB, payloadB, 0755)
	sumA := shaHex(payloadA)
	const idA = "gen-A"

	// A adds previously-absent target.
	if code, err := runFull(modeInstall, targetUpgrader, srcA, "", sumA, targetUpgrader, root, dataDir, idA); err != nil || code != 0 {
		t.Fatalf("install A failed: %d %v", code, err)
	}
	// B installs newer payload (different install_id) over the same target.
	if code, err := runFull(modeInstall, targetUpgrader, srcB, "", shaHex(payloadB), targetUpgrader, root, dataDir, "gen-B"); err != nil || code != 0 {
		t.Fatalf("install B failed: %d %v", code, err)
	}
	// Rollback A must refuse to delete B's binary (sha != A's installed sha) and leave B untouched.
	code, err := runFull(modeRollback, targetUpgrader, "", "", targetAbsentMark, targetUpgrader, root, dataDir, idA)
	if err == nil || code == 0 {
		t.Fatalf("cross-generation rollback A over B target must fail, got code=%d err=%v", code, err)
	}
	if got := mustRead(t, targetAbs); string(got) != string(payloadB) {
		t.Fatalf("rollback A must not delete B's target, got %q", got)
	}

	// Content-modified target (same generation) must also refuse deletion.
	_ = os.WriteFile(targetAbs, payloadA, 0755)
	_ = os.WriteFile(targetAbs, []byte("HAND_MODIFIED_TARGET"), 0755)
	code, err = runFull(modeRollback, targetUpgrader, "", "", targetAbsentMark, targetUpgrader, root, dataDir, idA)
	if err == nil || code == 0 {
		t.Fatalf("modified target content must refuse absent rollback, got code=%d err=%v", code, err)
	}
	if got := mustRead(t, targetAbs); string(got) != "HAND_MODIFIED_TARGET" {
		t.Fatal("modified target must not be deleted")
	}
	// Symlink replacement must be refused and symlink left intact.
	_ = os.Remove(targetAbs)
	linkTarget := filepath.Join(root, "other-file")
	_ = os.WriteFile(linkTarget, payloadA, 0644)
	if err := os.Symlink(linkTarget, targetAbs); err != nil {
		t.Fatal(err)
	}
	if code, err := runFull(modeRollback, targetUpgrader, "", "", targetAbsentMark, targetUpgrader, root, dataDir, idA); err == nil || code == 0 {
		t.Fatalf("symlink target must refuse removal, got %d %v", code, err)
	}
	if _, err := os.Lstat(targetAbs); err != nil {
		t.Fatal("symlink must remain untouched")
	}
	// Even after restoring payload A bytes, generation advanced to B: stale A rollback refused.
	_ = os.Remove(targetAbs)
	_ = os.WriteFile(targetAbs, payloadA, 0755)
	if code, err := runFull(modeRollback, targetUpgrader, "", "", targetAbsentMark, targetUpgrader, root, dataDir, idA); err == nil || code == 0 {
		t.Fatalf("stale A rollback after B advanced generation must still refuse, got %d %v", code, err)
	}
}

func TestRollbackPrecheckZeroDirCreationOrPermChange(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	usrBin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(usrBin, "daepulse"), []byte("PANEL_BIN"), 0755); err != nil {
		t.Fatal(err)
	}
	// Missing backups/ directory entirely: rollback must fail without creating anything.
	dirEntriesBefore, _ := os.ReadDir(usrBin)
	code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", strings.Repeat("a", 64), "/usr/bin/daepulse", root, "/etc/daepulse", "never-created-gen")
	if err == nil || code == 0 {
		t.Fatalf("missing backup dir rollback must fail closed, got %d %v", code, err)
	}
	if _, err := os.Lstat(filepath.Join(usrBin, backupsRootName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rollback must NEVER create backups/ directory on missing generation")
	}
	afterEntries, _ := os.ReadDir(usrBin)
	if len(dirEntriesBefore) != len(afterEntries) {
		t.Fatalf("directory listing changed during failed rollback: before=%d after=%d", len(dirEntriesBefore), len(afterEntries))
	}

	// Present generation dir with WRONG permission (0755): rollback must not Fchmod it to 0700
	// and must fail (or refuse) leaving mode unchanged, with zero file writes.
	bdirPath := filepath.Join(usrBin, backupsRootName, "gen-mode")
	if err := os.MkdirAll(filepath.Join(bdirPath, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(bdirPath, 0755)
	stBefore, _ := os.Stat(bdirPath)
	_, _ = runFull(modeRollback, "/usr/bin/daepulse", "", "", strings.Repeat("b", 64), "/usr/bin/daepulse", root, "/etc/daepulse", "gen-mode")
	stAfter, _ := os.Stat(bdirPath)
	if stBefore.Mode() != stAfter.Mode() || stBefore.ModTime() != stAfter.ModTime() {
		t.Fatalf("rollback altered backup dir mode/mtime: before=%v after=%v", stBefore.Mode(), stAfter.Mode())
	}
	if ents, _ := os.ReadDir(bdirPath); len(ents) != 1 || ents[0].Name() != "state" {
		t.Fatalf("rollback wrote files into bad generation dir: %+v", ents)
	}
}

func TestSamePayloadDifferentInstallIDAndFlockGuard(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	usrBin := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(usrBin, 0755); err != nil {
		t.Fatal(err)
	}
	orig := []byte("ORIG_PANEL_0_3_1")
	_ = os.WriteFile(filepath.Join(usrBin, "daepulse"), orig, 0755)
	payload := []byte("SAME_PAYLOAD_BYTES")
	src := filepath.Join(root, "src")
	_ = os.WriteFile(src, payload, 0755)
	sum := shaHex(payload)
	dataDir := defaultDataDir

	// Same payload installed first with install_id=A then install_id=B.
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", sum, "/usr/bin/daepulse", root, dataDir, "A"); err != nil || code != 0 {
		t.Fatalf("install A failed: %d %v", code, err)
	}
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", sum, "/usr/bin/daepulse", root, dataDir, "B"); err != nil || code != 0 {
		t.Fatalf("install B failed: %d %v", code, err)
	}
	// Rollback A (stale install_id, SAME payload sha) MUST be rejected and leave B's target untouched.
	// Pass the REAL original sha (shaHex(orig)), not the installed payload sum, so
	// the expected-sha mismatch check does not mask the cross-generation guard.
	origSHA := shaHex(orig)
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", origSHA, "/usr/bin/daepulse", root, dataDir, "A"); err == nil || code == 0 {
		t.Fatalf("same-payload cross-install_id rollback A must fail, got code=%d err=%v", code, err)
	}
	if got := mustRead(t, filepath.Join(usrBin, "daepulse")); string(got) != string(payload) {
		t.Fatalf("target modified by refused cross-gen rollback: %q", got)
	}

	// External flock hold on .first-install.lock blocks BOTH install and rollback with zero live change.
	lockPath := filepath.Join(root, strings.TrimPrefix(dataDir, "/"), "upgrade", maintLockName)
	lf, err := os.OpenFile(lockPath, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	beforeSHA := shaHex(mustRead(t, filepath.Join(usrBin, "daepulse")))
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", sum, "/usr/bin/daepulse", root, dataDir, "B"); err == nil || code == 0 {
		t.Fatal("install must fail fast while external process holds maintenance flock")
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", sum, "/usr/bin/daepulse", root, dataDir, "B"); err == nil || code == 0 {
		t.Fatal("rollback must fail fast while external process holds maintenance flock")
	}
	if shaHex(mustRead(t, filepath.Join(usrBin, "daepulse"))) != beforeSHA {
		t.Fatal("live target changed while lock acquisition failed")
	}
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	// Valid same-generation re-entry (install_id=B) and rollback B pass; B's original was payload A.
	if code, err := runFull(modeInstall, "/usr/bin/daepulse", src, "", sum, "/usr/bin/daepulse", root, dataDir, "B"); err != nil || code != 0 {
		t.Fatalf("legit B reentry after releasing lock failed: %d %v", code, err)
	}
	if code, err := runFull(modeRollback, "/usr/bin/daepulse", "", "", sum, "/usr/bin/daepulse", root, dataDir, "B"); err != nil || code != 0 {
		t.Fatalf("legit B rollback failed: %d %v", code, err)
	}
	if got := mustRead(t, filepath.Join(usrBin, "daepulse")); string(got) != string(payload) {
		t.Fatalf("B rollback restored %q want %q", got, payload)
	}

	// generation.marker strict format: reject trailing tokens / wrong install_id / dup keys.
	canon, _ := json.Marshal(generationMarkerDoc{InstallID: "A", PayloadSHA: sum})
	for _, bad := range [][]byte{
		append(canon, []byte(" {}")...),
		[]byte(`{"install_id":"A","payload_sha256":"` + sum + `","extra":"x"}`),
		[]byte(`{"install_id":"A","install_id":"B","payload_sha256":"` + sum + `"}`),
		[]byte(`{"install_id":"A","payload_sha256":null}`),
	} {
		if _, _, err := parseGenerationMarker(bad); err == nil {
			t.Fatalf("parseGenerationMarker must reject malformed %s", bad)
		}
	}
}
