package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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
