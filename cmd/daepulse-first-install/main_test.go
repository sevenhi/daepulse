package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

	// Seed private state including quality/watch.json AND operations.json.
	dataDir := "/etc/daepulse"
	watchRel := filepath.Join(dataDir, "quality", "watch.json")
	watchPath := filepath.Join(root, watchRel)
	if err := os.MkdirAll(filepath.Dir(watchPath), 0700); err != nil {
		t.Fatal(err)
	}
	origWatch := []byte(`["00:00-01:00"]`)
	if err := os.WriteFile(watchPath, origWatch, 0600); err != nil {
		t.Fatal(err)
	}
	opsDirPath := filepath.Join(root, dataDir, "upgrade")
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

	// Forbidden targets: arbitrary path, deleted wrapper, or operations.json.
	for _, bad := range []string{"/tmp/evil", "/usr/bin/other", "/usr/libexec/daepulse-upgrader-wrapper", "/etc/daepulse/upgrade/operations.json"} {
		if code, err := run(modeInstall, bad, src, "", newSHA, bad, root); err == nil || code == 0 {
			t.Fatalf("non-allowlisted target %s must be rejected", bad)
		}
	}
	// Without --confirm-target install must refuse and leave target unchanged.
	if code, err := run(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "", root); err == nil || code == 0 {
		t.Fatal("install without confirm-target must refuse")
	}
	// Inspect is read-only.
	if code, err := run(modeInspect, "/usr/bin/daepulse", "", "", "", "", root); err != nil || code != 0 {
		t.Fatalf("inspect failed: %d %v", code, err)
	}
	// verify with wrong sha refuses.
	if code, err := run(modeVerify, "/usr/bin/daepulse", "", "", newSHA, "", root); err == nil || code == 0 {
		t.Fatal("verify must refuse mismatched sha")
	}

	// Install with explicit confirmation.
	if code, err := run(modeInstall, "/usr/bin/daepulse", src, "", newSHA, "/usr/bin/daepulse", root); err != nil || code != 0 {
		t.Fatalf("install failed: %d %v", code, err)
	}
	got, _ := os.ReadFile(filepath.Join(usrBin, "daepulse"))
	if string(got) != string(newBin) {
		t.Fatalf("installed content mismatch: %q", got)
	}
	fi, _ := os.Stat(filepath.Join(usrBin, "daepulse"))
	if fi.Mode().Perm() != 0755 {
		t.Fatalf("installed mode must be exact 0755, got %o", fi.Mode().Perm())
	}
	// Existing operations.json untouched by install high-water check.
	afterInstallOps, _ := os.ReadFile(opsPath)
	if string(afterInstallOps) != string(origOps) {
		t.Fatalf("install must not overwrite existing operations.json: %s", afterInstallOps)
	}
	// Simulate first install without pre-existing operations.json creates seq=1.
	if err := os.Remove(opsPath); err != nil {
		t.Fatal(err)
	}
	if err := ensureFirstInstallOpsHighWater(filepath.Join(root, dataDir), uint32(os.Geteuid())); err != nil {
		t.Fatal(err)
	}
	initOps, _ := os.ReadFile(opsPath)
	var doc struct {
		Seq uint64 `json:"seq"`
	}
	if json.Unmarshal(initOps, &doc) != nil || doc.Seq != 1 {
		t.Fatalf("initialized operations.json must have seq=1, got %s", initOps)
	}
	// Restore high-seq operations.json for rollback exclusion assertion.
	if err := os.WriteFile(opsPath, origOps, 0600); err != nil {
		t.Fatal(err)
	}

	// Mutate private state after backup (simulate changed watch.json post-install).
	mutatedWatch := []byte(`["22:00-23:00"]`)
	if err := os.WriteFile(watchPath, mutatedWatch, 0600); err != nil {
		t.Fatal(err)
	}

	// Rollback directly from local backup (never touches daepulse-upgrader).
	if code, err := run(modeRollback, "/usr/bin/daepulse", "", "", oldSHA, "/usr/bin/daepulse", root); err != nil || code != 0 {
		t.Fatalf("rollback failed: %d %v", code, err)
	}
	got, _ = os.ReadFile(filepath.Join(usrBin, "daepulse"))
	if string(got) != string(orig) {
		t.Fatalf("rolled back content mismatch: %q", got)
	}
	// quality/watch.json restored from backup.
	gotWatch, _ := os.ReadFile(watchPath)
	if string(gotWatch) != string(origWatch) {
		t.Fatalf("rollback must restore quality/watch.json, got %s", gotWatch)
	}
	wfi, _ := os.Stat(watchPath)
	if wfi.Mode().Perm() != 0600 {
		t.Fatalf("restored watch.json must be 0600, got %o", wfi.Mode().Perm())
	}
	// operations.json NEVER rolled back (remains seq=7 exact original bytes).
	afterOps, _ := os.ReadFile(opsPath)
	if string(afterOps) != string(origOps) {
		t.Fatalf("operations.json must NEVER regress on rollback: got %s want %s", afterOps, origOps)
	}

	// Reopen verification helper rejects wrong perm.
	_ = os.Chmod(filepath.Join(usrBin, "daepulse"), 0750)
	if _, _, _, err := reopenVerify(filepath.Join(usrBin, "daepulse"), permELF); err == nil {
		t.Fatal("reopenVerify must reject 0750 when 0755 required")
	}
}

func TestOpsWrapperVerifiesBeforeExec(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	wrapper := filepath.Join(repoRoot, "ops", "mt6000-first-install")
	raw, err := os.ReadFile(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	iVerify := strings.Index(s, "verify")
	iExec := strings.LastIndex(s, `exec "$BIN"`)
	if iVerify < 0 || iExec < 0 || iVerify > iExec {
		t.Fatal("wrapper must verify before exec")
	}
	if !strings.Contains(s, `"$HERE"/*`) {
		t.Fatal("wrapper must refuse verifier inside untrusted material dir")
	}

	// Real execution: fake trusted verifier outside HERE + 4-file manifest.
	tmp := t.TempDir()
	mat := filepath.Join(tmp, "mat")
	tools := filepath.Join(tmp, "tools")
	os.MkdirAll(mat, 0755)
	os.MkdirAll(tools, 0755)
	wCopy := filepath.Join(mat, "mt6000-first-install")
	if err := os.WriteFile(wCopy, raw, 0755); err != nil {
		t.Fatal(err)
	}
	helperMarker := filepath.Join(tmp, "exec_ran")
	helperBody := []byte("#!/bin/sh\necho ran >> '" + helperMarker + "'\n")
	os.WriteFile(filepath.Join(mat, "daepulse-upgrader-linux-arm64"), []byte("UPG"), 0755)
	os.WriteFile(filepath.Join(mat, "daepulse-upgrader.init"), []byte("INIT"), 0755)
	os.WriteFile(filepath.Join(mat, "daepulse-first-install-linux-arm64"), helperBody, 0755)
	manifestPath := filepath.Join(mat, "mt6000-material.sha256")
	writeManifest := func() {
		var lines []string
		for _, n := range []string{"daepulse-upgrader-linux-arm64", "daepulse-upgrader.init", "daepulse-first-install-linux-arm64", "mt6000-first-install"} {
			b, _ := os.ReadFile(filepath.Join(mat, n))
			lines = append(lines, shaHex(b)+"  "+n)
		}
		os.WriteFile(manifestPath, []byte(strings.Join(lines, "\n")+"\n"), 0644)
	}
	writeManifest()
	os.WriteFile(manifestPath+".sig", []byte("sig"), 0644)
	os.WriteFile(filepath.Join(tmp, "pub.pem"), []byte("pub"), 0644)

	verifier := filepath.Join(tools, "openssl-verify")
	os.WriteFile(verifier, []byte("#!/bin/sh\nif [ -n \"$FAKE_VERIFIER_FAIL\" ]; then exit 1; fi\nexit 0\n"), 0755)

	env := append(os.Environ(),
		"DAEPULSE_TRUSTED_VERIFIER="+verifier,
		"DAEPULSE_MATERIAL_PUBKEY="+filepath.Join(tmp, "pub.pem"),
		"DAEPULSE_FIRST_INSTALL_BIN="+filepath.Join(mat, "daepulse-first-install-linux-arm64"),
	)
	// 1. Verifier rejects -> helper NEVER executed.
	c1 := exec.Command(wCopy)
	c1.Env = append(env, "FAKE_VERIFIER_FAIL=1")
	if err := c1.Run(); err == nil {
		t.Fatal("wrapper must fail when verifier rejects")
	}
	if _, err := os.Stat(helperMarker); err == nil {
		t.Fatal("helper executed despite failed verification")
	}
	// 2. Verifier OK but tampered binary digest -> reject.
	os.WriteFile(filepath.Join(mat, "daepulse-first-install-linux-arm64"), []byte("tampered"), 0755)
	c2 := exec.Command(wCopy)
	c2.Env = env
	if err := c2.Run(); err == nil {
		t.Fatal("wrapper must reject tampered material sha256")
	}
	if _, err := os.Stat(helperMarker); err == nil {
		t.Fatal("helper executed on tampered digest")
	}
	// 3. Verifier OK + matching 4-file manifest -> exec verified helper.
	writeManifest()
	os.WriteFile(filepath.Join(mat, "daepulse-first-install-linux-arm64"), helperBody, 0755)
	writeManifest()
	c3 := exec.Command(wCopy)
	c3.Env = env
	if out, err := c3.CombinedOutput(); err != nil {
		t.Fatalf("verified exec failed: %v %s", err, out)
	}
	if _, err := os.Stat(helperMarker); err != nil {
		t.Fatal("verified helper must be executed")
	}
}
