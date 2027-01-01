package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeStateJSON(t *testing.T, root, content string) string {
	t.Helper()
	p := filepath.Join(root, "etc", "daepulse", "state.json")
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return shaHex([]byte(content))
}

// TestE1PowerLossCompensationSameInstallID: partial target swap + mutated
// private state + same-install_id pending-generation.json (and no active
// pointer yet, as in power loss mid-install) -> rollback performs E.1
// compensation, restores original target and private state, removes pending
// and records rolled_back active state.
func TestE1PowerLossCompensationSameInstallID(t *testing.T) {
	instID := "e1-crash-1"
	payload := []byte("E1_NEW_PAYLOAD")
	sum := shaHex(payload)
	tRoot := t.TempDir()
	_ = os.Chmod(tRoot, 0700)
	srcDir := filepath.Join(tRoot, "srcdir")
	_ = os.Mkdir(srcDir, 0700)
	src := filepath.Join(srcDir, "payload")
	_ = os.WriteFile(src, payload, 0755)

	// Establish original target + original private state.
	usrBin := filepath.Join(tRoot, "usr", "bin")
	_ = os.MkdirAll(usrBin, 0755)
	orig := []byte("ORIGINAL_PANEL_0_3_1")
	origSHA := shaHex(orig)
	_ = os.WriteFile(filepath.Join(usrBin, "daepulse"), orig, 0755)
	writeStateJSON(t, tRoot, `{"orig":"yes"}`)

	// Run real install once to create complete backups/original.json/state backup.
	if code, err := runFull(modeInstall, targetPanel, src, "", sum, targetPanel, tRoot, defaultDataDir, instID); err != nil || code != 0 {
		t.Fatalf("initial install failed: %d %v", code, err)
	}

	// Simulate power-loss mid-install on a SECOND cycle of same install_id:
	// target already swapped to new payload, private state partially mutated,
	// pending-generation.json left on disk, active-generation.json absent.
	broot := filepath.Join(usrBin, backupsRootName)
	pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: instID, PayloadSHA: sum})
	pendPath := filepath.Join(broot, pendingGenName)
	if err := os.WriteFile(pendPath, pendRaw, 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(broot, activeGenName))
	_ = os.WriteFile(filepath.Join(usrBin, "daepulse"), payload, 0755)
	writeStateJSON(t, tRoot, `{"partial":"mutated"}`)

	if code, err := runFull(modeRollback, targetPanel, "", "", origSHA, targetPanel, tRoot, defaultDataDir, instID); err != nil || code != 0 {
		t.Fatalf("E.1 compensation rollback failed: %d %v", code, err)
	}
	if got := string(mustRead(t, filepath.Join(usrBin, "daepulse"))); got != string(orig) {
		t.Fatalf("target not compensated to original: %q", got)
	}
	if got := string(mustRead(t, filepath.Join(tRoot, "etc", "daepulse", "state.json"))); got != `{"orig":"yes"}` {
		t.Fatalf("private state not restored by E.1 compensation: %s", got)
	}
	if _, err := os.Stat(pendPath); !os.IsNotExist(err) {
		t.Fatalf("pending-generation.json still present after E.1 compensation: %v", err)
	}
	act, ok, aerr := func() (generationPointerDoc, bool, error) {
		f, err := os.Open(broot)
		if err != nil {
			return generationPointerDoc{}, false, err
		}
		defer f.Close()
		return readActiveGeneration(f)
	}()
	if aerr != nil || !ok || act.State != stateRolledBack || act.InstallID != instID {
		t.Fatalf("active-generation.json not marked rolled_back: %+v ok=%v err=%v", act, ok, aerr)
	}
}

// TestE1AbsentOriginalPendingFailClosedOnTamper: __absent__ original with same
// install_id pending refuses deletion when current target sha != __installed_sha__
// (or __installed_sha__ missing/non-hex64), leaving target untouched.
func TestE1AbsentOriginalPendingFailClosedOnTamper(t *testing.T) {
	instID := "e1-abs-1"
	payload := []byte("ABS_NEW_PAYLOAD")
	sum := shaHex(payload)
	tRoot := t.TempDir()
	_ = os.Chmod(tRoot, 0700)
	src := filepath.Join(tRoot, "p")
	_ = os.WriteFile(src, payload, 0755)
	usrBin := filepath.Join(tRoot, "usr", "bin")
	_ = os.MkdirAll(usrBin, 0755)
	targetAbs := filepath.Join(usrBin, "daepulse")

	if code, err := runFull(modeInstall, targetPanel, src, "", sum, targetPanel, tRoot, defaultDataDir, instID); err != nil || code != 0 {
		t.Fatalf("fresh-absent install failed: %d %v", code, err)
	}
	// Put back a DIFFERENT payload (external modification / cross-gen) and leave pending.
	tampered := []byte("THIRD_PARTY_BINARY")
	_ = os.WriteFile(targetAbs, tampered, 0755)
	broot := filepath.Join(usrBin, backupsRootName)
	pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: instID, PayloadSHA: sum})
	pendPath := filepath.Join(broot, pendingGenName)
	_ = os.WriteFile(pendPath, pendRaw, 0600)
	_ = os.Remove(filepath.Join(broot, activeGenName))

	if code, err := runFull(modeRollback, targetPanel, "", "", targetAbsentMark, targetPanel, tRoot, defaultDataDir, instID); err == nil || code == 0 {
		t.Fatal("must refuse deleting target whose sha != __installed_sha__")
	}
	if string(mustRead(t, targetAbs)) != string(tampered) {
		t.Fatal("refused rollback must leave tampered target untouched")
	}
	_ = os.Remove(pendPath)

	// Also: missing __installed_sha__ in original.json must fail closed.
	origMap, ok, _ := readOrigMapForTest(bdirPathFor(usrBin, instID))
	if !ok {
		t.Fatal("read original.json")
	}
	delete(origMap, "__installed_sha__")
	rawOm, _ := json.Marshal(origMap)
	_ = os.WriteFile(filepath.Join(bdirPathFor(usrBin, instID), "original.json"), rawOm, 0600)
	_ = os.WriteFile(targetAbs, payload, 0755)
	_ = os.WriteFile(pendPath, pendRaw, 0600)
	if code, err := runFull(modeRollback, targetPanel, "", "", targetAbsentMark, targetPanel, tRoot, defaultDataDir, instID); err == nil || code == 0 {
		t.Fatal("must refuse removal when original.json lacks __installed_sha__")
	}
}

func bdirPathFor(usrBin, id string) string { return filepath.Join(usrBin, backupsRootName, id) }

func readOrigMapForTest(bdir string) (map[string]string, bool, error) {
	raw, err := os.ReadFile(filepath.Join(bdir, "original.json"))
	if err != nil {
		return nil, false, err
	}
	m := map[string]string{}
	err = json.Unmarshal(raw, &m)
	return m, err == nil, nil
}

func TestInstallRefusesOverwriteExistingPending(t *testing.T) {
	root, _, _, _, _, _ := setupSimpleGen(t, "gen-existing")
	// Simulate pre-existing pending-generation.json from an interrupted other
	// generation with sentinel bytes (also test unparseable/foreign bytes).
	pendPath := filepath.Join(root, "usr", "bin", backupsRootName, pendingGenName)
	sentinel := []byte(`{"install_id":"gen-other","payload_sha256":"` + strings.Repeat("c", 64) + `"}`)
	if err := os.WriteFile(pendPath, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	payload := []byte("FRESH_OVERWRITE_TRY")
	src := filepath.Join(t.TempDir(), "newp")
	_ = os.WriteFile(src, payload, 0755)
	sum := shaHex(payload)
	code, err := runFull(modeInstall, targetPanel, src, "", sum, targetPanel, root, defaultDataDir, "gen-new")
	if err == nil || code == 0 {
		t.Fatalf("fresh install must refuse overwrite of existing pending-generation.json, got code=%d err=%v", code, err)
	}
	if got := string(mustRead(t, pendPath)); got != string(sentinel) {
		t.Fatalf("pending-generation.json bytes changed: got %q want %q", got, string(sentinel))
	}
}

func TestRepeatRollbackDoesNotOverwriteNewPrivateState(t *testing.T) {
	root, dataDir, _, _, sum, origSHA := setupSimpleGen(t, "gen-repeat")
	_ = sum
	_ = dataDir
	statePath := filepath.Join(root, "etc", "daepulse", "state.json")
	writeStateJSON(t, root, `{"v":"after-first-rollback"}`)
	_ = statePath

	// First rollback restores original backup private state + target.
	if code, err := runFull(modeRollback, targetPanel, "", "", origSHA, targetPanel, root, defaultDataDir, "gen-repeat"); err != nil || code != 0 {
		t.Fatalf("first rollback failed: %d %v", code, err)
	}
	// Now simulate panel running AFTER rollback: new state + new quality/runs file.
	writeStateJSON(t, root, `{"v":"new-live-state-after-rollback"}`)
	runsDir := filepath.Join(root, "etc", "daepulse", "quality", "runs")
	if err := os.MkdirAll(runsDir, 0700); err != nil {
		t.Fatal(err)
	}
	newRun := filepath.Join(runsDir, "run-2027.json")
	_ = os.WriteFile(newRun, []byte(`{"score":99}`), 0600)

	if code, err := runFull(modeRollback, targetPanel, "", "", origSHA, targetPanel, root, defaultDataDir, "gen-repeat"); err != nil || code != 0 {
		t.Fatalf("repeat rollback must succeed read-only: %d %v", code, err)
	}
	if got := string(mustRead(t, statePath)); got != `{"v":"new-live-state-after-rollback"}` {
		t.Fatalf("repeat rollback overwrote new private state.json: %s", got)
	}
	if got := string(mustRead(t, newRun)); got != `{"score":99}` {
		t.Fatalf("repeat rollback touched new quality/runs file: %s", got)
	}
}

func TestGenerationMarkerRejectsOuterWhitespace(t *testing.T) {
	sum := strings.Repeat("a", 64)
	canon, _ := json.Marshal(generationMarkerDoc{InstallID: "A", PayloadSHA: sum})
	if _, _, err := parseGenerationMarker(canon); err != nil {
		t.Fatalf("canonical marker must parse: %v", err)
	}
	for _, bad := range [][]byte{
		append(append([]byte{}, canon...), '\n'),
		append([]byte(" "), canon...),
		append(append([]byte{}, canon...), ' '),
	} {
		if _, _, err := parseGenerationMarker(bad); err == nil {
			t.Fatalf("marker with surrounding whitespace must be rejected: %q", bad)
		}
	}
}
