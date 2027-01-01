package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// buildBOverAInterrupted returns rootA (with active pointer and B's backup copied
// from a template install on top of A), and helper to write pending=B + swap target.
func buildBOverAInterrupted(t *testing.T) (string, string, string, []byte, []byte, []byte) {
	t.Helper()
	tRootA := setupItem3Root(t)
	orig0 := []byte("0.3.1-orig-zero")
	os.WriteFile(filepath.Join(tRootA, "usr", "bin", "daepulse"), orig0, 0755)
	payloadA := []byte("installed-A-binary")
	srcA := writeItem3Src(t, tRootA, payloadA)
	idA := "genA-base-1"
	if code, err := runFull(modeInstall, targetPanel, srcA, "", shaHex(payloadA), targetPanel, tRootA, defaultDataDir, idA); err != nil || code != 0 {
		t.Fatalf("install A: code=%d err=%v", code, err)
	}

	// Template B install on top of payloadA to build B's backup archive.
	tRootB := setupItem3Root(t)
	os.WriteFile(filepath.Join(tRootB, "usr", "bin", "daepulse"), payloadA, 0755)
	srcBD := filepath.Join(tRootB, "srcb")
	os.Mkdir(srcBD, 0700)
	os.WriteFile(filepath.Join(srcBD, "payload"), []byte("installed-B-binary"), 0755)
	idB := "genB-pending-1"
	if code, err := runFull(modeInstall, targetPanel, filepath.Join(srcBD, "payload"), "", shaHex([]byte("installed-B-binary")), targetPanel, tRootB, defaultDataDir, idB); err != nil || code != 0 {
		t.Fatalf("template B install: code=%d err=%v", code, err)
	}
	if err := copyDirTree(filepath.Join(tRootB, "usr", "bin", backupsRootName, idB), filepath.Join(tRootA, "usr", "bin", backupsRootName, idB)); err != nil {
		t.Fatal(err)
	}
	return tRootA, idA, idB, orig0, payloadA, []byte("installed-B-binary")
}

func writePendingB(t *testing.T, tRoot, idB string, payloadB []byte) string {
	t.Helper()
	pendPath := filepath.Join(tRoot, "usr", "bin", backupsRootName, pendingGenName)
	pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: idB, PayloadSHA: shaHex(payloadB)})
	if err := os.WriteFile(pendPath, pendRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tRoot, "usr", "bin", "daepulse"), payloadB, 0755); err != nil {
		t.Fatal(err)
	}
	return pendPath
}

func TestCompensatePendingBOverRolledBackActiveA(t *testing.T) {
	tRootA, idA, idB, orig0, _, payloadB := buildBOverAInterrupted(t)
	// Roll A back to its original (active becomes {A, rolled_back}, target=orig0).
	if code, err := runFull(modeRollback, targetPanel, "", "", shaHex(orig0), targetPanel, tRootA, defaultDataDir, idA); err != nil || code != 0 {
		t.Fatalf("rollback A to rolled_back: code=%d err=%v", code, err)
	}
	actPath := filepath.Join(tRootA, "usr", "bin", backupsRootName, activeGenName)
	actBefore, _ := os.ReadFile(actPath)

	// Build B whose recorded pre-B original IS orig0 (B was layered on rolled-back A's original),
	// while current on-disk target simulates interrupted B partially written / not written.
	// Template B built over payloadA records __target__=shaHex(payloadA); rebuild B over orig0
	// to model B layered on rolled_back A where origTarget == orig0, then place target=orig0.
	// Here writePendingB swaps target to payloadB; for an in-flight B layered on rolled-back A,
	// expected origTarget for compensation is B's __target__. We rebuild B over orig0 first:
	tRootB := setupItem3Root(t)
	os.WriteFile(filepath.Join(tRootB, "usr", "bin", "daepulse"), orig0, 0755)
	os.MkdirAll(filepath.Join(tRootB, "srcb"), 0700)
	os.WriteFile(filepath.Join(tRootB, "srcb", "payload"), payloadB, 0755)
	if code, err := runFull(modeInstall, targetPanel, filepath.Join(tRootB, "srcb", "payload"), "", shaHex(payloadB), targetPanel, tRootB, defaultDataDir, idB); err != nil || code != 0 {
		t.Fatalf("template B over orig0: code=%d err=%v", code, err)
	}
	dstB := filepath.Join(tRootA, "usr", "bin", backupsRootName, idB)
	os.RemoveAll(dstB)
	if err := copyDirTree(filepath.Join(tRootB, "usr", "bin", backupsRootName, idB), dstB); err != nil {
		t.Fatal(err)
	}
	// pending=B intent written BEFORE B swapped the target (target still orig0 on disk).
	pendPath := filepath.Join(tRootA, "usr", "bin", backupsRootName, pendingGenName)
	pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: idB, PayloadSHA: shaHex(payloadB)})
	if err := os.WriteFile(pendPath, pendRaw, 0600); err != nil {
		t.Fatal(err)
	}

	code, err := runFull(modeRollback, targetPanel, "", "", shaHex(orig0), targetPanel, tRootA, defaultDataDir, idB)
	if err != nil || code != 0 {
		t.Fatalf("compensate pending B over rolled_back A must succeed: code=%d err=%v", code, err)
	}
	if _, serr := os.Stat(pendPath); !errors.Is(serr, syscall.ENOENT) {
		t.Fatalf("pending B must be cleared, serr=%v", serr)
	}
	actAfter, _ := os.ReadFile(actPath)
	if string(actAfter) != string(actBefore) {
		t.Fatalf("active=A (rolled_back) must remain unchanged: before=%s after=%s", actBefore, actAfter)
	}
	got, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", "daepulse"))
	if string(got) != string(orig0) {
		t.Fatalf("B's pre-B original (=rolled_back A orig0) must remain/restored on disk, got %q", got)
	}
	// Subsequent fresh install C not blocked.
	payloadC := []byte("install-C-payload")
	srcC := writeItem3Src(t, tRootA, payloadC)
	if code, err := runFull(modeInstall, targetPanel, srcC, "", shaHex(payloadC), targetPanel, tRootA, defaultDataDir, "genC-new-after-rb"); err != nil || code != 0 {
		t.Fatalf("fresh install C after compensation must succeed: code=%d err=%v", code, err)
	}
}

func TestCompensateBOverActiveARefusesMismatchedSHAOrAbsentOwnedTarget(t *testing.T) {
	t.Run("B origTarget sha != A installed payload sha", func(t *testing.T) {
		tRootA, _, idB, _, _, payloadB := buildBOverAInterrupted(t)
		// Corrupt B's backup manifest __target__ to something != payloadA (and drop archive consistency check
		// would catch tamper later — instead simulate a different valid original by putting another binary before B's template build).
		tRootB := setupItem3Root(t)
		otherOrig := []byte("unrelated-pre-B-binary")
		os.WriteFile(filepath.Join(tRootB, "usr", "bin", "daepulse"), otherOrig, 0755)
		os.MkdirAll(filepath.Join(tRootB, "srcb"), 0700)
		os.WriteFile(filepath.Join(tRootB, "srcb", "payload"), payloadB, 0755)
		if code, err := runFull(modeInstall, targetPanel, filepath.Join(tRootB, "srcb", "payload"), "", shaHex(payloadB), targetPanel, tRootB, defaultDataDir, idB); err != nil || code != 0 {
			t.Fatalf("template B over otherOrig: code=%d err=%v", code, err)
		}
		// Replace B's backup dir under A with this polluted-B backup (points to otherOrig sha).
		dstB := filepath.Join(tRootA, "usr", "bin", backupsRootName, idB)
		os.RemoveAll(dstB)
		if err := copyDirTree(filepath.Join(tRootB, "usr", "bin", backupsRootName, idB), dstB); err != nil {
			t.Fatal(err)
		}
		pendPath := writePendingB(t, tRootA, idB, payloadB)
		actBefore, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", backupsRootName, activeGenName))
		tBefore, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", "daepulse"))

		code, err := runFull(modeRollback, targetPanel, "", "", shaHex(otherOrig), targetPanel, tRootA, defaultDataDir, idB)
		if err == nil || code == 0 {
			t.Fatalf("mismatched B original sha vs A installed sha must be refused, got code=%d", code)
		}
		if _, serr := os.Stat(pendPath); serr != nil {
			t.Fatal("pending B must remain untouched on refusal")
		}
		actAfter, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", backupsRootName, activeGenName))
		tAfter, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", "daepulse"))
		if string(actAfter) != string(actBefore) || string(tAfter) != string(tBefore) {
			t.Fatal("active pointer and target binary must remain unchanged on refusal")
		}
	})

	t.Run("B __absent__ target belongs to installed A refused", func(t *testing.T) {
		tRootA, _, idB, _, payloadA, payloadB := buildBOverAInterrupted(t)
		// Rebuild B template starting from ABSENT target so B records __target__=__absent__,
		// then place on active A whose installed payload IS payloadA on disk.
		tRootB := setupItem3Root(t)
		os.Remove(filepath.Join(tRootB, "usr", "bin", "daepulse"))
		os.MkdirAll(filepath.Join(tRootB, "srcb"), 0700)
		os.WriteFile(filepath.Join(tRootB, "srcb", "payload"), payloadB, 0755)
		if code, err := runFull(modeInstall, targetPanel, filepath.Join(tRootB, "srcb", "payload"), "", shaHex(payloadB), targetPanel, tRootB, defaultDataDir, idB); err != nil || code != 0 {
			t.Fatalf("template absent B: code=%d err=%v", code, err)
		}
		dstB := filepath.Join(tRootA, "usr", "bin", backupsRootName, idB)
		os.RemoveAll(dstB)
		copyDirTree(filepath.Join(tRootB, "usr", "bin", backupsRootName, idB), dstB)
		pendPath := writePendingB(t, tRootA, idB, payloadB)
		tBefore, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", "daepulse"))

		code, err := runFull(modeRollback, targetPanel, "", "", targetAbsentMark, targetPanel, tRootA, defaultDataDir, idB)
		if err == nil || code == 0 {
			t.Fatalf("__absent__ target belonging to installed A must be refused, got code=%d", code)
		}
		if _, serr := os.Stat(pendPath); serr != nil {
			t.Fatal("pending B must remain on refusal")
		}
		tAfter, rerr := os.ReadFile(filepath.Join(tRootA, "usr", "bin", "daepulse"))
		if rerr != nil || string(tAfter) != string(payloadB) {
			t.Fatalf("target must NOT be deleted or rewritten on __absent__ refusal: rerr=%v content=%q", rerr, tAfter)
		}
		_ = tBefore
		_ = payloadA
	})
}

// TestCrossGenSHAChainDistinctOrigAShaAAndShaB covers three distinct SHA values
// (orig0 != payloadA != payloadB) for rolled_back A and active A pointer-tear cases.
func TestCrossGenSHAChainDistinctOrigAShaAAndShaB(t *testing.T) {
	setupOverOrig0 := func(t *testing.T) (string, string, string, []byte, []byte, []byte) {
		tRootA := setupItem3Root(t)
		orig0 := []byte("distinct-orig0-stock-binary")
		os.WriteFile(filepath.Join(tRootA, "usr", "bin", "daepulse"), orig0, 0755)
		payloadA := []byte("distinct-shaA-payload-A")
		srcA := writeItem3Src(t, tRootA, payloadA)
		if code, err := runFull(modeInstall, targetPanel, srcA, "", shaHex(payloadA), targetPanel, tRootA, defaultDataDir, "genA-distinct"); err != nil || code != 0 {
			t.Fatalf("install A: %v", err)
		}
		payloadB := []byte("distinct-shaB-payload-B")
		tRootB := setupItem3Root(t)
		// B layered over orig0 (post-rollback original) to record origTarget = sha(orig0).
		os.WriteFile(filepath.Join(tRootB, "usr", "bin", "daepulse"), orig0, 0755)
		os.MkdirAll(filepath.Join(tRootB, "srcb"), 0700)
		os.WriteFile(filepath.Join(tRootB, "srcb", "payload"), payloadB, 0755)
		idB := "genB-over-orig0"
		if code, err := runFull(modeInstall, targetPanel, filepath.Join(tRootB, "srcb", "payload"), "", shaHex(payloadB), targetPanel, tRootB, defaultDataDir, idB); err != nil || code != 0 {
			t.Fatalf("template B: %v", err)
		}
		copyDirTree(filepath.Join(tRootB, "usr", "bin", backupsRootName, idB), filepath.Join(tRootA, "usr", "bin", backupsRootName, idB))
		return tRootA, "genA-distinct", idB, orig0, payloadA, payloadB
	}

	t.Run("1 rolled_back A on-disk orig0 and B origTarget=orig0 succeeds", func(t *testing.T) {
		tRootA, idA, idB, orig0, _, payloadB := setupOverOrig0(t)
		if code, err := runFull(modeRollback, targetPanel, "", "", shaHex(orig0), targetPanel, tRootA, defaultDataDir, idA); err != nil || code != 0 {
			t.Fatalf("rollback A: %v", err)
		}
		// pending=B written, target still orig0 (or even B partially swapped -> restored to orig0).
		pendPath := writePendingB(t, tRootA, idB, payloadB)
		os.WriteFile(filepath.Join(tRootA, "usr", "bin", "daepulse"), orig0, 0755)
		code, err := runFull(modeRollback, targetPanel, "", "", shaHex(orig0), targetPanel, tRootA, defaultDataDir, idB)
		if err != nil || code != 0 {
			t.Fatalf("expected 3-way orig0 match to succeed: code=%d err=%v", code, err)
		}
		if _, serr := os.Stat(pendPath); !errors.Is(serr, syscall.ENOENT) {
			t.Fatal("pending B must be removed after valid compensation")
		}
	})

	t.Run("2 B origTarget=shaA != orig0 on rolled_back A refused scene untouched", func(t *testing.T) {
		tRootA, idA, idB, orig0, payloadA, payloadB := buildBOverAInterrupted(t)
		// Build B over payloadA (so B's recorded __target__ = shaA, not orig0).
		tRootB := setupItem3Root(t)
		os.WriteFile(filepath.Join(tRootB, "usr", "bin", "daepulse"), payloadA, 0755)
		os.MkdirAll(filepath.Join(tRootB, "srcb"), 0700)
		os.WriteFile(filepath.Join(tRootB, "srcb", "payload"), payloadB, 0755)
		runFull(modeInstall, targetPanel, filepath.Join(tRootB, "srcb", "payload"), "", shaHex(payloadB), targetPanel, tRootB, defaultDataDir, idB)
		dstB := filepath.Join(tRootA, "usr", "bin", backupsRootName, idB)
		os.RemoveAll(dstB)
		copyDirTree(filepath.Join(tRootB, "usr", "bin", backupsRootName, idB), dstB)

		if code, err := runFull(modeRollback, targetPanel, "", "", shaHex(orig0), targetPanel, tRootA, defaultDataDir, idA); err != nil || code != 0 {
			t.Fatalf("rollback A: %v", err)
		}
		pendPath := writePendingB(t, tRootA, idB, payloadB)
		// Put target back to orig0 so ONLY B's wrong origTarget=shaA fails the 3-way check.
		os.WriteFile(filepath.Join(tRootA, "usr", "bin", "daepulse"), orig0, 0755)
		actBefore, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", backupsRootName, activeGenName))
		code, err := runFull(modeRollback, targetPanel, "", "", shaHex(payloadA), targetPanel, tRootA, defaultDataDir, idB)
		if err == nil || code == 0 {
			t.Fatal("B recording shaA instead of rolled_back orig0 MUST be refused")
		}
		if _, serr := os.Stat(pendPath); serr != nil {
			t.Fatal("pending must remain on refusal")
		}
		actAfter, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", backupsRootName, activeGenName))
		tAfter, _ := os.ReadFile(filepath.Join(tRootA, "usr", "bin", "daepulse"))
		if string(actAfter) != string(actBefore) || string(tAfter) != string(orig0) {
			t.Fatal("scene must remain completely untouched on refusal")
		}
	})

	t.Run("3 active A active-generation payload_sha256 torn vs A manifest refused", func(t *testing.T) {
		tRootA, idA, idB, _, _, payloadB := buildBOverAInterrupted(t)
		pendPath := writePendingB(t, tRootA, idB, payloadB)
		actPath := filepath.Join(tRootA, "usr", "bin", backupsRootName, activeGenName)
		// Rewrite active-generation.json with a DIFFERENT valid hex64 payload_sha256 != A's __installed_sha__.
		wrongSHA := shaHex([]byte("unrelated-pointer-payload-sha"))
		doc := generationPointerDoc{InstallID: idA, PayloadSHA: wrongSHA, State: stateActive}
		raw, _ := json.Marshal(doc)
		os.WriteFile(actPath, raw, 0600)
		code, err := runFull(modeRollback, targetPanel, "", "", shaHex([]byte("installed-A-binary")), targetPanel, tRootA, defaultDataDir, idB)
		if err == nil || code == 0 {
			t.Fatal("torn active-generation payload_sha256 != A __installed_sha__ must refuse compensation")
		}
		if _, serr := os.Stat(pendPath); serr != nil {
			t.Fatal("pending must remain untouched on torn pointer refusal")
		}
	})
}
