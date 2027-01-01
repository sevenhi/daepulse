package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestRollbackPendingBOverActiveARecoverUnblocksInstallC verifies the P1
// deadlock scenario:
//   - install A succeeds (active-generation.json -> {A, active});
//   - install B starts (writes pending=B), target partially/replaced by B payload,
//     then power loss before active is updated (active still A, pending=B);
//   - rollback --install-id B performs E.1 compensation: restores the pre-B
//     on-disk original (which IS A's installed binary sha, equal to B's
//     original.json __target__ and current pre-rollback sha matches B's
//     __installed_sha__), clears pending=B, and PRESERVES active=A untouched;
//   - afterwards a fresh normal install C proceeds without being blocked.
func TestRollbackPendingBOverActiveARecoverUnblocksInstallC(t *testing.T) {
	tRoot := setupItem3Root(t)
	origA := []byte("0.3.1-original-before-A")
	_ = os.WriteFile(filepath.Join(tRoot, "usr", "bin", "daepulse"), origA, 0755)

	// Install A succeeds.
	payloadA := []byte("installed-A-binary")
	srcA := writeItem3Src(t, tRoot, payloadA)
	idA := "genA-installed-1"
	if code, err := runFull(modeInstall, targetPanel, srcA, "", shaHex(payloadA), targetPanel, tRoot, defaultDataDir, idA); err != nil || code != 0 {
		t.Fatalf("install A: code=%d err=%v", code, err)
	}

	// Build B's exact generation backup layout from an identical pre-B target
	// (payloadA == A's installed binary), then place B's backup under tRoot,
	// leaving pending=B on disk and target partially/fully replaced by payloadB
	// while active remains A.
	payloadB := []byte("installed-B-payload")
	tRootB := setupItem3Root(t)
	_ = os.WriteFile(filepath.Join(tRootB, "usr", "bin", "daepulse"), payloadA, 0755)
	srcB2Dir := filepath.Join(tRootB, "srcdir-b")
	_ = os.Mkdir(srcB2Dir, 0700)
	_ = os.WriteFile(filepath.Join(srcB2Dir, "payload"), payloadB, 0755)
	idB := "genB-interrupted"
	if code, err := runFull(modeInstall, targetPanel, filepath.Join(srcB2Dir, "payload"), "", shaHex(payloadB), targetPanel, tRootB, defaultDataDir, idB); err != nil || code != 0 {
		t.Fatalf("template install B: code=%d err=%v", code, err)
	}
	// Copy B's backups/<idB> into tRoot and remove B's active pointer (B never got
	// to write active), leaving active=A and pending=B on target already swapped
	// to payloadB (partial replacement also works — here fully swapped B).
	bBackupsDst := filepath.Join(tRoot, "usr", "bin", backupsRootName, idB)
	if err := copyDirTree(filepath.Join(tRootB, "usr", "bin", backupsRootName, idB), bBackupsDst); err != nil {
		t.Fatal(err)
	}
	// Simulate power cut after pending write + target replace: pending=B,
	// active still A, target on disk = payloadB (B's __installed_sha__).
	pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: idB, PayloadSHA: shaHex(payloadB)})
	pendPath := filepath.Join(tRoot, "usr", "bin", backupsRootName, pendingGenName)
	if err := os.WriteFile(pendPath, pendRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tRoot, "usr", "bin", "daepulse"), payloadB, 0755); err != nil {
		t.Fatal(err)
	}
	actBefore, _ := os.ReadFile(filepath.Join(tRoot, "usr", "bin", backupsRootName, activeGenName))

	// Rollback --install-id B: expectedSHA = B's original __target__ (= payloadA sha).
	code, err := runFull(modeRollback, targetPanel, "", "", shaHex(payloadA), targetPanel, tRoot, defaultDataDir, idB)
	if err != nil || code != 0 {
		t.Fatalf("rollback B over active A must succeed: code=%d err=%v", code, err)
	}
	if _, serr := os.Stat(pendPath); !errors.Is(serr, syscall.ENOENT) {
		t.Fatalf("pending=B must be removed, serr=%v", serr)
	}
	actAfter, _ := os.ReadFile(filepath.Join(tRoot, "usr", "bin", backupsRootName, activeGenName))
	if string(actAfter) != string(actBefore) {
		t.Fatalf("active=A must remain unchanged: before=%s after=%s", actBefore, actAfter)
	}
	gotTarget, _ := os.ReadFile(filepath.Join(tRoot, "usr", "bin", "daepulse"))
	if string(gotTarget) != string(payloadA) {
		t.Fatalf("on-disk target must be restored to A's installed sha (pre-B original), got %q", gotTarget)
	}

	// Subsequent fresh normal install C must proceed without pending blockage.
	payloadC := []byte("installed-C-binary")
	srcC := writeItem3Src(t, tRoot, payloadC)
	idC := "genC-new-install"
	if code, err := runFull(modeInstall, targetPanel, srcC, "", shaHex(payloadC), targetPanel, tRoot, defaultDataDir, idC); err != nil || code != 0 {
		t.Fatalf("install C after B compensation must succeed: code=%d err=%v", code, err)
	}
}

func copyDirTree(src, dst string) error {
	if err := os.MkdirAll(dst, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		if e.IsDir() {
			if err := copyDirTree(sp, dp); err != nil {
				return err
			}
			continue
		}
		b, err := os.ReadFile(sp)
		if err != nil {
			return err
		}
		st, _ := os.Stat(sp)
		if err := os.WriteFile(dp, b, st.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}
