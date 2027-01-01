//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeArmedRecord(t *testing.T, vaultDir, job, nonce string, ph phase) {
	t.Helper()
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatalf("makeTestVaultAt: %v", err)
	}
	defer v.close()
	r := validManualRecord()
	r.Phase = ph
	r.Job = job
	r.Nonce = nonce
	if err := v.save(r); err != nil {
		t.Fatalf("save record: %v", err)
	}
}

// TestBootRecoverStepPinnedNonceMismatch verifies that after snapshotting
// (job1, nonce1), external generation advance causes the next step to return
// ErrInFlightMismatch and leave the new generation untouched.
func TestBootRecoverStepPinnedNonceMismatch(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(vaultDir), 0700)
	job1 := strings.Repeat("a", 32)
	nonce1 := strings.Repeat("1", 32)
	writeArmedRecord(t, vaultDir, job1, nonce1, armed)

	c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
	v, lf, err := c.openVaultLocked(syscall.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	snap, lerr := v.load()
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	lf.Close()
	v.close()
	if lerr != nil || snap.Nonce != nonce1 {
		t.Fatalf("initial snapshot: nonce=%s err=%v", snap.Nonce, lerr)
	}

	job2 := strings.Repeat("b", 32)
	nonce2 := strings.Repeat("2", 32)
	writeArmedRecord(t, vaultDir, job2, nonce2, armed)

	m := c.newMachine(nil, newProdRecoverEnv(ProductionPaths{VaultDir: vaultDir}))
	var lastErr error
	done, _, serr := c.stepRecoverOnce(m, job1, snap.Nonce, prodSelfExecutor(), &lastErr)
	if !done || !errors.Is(serr, ErrInFlightMismatch) {
		t.Fatalf("expected (true, ErrInFlightMismatch) after generation change, got done=%v err=%v", done, serr)
	}
	st, serr := c.SnapshotRO()
	if serr != nil || st.Job != job2 || st.Nonce != nonce2 || st.Phase != string(armed) {
		t.Fatalf("new generation must remain untouched: %+v %v", st, serr)
	}
}

// TestBootRecoverNoArgFullLoopGenerationSwapRefused runs full argument-less
// boot-recover and swaps generation after step 0 (step 0 defers via recovery on
// unreachable processes), asserting loop returns ErrInFlightMismatch on step 1.
func TestBootRecoverNoArgFullLoopGenerationSwapRefused(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(vaultDir), 0700)
	job1 := strings.Repeat("c", 32)
	nonce1 := strings.Repeat("3", 32)
	writeArmedRecord(t, vaultDir, job1, nonce1, preparing)

	job2 := strings.Repeat("d", 32)
	nonce2 := strings.Repeat("4", 32)
	prodRecoverStepHook = func(iter int) {
		if iter == 1 {
			writeArmedRecord(t, vaultDir, job2, nonce2, armed)
		}
	}
	defer func() { prodRecoverStepHook = nil }()

	c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
	_, _, err := c.RecoverInFlight(context.Background(), "", "", 2*time.Second)
	if !errors.Is(err, ErrInFlightMismatch) {
		t.Fatalf("no-arg boot-recover across generation change must fail ErrInFlightMismatch, got %v", err)
	}
	st, serr := c.SnapshotRO()
	if serr != nil || st.Job != job2 || st.Nonce != nonce2 {
		t.Fatalf("generation 2 must not be recovered/advanced: %+v %v", st, serr)
	}
}

// TestVaultLockMissingOrReplacedFailClosed verifies missing lock file (ENOENT),
// nlink!=1 and replaced lock inode (load lockID mismatch) all fail closed.
func TestVaultLockMissingOrReplacedFailClosed(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(vaultDir), 0700)
	writeArmedRecord(t, vaultDir, strings.Repeat("e", 32), strings.Repeat("5", 32), armed)
	c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})

	// 1. Missing lock file: ENOENT must propagate as error, never success.
	if err := os.Remove(filepath.Join(vaultDir, lockName)); err != nil {
		t.Fatal(err)
	}
	if _, _, herr := c.HasInFlightMatching("", "", ""); herr == nil {
		t.Fatal("missing vault lock must fail HasInFlightMatching")
	}
	if _, serr := c.SnapshotRO(); serr == nil {
		t.Fatal("missing vault lock must fail SnapshotRO")
	}
	m := c.newMachine(nil, nil)
	var le error
	if _, _, serr := c.stepRecoverOnce(m, "", "", prodSelfExecutor(), &le); serr == nil {
		t.Fatal("missing vault lock must fail stepRecoverOnce")
	}

	// 2. nlink != 1 (hard link on lock file): fail closed.
	writeArmedRecord(t, vaultDir, strings.Repeat("f", 32), strings.Repeat("6", 32), armed)
	if err := os.Link(filepath.Join(vaultDir, lockName), filepath.Join(vaultDir, "lock.hard")); err != nil {
		t.Fatal(err)
	}
	if _, _, herr := c.HasInFlightMatching("", "", ""); herr == nil {
		t.Fatal("nlink=2 vault lock must fail HasInFlightMatching")
	}
	if _, _, serr := c.stepRecoverOnce(m, "", "", prodSelfExecutor(), &le); serr == nil {
		t.Fatal("nlink=2 vault lock must fail stepRecoverOnce")
	}

	// 3. Lock inode replaced after open (unlinked pinned inode): load rejects.
	_ = os.Remove(filepath.Join(vaultDir, "lock.hard"))
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	newLock := filepath.Join(vaultDir, "newlock")
	if err := os.WriteFile(newLock, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newLock, filepath.Join(vaultDir, lockName)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.load(); err == nil {
		t.Fatal("replaced vault lock inode must fail v.load")
	}
}
