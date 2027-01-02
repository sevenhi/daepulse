//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func g2EnsureUpgraderProbeTarget(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		return
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("test-upgrader-probe-target\n"), 0755); err != nil {
		t.Fatal(err)
	}
}

func g2SeedManualVault(t *testing.T) (*g2AdmissionSetup, record) {
	t.Helper()
	w := newG2AdmissionWorld(t)
	setup := w.setup(t, "0.4.0")
	g2EnsureUpgraderProbeTarget(t, setup.paths.Upgrader)
	v, err := makeTestVaultAt(t, setup.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	rec := validManualRecord()
	rec.Worker = executor{Proc: process{Boot: readBootID(), PID: 99999999, Ticks: 1}, UUID: randomID()}
	rec.Old = setup.current.mats.PanelProof
	rec.Next = w.versions["0.4.1"].mats.PanelProof
	id, err := v.create("panel", setup.current.mats.PanelBytes, 0555)
	if err != nil {
		v.close()
		t.Fatal(err)
	}
	rec.Original = id
	if err := v.save(rec); err != nil {
		v.close()
		t.Fatal(err)
	}
	if _, err := v.create("failed-"+rec.Nonce, []byte(manual), 0600); err != nil {
		v.close()
		t.Fatal(err)
	}
	v.close()
	return setup, rec
}

func g2SeedCleanIdlePersisted(t *testing.T) (*g2AdmissionSetup, record) {
	t.Helper()
	w := newG2AdmissionWorld(t)
	setup := w.setup(t, "0.4.0")
	g2EnsureUpgraderProbeTarget(t, setup.paths.Upgrader)
	setup.prepareVault(t, []g2Version{w.versions["0.4.0"]}, "", nil)
	rec := record{Phase: idle, Job: g2Job('c'), Nonce: strings.Repeat("d", 32)}
	return setup, rec
}

func g2SeedRecoveredVault(t *testing.T) (*g2AdmissionSetup, record) {
	t.Helper()
	w := newG2AdmissionWorld(t)
	setup := w.setup(t, "0.4.0")
	g2EnsureUpgraderProbeTarget(t, setup.paths.Upgrader)
	v, err := makeTestVaultAt(t, setup.vaultDir)
	if err != nil {
		t.Fatalf("open recovered vault: %v", err)
	}
	rec := validManualRecord()
	rec.Phase = recovered
	rec.Worker = executor{}
	rec.Old = setup.current.mats.PanelProof
	rec.Next = w.versions["0.4.1"].mats.PanelProof
	// A real finish(recovered) cleanup leaves the historical Stage inode in the
	// terminal record after removing new-<job>; only actual file residue blocks.
	rec.Stage = fileID{Dev: 1, Ino: 2}
	id, err := v.create("panel", setup.current.mats.PanelBytes, 0555)
	if err != nil {
		v.close()
		t.Fatalf("create recovered panel: %v", err)
	}
	rec.Original = id
	if err := v.saveWithClock(rec, time.Now); err != nil {
		v.close()
		t.Fatalf("save recovered state: %v", err)
	}
	v.close()
	return setup, rec
}

func g2CheckRecoveredRetained(t *testing.T, vaultDir string, s record) {
	t.Helper()
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	got, err := v.load()
	if err != nil || got.Phase != recovered || got.Job != s.Job || got.Nonce != s.Nonce {
		t.Fatalf("recovered terminal lock must be retained: got=%+v err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "manual-clear-audit.json")); !os.IsNotExist(err) {
		t.Fatalf("failed clear wrote audit: %v", err)
	}
}

func g2CheckManualRetained(t *testing.T, vaultDir string, s record) {
	t.Helper()
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	got, err := v.load()
	if err != nil || got.Phase != manual || got.Job != s.Job || got.Nonce != s.Nonce {
		t.Fatalf("manual lock must be retained: got=%+v err=%v", got, err)
	}
	if _, _, err := v.read("failed-"+s.Nonce, 0600); err != nil {
		t.Fatalf("failed seal must be retained: %v", err)
	}
}

func g2CheckCleanCleared(t *testing.T, vaultDir string, job string) {
	t.Helper()
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	got, err := v.load()
	if err != nil || got.Phase != idle || got.Job != "" {
		t.Fatalf("vault must be clean idle after clear: got=%+v err=%v", got, err)
	}
	raw, _, err := v.read("manual-clear-audit.json", 0600)
	if err != nil {
		t.Fatalf("manual clear audit record missing: %v", err)
	}
	var audit struct {
		Action string `json:"action"`
		Job    string `json:"job_id"`
	}
	if json.Unmarshal(raw, &audit) != nil || audit.Action != "clear-manual-failure-vault" || audit.Job != job {
		t.Fatalf("unexpected clear audit: %s", raw)
	}
}

func TestG2ClearManualFailureWrongJobAuditAndIOFailuresKeepLock(t *testing.T) {
	// Wrong expected job fails closed and keeps state+seal.
	t.Run("wrong_job", func(t *testing.T) {
		setup, rec := g2SeedManualVault(t)
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(strings.Repeat("f", 32)); err == nil {
			t.Fatal("wrong expected job must fail")
		}
		g2CheckManualRetained(t, setup.vaultDir, rec)
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("correct targeted clear failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	// Audit persist failure happens BEFORE releasing state/seal and is safely
	// retryable once the I/O obstacle is removed.
	t.Run("audit_write_failure_retry", func(t *testing.T) {
		setup, rec := g2SeedManualVault(t)
		auditObstacle := filepath.Join(setup.vaultDir, "manual-clear-audit.json")
		if err := os.Mkdir(auditObstacle, 0700); err != nil {
			t.Fatal(err)
		}
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("audit persist failure must fail clear")
		}
		g2CheckManualRetained(t, setup.vaultDir, rec)
		if err := os.Remove(auditObstacle); err != nil {
			t.Fatal(err)
		}
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("retry after removing audit obstacle must succeed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	// Directory listing I/O failure fails closed and keeps lock.
	t.Run("dir_read_failure", func(t *testing.T) {
		setup, rec := g2SeedManualVault(t)
		oldRead := prodClearReadDir
		prodClearReadDir = func(string) ([]os.DirEntry, error) { return nil, syscall.EIO }
		defer func() { prodClearReadDir = oldRead }()
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("directory read failure must fail clear")
		}
		g2CheckManualRetained(t, setup.vaultDir, rec)
		prodClearReadDir = oldRead
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("retry after dir read recovery must succeed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	// Panel read I/O failure (unexpected non-regular entry) fails closed.
	t.Run("panel_io_failure", func(t *testing.T) {
		setup, rec := g2SeedManualVault(t)
		panelObstacle := filepath.Join(setup.vaultDir, "panel")
		if err := os.Remove(panelObstacle); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(panelObstacle, 0700); err != nil {
			t.Fatal(err)
		}
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("panel read failure must fail clear")
		}
		g2CheckManualRetained(t, setup.vaultDir, rec)
		if err := os.Remove(panelObstacle); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(panelObstacle, setup.current.mats.PanelBytes, 0555); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(panelObstacle, 0555); err != nil {
			t.Fatal(err)
		}
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("retry after panel obstacle recovery must succeed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	// Missing managed panel or vault panel (ENOENT) ALWAYS fails closed and
	// keeps the manual lock, even when the other panel is present and signed.
	t.Run("missing_vault_panel_keeps_lock", func(t *testing.T) {
		setup, rec := g2SeedManualVault(t)
		panelPath := filepath.Join(setup.vaultDir, "panel")
		if err := os.Remove(panelPath); err != nil {
			t.Fatal(err)
		}
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("missing vault panel must fail closed")
		}
		g2CheckManualRetained(t, setup.vaultDir, rec)
		if err := os.WriteFile(panelPath, setup.current.mats.PanelBytes, 0555); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(panelPath, 0555); err != nil {
			t.Fatal(err)
		}
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("retry after restoring vault panel failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	t.Run("missing_managed_panel_keeps_lock", func(t *testing.T) {
		setup, rec := g2SeedManualVault(t)
		if err := os.Remove(setup.panelBin); err != nil {
			t.Fatal(err)
		}
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("missing managed panel must fail closed")
		}
		g2CheckManualRetained(t, setup.vaultDir, rec)
		if err := os.WriteFile(setup.panelBin, setup.current.mats.PanelBytes, 0755); err != nil {
			t.Fatal(err)
		}
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("retry after restoring managed panel failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	// Clean-idle crash recovery: missing managed/vault panel also fails closed.
	t.Run("clean_idle_missing_panels_fail_closed", func(t *testing.T) {
		for _, which := range []string{"vault_panel", "managed_panel"} {
			t.Run(which, func(t *testing.T) {
				setup, rec := g2SeedCleanIdlePersisted(t)
				target := filepath.Join(setup.vaultDir, "panel")
				if which == "managed_panel" {
					target = setup.panelBin
				}
				saved, err := os.ReadFile(target)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
				c := NewProdMachineController(setup.paths)
				if err := c.ClearManualFailureForJob(rec.Job); err == nil {
					t.Fatalf("clean idle missing %s must fail closed", which)
				}
				if _, err := os.Stat(filepath.Join(setup.vaultDir, "manual-clear-audit.json")); !os.IsNotExist(err) {
					t.Fatalf("failed clean-idle clear wrote audit: %v", err)
				}
				mode := os.FileMode(0555)
				if which == "managed_panel" {
					mode = 0755
				}
				if err := os.WriteFile(target, saved, mode); err != nil {
					t.Fatal(err)
				}
				if err := c.ClearManualFailureForJob(rec.Job); err != nil {
					t.Fatalf("clean idle with restored %s failed: %v", which, err)
				}
			})
		}
	})
}

func g2SeedOpsManual(t *testing.T, phases map[string]string) (string, uint32) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ops")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(dir), 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(struct {
		Seq    uint64            `json:"seq"`
		Phases map[string]string `json:"phases"`
	}{1, phases})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "operations.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return dir, uint32(os.Geteuid())
}

func g2ReadOpsPhases(t *testing.T, dir string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "operations.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Seq    uint64            `json:"seq"`
		Phases map[string]string `json:"phases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Phases
}

func TestG2ClearOpsManualWrongJobAuditAndRetry(t *testing.T) {
	job := strings.Repeat("1", 32)
	other := strings.Repeat("2", 32)

	// Wrong job fails closed; targeted clear preserves unrelated manual locks.
	dir, uid := g2SeedOpsManual(t, map[string]string{job: "failed_manual_required", other: "failed_manual_required"})
	if err := ClearOpsManualFailureAt(dir, uid, strings.Repeat("3", 32)); err == nil {
		t.Fatal("wrong job must fail")
	}
	phases := g2ReadOpsPhases(t, dir)
	if phases[job] != "failed_manual_required" || phases[other] != "failed_manual_required" {
		t.Fatalf("wrong job mutated ops: %v", phases)
	}
	if err := ClearOpsManualFailureAt(dir, uid, job); err != nil {
		t.Fatalf("targeted ops clear failed: %v", err)
	}
	phases = g2ReadOpsPhases(t, dir)
	if phases[job] != "aborted_recovered" || phases[other] != "failed_manual_required" {
		t.Fatalf("targeted ops clear wrong phases: %v", phases)
	}
	if _, err := os.Stat(filepath.Join(dir, "manual-clear-audit.json")); err != nil {
		t.Fatalf("ops audit file missing: %v", err)
	}

	// Audit I/O failure releases nothing and leaves operations.json retryable.
	dir2, uid2 := g2SeedOpsManual(t, map[string]string{job: "failed_manual_required"})
	auditObstacle := filepath.Join(dir2, "manual-clear-audit.json")
	if err := os.Mkdir(auditObstacle, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ClearOpsManualFailureAt(dir2, uid2, job); err == nil {
		t.Fatal("ops audit write failure must fail clear")
	}
	phases = g2ReadOpsPhases(t, dir2)
	if phases[job] != "failed_manual_required" {
		t.Fatalf("ops audit failure released lock: %v", phases)
	}
	if err := os.Remove(auditObstacle); err != nil {
		t.Fatal(err)
	}
	if err := ClearOpsManualFailureAt(dir2, uid2, job); err != nil {
		t.Fatalf("ops clear retry after audit recovery failed: %v", err)
	}
	phases = g2ReadOpsPhases(t, dir2)
	if phases[job] != "aborted_recovered" {
		t.Fatalf("ops clear retry wrong phase: %v", phases)
	}
	raw, err := os.ReadFile(filepath.Join(dir2, "manual-clear-audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var audit struct {
		Action string `json:"action"`
		Job    string `json:"job_id"`
	}
	if json.Unmarshal(raw, &audit) != nil || audit.Action != "clear-manual-failure-ops" || audit.Job != job {
		t.Fatalf("unexpected ops audit: %s", raw)
	}
	// A corrupt operations schema must also fail closed without writing.
	dir3, uid3 := g2SeedOpsManual(t, map[string]string{"bad-key": "failed_manual_required"})
	if err := ClearOpsManualFailureAt(dir3, uid3, job); err == nil {
		t.Fatal("corrupt ops must fail")
	}
}

func TestG2LiveUpgraderProcessHelper(t *testing.T) {
	if os.Getenv("DAEPULSE_G2_LIVE_UPGRADER_HELPER") != "1" {
		return
	}
	time.Sleep(2 * time.Minute)
}

func g2StartLiveUpgraderProcess(t *testing.T, upgraderPath string) (int, func()) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(upgraderPath); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, upgraderPath); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(upgraderPath, "-test.run=^TestG2LiveUpgraderProcessHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), "DAEPULSE_G2_LIVE_UPGRADER_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d/exe", cmd.Process.Pid)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatal("live upgrader process not visible in /proc")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cmd.Process.Pid, func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}
func TestG2RecoveredTerminalCLITargetedClear(t *testing.T) {
	t.Run("same_job_clears_and_unlocks", func(t *testing.T) {
		setup, rec := g2SeedRecoveredVault(t)
		opsDir, uid := g2SeedOpsManual(t, map[string]string{rec.Job: "failed_manual_required"})
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("recovered terminal clear with same job failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
		raw, err := os.ReadFile(filepath.Join(setup.vaultDir, "manual-clear-audit.json"))
		if err != nil {
			t.Fatal(err)
		}
		var audit struct {
			Action        string `json:"action"`
			Job           string `json:"job_id"`
			PreviousPhase string `json:"previous_phase"`
		}
		if err := json.Unmarshal(raw, &audit); err != nil || audit.Action != "clear-manual-failure-vault" ||
			audit.Job != rec.Job || audit.PreviousPhase != string(recovered) {
			t.Fatalf("unexpected recovered clear audit: %s err=%v", raw, err)
		}
		if err := ClearOpsManualFailureAt(opsDir, uid, rec.Job); err != nil {
			t.Fatalf("ops unlock after recovered clear failed: %v", err)
		}
		if phases := g2ReadOpsPhases(t, opsDir); phases[rec.Job] != "aborted_recovered" {
			t.Fatalf("ops job not unlocked to aborted_recovered: %v", phases)
		}
	})

	t.Run("wrong_job_keeps_lock", func(t *testing.T) {
		setup, rec := g2SeedRecoveredVault(t)
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(g2Job('f')); err == nil {
			t.Fatal("wrong expected job must keep recovered terminal lock")
		}
		g2CheckRecoveredRetained(t, setup.vaultDir, rec)
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("correct job retry failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	t.Run("live_worker_keeps_lock", func(t *testing.T) {
		setup, rec := g2SeedRecoveredVault(t)
		// rec.Worker is empty; the live-process probe must still fail closed.
		_, stop := g2StartLiveUpgraderProcess(t, setup.paths.Upgrader)
		stopped := false
		defer func() {
			if !stopped {
				stop()
			}
		}()
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("live daepulse-upgrader process must keep recovered terminal lock")
		}
		g2CheckRecoveredRetained(t, setup.vaultDir, rec)
		stop()
		stopped = true
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("clear after live worker stopped failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	t.Run("residual_stage_keeps_lock", func(t *testing.T) {
		setup, rec := g2SeedRecoveredVault(t)
		stageName := "new-" + rec.Job
		v, err := makeTestVaultAt(t, setup.vaultDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.create(stageName, setup.current.mats.PanelBytes, 0555); err != nil {
			v.close()
			t.Fatal(err)
		}
		v.close()
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("residual stage artifact must keep recovered terminal lock")
		}
		g2CheckRecoveredRetained(t, setup.vaultDir, rec)
		if err := os.Remove(filepath.Join(setup.vaultDir, stageName)); err != nil {
			t.Fatal(err)
		}
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("clear after stage residue removed failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	t.Run("residual_restore_keeps_lock", func(t *testing.T) {
		setup, rec := g2SeedRecoveredVault(t)
		restoreName := "restore-" + strings.Repeat("a", 32)
		v, err := makeTestVaultAt(t, setup.vaultDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.create(restoreName, setup.current.mats.PanelBytes, 0555); err != nil {
			v.close()
			t.Fatal(err)
		}
		v.close()
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("residual restore artifact must keep recovered terminal lock")
		}
		g2CheckRecoveredRetained(t, setup.vaultDir, rec)
		if err := os.Remove(filepath.Join(setup.vaultDir, restoreName)); err != nil {
			t.Fatal(err)
		}
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("clear after restore residue removed failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})
}

// TestG2LostAckVaultRecoveredCLITargetedClearUnlocks covers the lost-ACK
// recovery deadlock: admission times out without ACK, operations.json remains
// failed_manual_required, while the vault has converged to the real recovered
// terminal phase aborted_recovered with the panel and persisted version
// materials intact. A local root CLI targeted --job clear must audit then
// release operations.json (vault clear + ops clear), preserving anti-replay
// for the old id and allowing a new job.
func TestG2LostAckVaultRecoveredCLITargetedClearUnlocks(t *testing.T) {
	w := newG2AdmissionWorld(t)
	setup := w.setup(t, "0.4.0")
	g2EnsureUpgraderProbeTarget(t, setup.paths.Upgrader)
	setup.prepareVault(t, nil, "", nil)
	v040, v041 := w.versions["0.4.0"], w.versions["0.4.1"]
	g2InstallOnlineFetch(t, v041)
	env := newG2AdmissionEnv(t, setup, false, false) // writeAck=false: ACK lost
	oldEnv := prodNewAdmissionEnv
	prodNewAdmissionEnv = func(ProductionPaths) environment { return env }
	defer func() { prodNewAdmissionEnv = oldEnv }()
	job := g2Job('b')
	req := g2BaseAdmitRequest(job, "upgrade", v041.mats.PanelSHA)
	req.ReserveJournal = func() (bool, error) { return true, nil }
	c := NewProdMachineController(setup.paths)
	res := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req)
	if res.Status != 503 || res.ErrorCode != "ERR_OPERATION_UNKNOWN" {
		t.Fatalf("lost ACK admission got %+v, want 503 ERR_OPERATION_UNKNOWN", res)
	}
	// Simulate real finish(recovered) convergence: clean the transient stage
	// artifact and persist the open recovered terminal phase with the same job
	// identity, no live worker, and no failed-<nonce> seal.
	va, err := makeTestVaultAt(t, setup.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := va.load()
	if err != nil || cur.Phase != prepared || cur.Job != job {
		va.close()
		t.Fatalf("precondition prepared lost-ACK record: got=%+v err=%v", cur, err)
	}
	for _, name := range []string{cur.stage(), cur.ackName()} {
		if err := os.Remove(filepath.Join(setup.vaultDir, name)); err != nil && !os.IsNotExist(err) {
			va.close()
			t.Fatal(err)
		}
	}
	cur.Phase = recovered
	cur.Worker = executor{}
	cur.Restore = fileID{}
	if err := va.saveWithClock(cur, env.now); err != nil {
		va.close()
		t.Fatal(err)
	}
	va.close()
	if st, err := c.SnapshotRO(); err != nil || st.Phase != string(recovered) || st.Job != job {
		t.Fatalf("expected real recovered terminal state, got %+v err=%v", st, err)
	}

	opsDir, uid := g2SeedOpsManual(t, map[string]string{job: "failed_manual_required"})
	// Wrong targeted job is refused by operations.json and leaves the lock intact.
	if err := ClearOpsManualFailureAt(opsDir, uid, g2Job('9')); err == nil {
		t.Fatal("wrong job ops clear must fail")
	}
	if phases := g2ReadOpsPhases(t, opsDir); phases[job] != "failed_manual_required" {
		t.Fatalf("wrong job mutated ops: %v", phases)
	}
	// Correct CLI-targeted vault clear succeeds from the recovered terminal
	// phase, writes redacted audit first, then ops clear transitions to
	// aborted_recovered.
	if err := c.ClearManualFailureForJob(job); err != nil {
		t.Fatalf("recovered-terminal targeted vault clear failed: %v", err)
	}
	if err := ClearOpsManualFailureAt(opsDir, uid, job); err != nil {
		t.Fatalf("ops clear after recovered-terminal vault clear failed: %v", err)
	}
	phases := g2ReadOpsPhases(t, opsDir)
	if phases[job] != "aborted_recovered" {
		t.Fatalf("ops job not transitions to aborted_recovered: %v", phases)
	}
	raw, err := os.ReadFile(filepath.Join(setup.vaultDir, "manual-clear-audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var audit struct {
		Action string `json:"action"`
		Job    string `json:"job_id"`
	}
	if json.Unmarshal(raw, &audit) != nil || audit.Action != "clear-manual-failure-vault" || audit.Job != job {
		t.Fatalf("unexpected recovered-terminal clear audit: %s", raw)
	}
	// Vault remains clean idle with no seal and the used 0.4.0 material persisted.
	if st, err := c.SnapshotRO(); err != nil || st.Phase != string(idle) || st.Job != "" {
		t.Fatalf("vault after recovered-terminal clear: %+v err=%v", st, err)
	}
	if _, err := os.Stat(filepath.Join(setup.vaultDir, "failed-"+strings.Repeat("2", 32))); !os.IsNotExist(err) {
		t.Fatalf("unexpected seal after recovered-terminal clear: %v", err)
	}
	live, err := makeTestVaultAt(t, setup.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer live.close()
	if mats, _, _, lerr := loadPersistedVersionMaterialsWithKeys(live, v040.fx.version, w.pkeys, w.recPubs); lerr != nil || mats.PanelSHA != v040.mats.PanelSHA {
		t.Fatalf("0.4.0 persisted material unavailable after clear: %v", lerr)
	}
}

func TestG2RecoveredClearBackupInterruptedRetryUsesManualJob(t *testing.T) {
	setup, rec := g2SeedRecoveredVault(t)
	v, err := makeTestVaultAt(t, setup.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	backupID, err := v.create("backup-"+rec.Job, setup.current.mats.PanelBytes, 0555)
	if err != nil {
		v.close()
		t.Fatal(err)
	}
	rec.Backup = backupID
	if err := v.saveWithClock(rec, time.Now); err != nil {
		v.close()
		t.Fatal(err)
	}
	v.close()
	if _, err := os.Stat(filepath.Join(setup.vaultDir, "failed-"+rec.Nonce)); !os.IsNotExist(err) {
		t.Fatalf("recovered backup fixture must have no seal: %v", err)
	}

	c := NewProdMachineController(setup.paths)
	interrupt := errors.New("simulated interruption after writing idle")
	if err := c.clearManualFailureWithHook(func() error { return interrupt }); !errors.Is(err, interrupt) {
		t.Fatalf("expected simulated interruption, got %v", err)
	}
	type rawState struct {
		Phase     string
		Job       string
		ManualJob string `json:"manual_job"`
		Nonce     string
		Backup    fileID
	}
	readRaw := func() rawState {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(setup.vaultDir, stateName))
		if err != nil {
			t.Fatal(err)
		}
		var st rawState
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	interrupted := readRaw()
	if interrupted.Phase != string(idle) || interrupted.Job != "" ||
		interrupted.ManualJob != rec.Job || interrupted.Nonce != rec.Nonce ||
		interrupted.Backup != rec.Backup {
		t.Fatalf("unexpected interrupted intermediate state: %+v", interrupted)
	}

	if err := c.ClearManualFailureForJob(g2Job('e')); err == nil {
		t.Fatal("wrong job retry must keep intermediate recovered backup lock")
	}
	if afterWrong := readRaw(); afterWrong != interrupted {
		t.Fatalf("wrong job mutated interrupted intermediate state: got=%+v want=%+v", afterWrong, interrupted)
	}

	if err := c.ClearManualFailureForJob(rec.Job); err != nil {
		t.Fatalf("same job retry after interrupted backup idle failed: %v", err)
	}
	g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
}

func TestG2RejectLiveUpgraderWorkerIndeterminateFailsClosed(t *testing.T) {
	t.Run("upgrader_path_missing_keeps_lock", func(t *testing.T) {
		setup, rec := g2SeedRecoveredVault(t)
		if err := os.Remove(setup.paths.Upgrader); err != nil {
			t.Fatal(err)
		}
		c := NewProdMachineController(setup.paths)
		if err := c.ClearManualFailureForJob(rec.Job); err == nil {
			t.Fatal("missing upgrader path must fail closed and keep lock")
		}
		g2CheckRecoveredRetained(t, setup.vaultDir, rec)
		g2EnsureUpgraderProbeTarget(t, setup.paths.Upgrader)
		if err := c.ClearManualFailureForJob(rec.Job); err != nil {
			t.Fatalf("clear after restoring upgrader path failed: %v", err)
		}
		g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
	})

	for _, tc := range []struct {
		name string
		err  syscall.Errno
	}{
		{"upgrader_path_eacces_keeps_lock", syscall.EACCES},
		{"upgrader_path_eio_keeps_lock", syscall.EIO},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			setup, rec := g2SeedRecoveredVault(t)
			saved := prodProbeStat
			prodProbeStat = func(path string, st *syscall.Stat_t) error {
				if path == setup.paths.Upgrader {
					return tc.err
				}
				return saved(path, st)
			}
			t.Cleanup(func() { prodProbeStat = saved })
			c := NewProdMachineController(setup.paths)
			if err := c.ClearManualFailureForJob(rec.Job); err == nil {
				t.Fatalf("upgrader path stat %v must fail closed and keep lock", tc.err)
			}
			prodProbeStat = saved
			g2CheckRecoveredRetained(t, setup.vaultDir, rec)
			if err := c.ClearManualFailureForJob(rec.Job); err != nil {
				t.Fatalf("clear after restoring upgrader path stat failed: %v", err)
			}
			g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
		})
	}

	for _, tc := range []struct {
		name string
		err  syscall.Errno
	}{
		{"proc_exe_eacces_keeps_lock", syscall.EACCES},
		{"proc_exe_eperm_keeps_lock", syscall.EPERM},
		{"proc_exe_eio_keeps_lock", syscall.EIO},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			setup, rec := g2SeedRecoveredVault(t)
			pid, stop := g2StartLiveUpgraderProcess(t, setup.paths.Upgrader)
			stopped := false
			defer func() {
				if !stopped {
					stop()
				}
			}()
			saved := prodProbeStat
			injected := false
			targetExe := fmt.Sprintf("/proc/%d/exe", pid)
			prodProbeStat = func(path string, st *syscall.Stat_t) error {
				if path == targetExe {
					injected = true
					return tc.err
				}
				return saved(path, st)
			}
			t.Cleanup(func() { prodProbeStat = saved })
			c := NewProdMachineController(setup.paths)
			if err := c.ClearManualFailureForJob(rec.Job); err == nil {
				t.Fatalf("proc exe stat %v must fail closed and keep lock", tc.err)
			}
			if !injected {
				t.Fatal("proc exe probe override was not exercised")
			}
			stop()
			stopped = true
			prodProbeStat = saved
			g2CheckRecoveredRetained(t, setup.vaultDir, rec)
			if err := c.ClearManualFailureForJob(rec.Job); err != nil {
				t.Fatalf("clear after restoring proc exe stat failed: %v", err)
			}
			g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
		})
	}

	for _, tc := range []struct {
		name string
		err  syscall.Errno
	}{
		{"proc_exe_enoent_tolerated", syscall.ENOENT},
		{"proc_exe_esrch_tolerated", syscall.ESRCH},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			setup, rec := g2SeedRecoveredVault(t)
			pid, stop := g2StartLiveUpgraderProcess(t, setup.paths.Upgrader)
			stopped := false
			defer func() {
				if !stopped {
					stop()
				}
			}()
			saved := prodProbeStat
			injected := false
			targetExe := fmt.Sprintf("/proc/%d/exe", pid)
			prodProbeStat = func(path string, st *syscall.Stat_t) error {
				if path == targetExe {
					injected = true
					return tc.err
				}
				return saved(path, st)
			}
			t.Cleanup(func() { prodProbeStat = saved })
			c := NewProdMachineController(setup.paths)
			if err := c.ClearManualFailureForJob(rec.Job); err != nil {
				t.Fatalf("short-lived proc exe %v must be tolerated: %v", tc.err, err)
			}
			if !injected {
				t.Fatal("proc exe probe override was not exercised")
			}
			stop()
			stopped = true
			g2CheckCleanCleared(t, setup.vaultDir, rec.Job)
		})
	}
}
