//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func g2SeedManualVault(t *testing.T) (*g2AdmissionSetup, record) {
	t.Helper()
	w := newG2AdmissionWorld(t)
	setup := w.setup(t, "0.4.0")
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
	setup.prepareVault(t, []g2Version{w.versions["0.4.0"]}, "", nil)
	rec := record{Phase: idle, Job: g2Job('c'), Nonce: strings.Repeat("d", 32)}
	return setup, rec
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

// TestG2LostAckVaultIdleCLITargetedClearUnlocks covers the lost-ACK recovery
// deadlock: admission times out without ACK, operations.json remains
// failed_manual_required, while the vault has recovered to verified clean idle
// with the panel and persisted version materials intact. A local root CLI
// targeted --job clear must audit then release operations.json (vault clear +
// ops clear), preserving anti-replay for the old id and allowing a new job.
func TestG2LostAckVaultIdleCLITargetedClearUnlocks(t *testing.T) {
	w := newG2AdmissionWorld(t)
	setup := w.setup(t, "0.4.0")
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
	// Simulate vault recovery to verified clean idle (no live worker, no seal),
	// while persisted per-version material and signed panels remain healthy.
	va, err := makeTestVaultAt(t, setup.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := va.save(record{Phase: idle}); err != nil {
		va.close()
		t.Fatal(err)
	}
	va.close()

	opsDir, uid := g2SeedOpsManual(t, map[string]string{job: "failed_manual_required"})
	// Wrong targeted job is refused by operations.json and leaves the lock intact.
	if err := ClearOpsManualFailureAt(opsDir, uid, g2Job('9')); err == nil {
		t.Fatal("wrong job ops clear must fail")
	}
	if phases := g2ReadOpsPhases(t, opsDir); phases[job] != "failed_manual_required" {
		t.Fatalf("wrong job mutated ops: %v", phases)
	}
	// Correct CLI-targeted vault clear succeeds using persisted signed material,
	// writes redacted audit first, then ops clear transitions to aborted_recovered.
	if err := c.ClearManualFailureForJob(job); err != nil {
		t.Fatalf("clean-idle targeted vault clear failed: %v", err)
	}
	if err := ClearOpsManualFailureAt(opsDir, uid, job); err != nil {
		t.Fatalf("ops clear after clean-idle vault clear failed: %v", err)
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
		t.Fatalf("unexpected clean-idle clear audit: %s", raw)
	}
	// Vault remains clean idle with no seal and the used 0.4.0 material persisted.
	if st, err := c.SnapshotRO(); err != nil || st.Phase != string(idle) || st.Job != "" {
		t.Fatalf("vault after clean-idle clear: %+v err=%v", st, err)
	}
	if _, err := os.Stat(filepath.Join(setup.vaultDir, "failed-"+strings.Repeat("2", 32))); !os.IsNotExist(err) {
		t.Fatalf("unexpected seal after clean-idle clear: %v", err)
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
