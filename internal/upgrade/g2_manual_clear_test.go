//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func g2SeedManualVault(t *testing.T) (string, record) {
	t.Helper()
	vaultDir := filepath.Join(t.TempDir(), "vault")
	if err := os.Chmod(filepath.Dir(vaultDir), 0700); err != nil {
		t.Fatal(err)
	}
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	s := validManualRecord()
	s.Worker = executor{Proc: process{Boot: readBootID(), PID: 99999999, Ticks: 1}, UUID: randomID()}
	if err := v.save(s); err != nil {
		v.close()
		t.Fatal(err)
	}
	if _, err := v.create("failed-"+s.Nonce, []byte(manual), 0600); err != nil {
		v.close()
		t.Fatal(err)
	}
	v.close()
	return vaultDir, s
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
		vaultDir, s := g2SeedManualVault(t)
		c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
		if err := c.ClearManualFailureForJob(strings.Repeat("f", 32)); err == nil {
			t.Fatal("wrong expected job must fail")
		}
		g2CheckManualRetained(t, vaultDir, s)
		if err := c.ClearManualFailureForJob(s.Job); err != nil {
			t.Fatalf("correct targeted clear failed: %v", err)
		}
		g2CheckCleanCleared(t, vaultDir, s.Job)
	})

	// Audit persist failure happens BEFORE releasing state/seal and is safely
	// retryable once the I/O obstacle is removed.
	t.Run("audit_write_failure_retry", func(t *testing.T) {
		vaultDir, s := g2SeedManualVault(t)
		auditObstacle := filepath.Join(vaultDir, "manual-clear-audit.json")
		if err := os.Mkdir(auditObstacle, 0700); err != nil {
			t.Fatal(err)
		}
		c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
		if err := c.ClearManualFailure(); err == nil {
			t.Fatal("audit persist failure must fail clear")
		}
		g2CheckManualRetained(t, vaultDir, s)
		if err := os.Remove(auditObstacle); err != nil {
			t.Fatal(err)
		}
		if err := c.ClearManualFailure(); err != nil {
			t.Fatalf("retry after removing audit obstacle must succeed: %v", err)
		}
		g2CheckCleanCleared(t, vaultDir, s.Job)
	})

	// Directory listing I/O failure fails closed and keeps lock.
	t.Run("dir_read_failure", func(t *testing.T) {
		vaultDir, s := g2SeedManualVault(t)
		oldRead := prodClearReadDir
		prodClearReadDir = func(string) ([]os.DirEntry, error) { return nil, syscall.EIO }
		defer func() { prodClearReadDir = oldRead }()
		c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
		if err := c.ClearManualFailure(); err == nil {
			t.Fatal("directory read failure must fail clear")
		}
		g2CheckManualRetained(t, vaultDir, s)
		prodClearReadDir = oldRead
		if err := c.ClearManualFailure(); err != nil {
			t.Fatalf("retry after dir read recovery must succeed: %v", err)
		}
		g2CheckCleanCleared(t, vaultDir, s.Job)
	})

	// Panel read I/O failure (unexpected non-regular entry) fails closed.
	t.Run("panel_io_failure", func(t *testing.T) {
		vaultDir, s := g2SeedManualVault(t)
		panelObstacle := filepath.Join(vaultDir, "panel")
		if err := os.Mkdir(panelObstacle, 0700); err != nil {
			t.Fatal(err)
		}
		c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
		if err := c.ClearManualFailure(); err == nil {
			t.Fatal("panel read failure must fail clear")
		}
		g2CheckManualRetained(t, vaultDir, s)
		if err := os.Remove(panelObstacle); err != nil {
			t.Fatal(err)
		}
		if err := c.ClearManualFailure(); err != nil {
			t.Fatalf("retry after panel obstacle recovery must succeed: %v", err)
		}
		g2CheckCleanCleared(t, vaultDir, s.Job)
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
