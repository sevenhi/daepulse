//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotROMissingVaultFailsClosed(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "nonexistent-vault")
	c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
	st, err := c.SnapshotRO()
	if err == nil || st.Phase == string(idle) {
		t.Fatalf("missing vault must return non-nil error and never clean idle: st=%+v err=%v", st, err)
	}
	// Empty existing directory (no lock/state): openVaultLocked fails ENOENT -> error.
	emptyDir := filepath.Join(t.TempDir(), "empty-vault")
	_ = os.Mkdir(emptyDir, 0700)
	c2 := NewProdMachineController(ProductionPaths{VaultDir: emptyDir})
	st2, err2 := c2.SnapshotRO()
	if err2 == nil || st2.Phase == string(idle) {
		t.Fatalf("empty vault dir must return error, got %+v %v", st2, err2)
	}
	// Real clean idle vault -> SnapshotRO returns idle with nil error.
	realVault := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(realVault), 0700)
	v, err := makeTestVaultAt(t, realVault)
	if err != nil {
		t.Fatal(err)
	}
	v.close()
	c3 := NewProdMachineController(ProductionPaths{VaultDir: realVault})
	st3, err3 := c3.SnapshotRO()
	if err3 != nil || st3.Phase != string(idle) || st3.Job != "" {
		t.Fatalf("real clean idle vault must return (idle, nil), got %+v %v", st3, err3)
	}
}

func TestClearOpsManualFailureStrictSchemaAndOverflow(t *testing.T) {
	setupDir := func(t *testing.T, content string) (string, uint32) {
		t.Helper()
		base := t.TempDir()
		_ = os.Chmod(base, 0700)
		d := filepath.Join(base, "ops")
		_ = os.Mkdir(d, 0700)
		uid := uint32(os.Geteuid())
		if content != "" {
			if err := os.WriteFile(filepath.Join(d, "operations.json"), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return d, uid
	}
	id := strings.Repeat("a", 32)

	// Corrupt JSON refused (not silently rebuilt).
	d1, u1 := setupDir(t, "{broken")
	if err := ClearOpsManualFailureAt(d1, u1); err == nil {
		t.Fatal("corrupt JSON must fail closed")
	}
	if b, _ := os.ReadFile(filepath.Join(d1, "operations.json")); string(b) != "{broken" {
		t.Fatal("corrupt file must remain untouched (never rebuilt)")
	}

	// Duplicate keys / case-folded duplicate keys refused.
	for _, bad := range []string{
		`{"seq":1,"seq":2,"phases":{"` + id + `":"failed_manual_required"}}`,
		`{"seq":1,"phases":{"` + id + `":"failed_manual_required"},"Phases":{}}`,
		`{"seq":1,"phases":{"` + id + `":"failed_manual_required","` + strings.ToUpper(id[:8]) + strings.ToLower(id[8:]) + `":"x"}}`,
		`{"seq":1,"phases":{"` + id + `":"failed_manual_required"},"extra":1}`,
		`{"seq":1,"phases":{"` + id + `":"failed_manual_required"}} {"seq":2,"phases":{}}`,
		`{"seq":1,"phases":null}`,
	} {
		d, u := setupDir(t, bad)
		if err := ClearOpsManualFailureAt(d, u); err == nil {
			t.Fatalf("strict parser must reject %s", bad)
		}
	}

	// MaxUint64 seq overflow rejected without write.
	dMax, uMax := setupDir(t, `{"seq":18446744073709551615,"phases":{"`+id+`":"failed_manual_required"}}`)
	if err := ClearOpsManualFailureAt(dMax, uMax); err == nil {
		t.Fatal("seq == MaxUint64 must be rejected on increment")
	}
	bb, _ := os.ReadFile(filepath.Join(dMax, "operations.json"))
	if !strings.Contains(string(bb), "failed_manual_required") {
		t.Fatal("overflow refusal must not modify operations.json")
	}

	// Valid manual lock converts to aborted_recovered keeping ID and seq+1.
	dOK, uOK := setupDir(t, `{"seq":5,"phases":{"`+id+`":"failed_manual_required"}}`)
	if err := ClearOpsManualFailureAt(dOK, uOK); err != nil {
		t.Fatalf("valid clear must succeed: %v", err)
	}
	var out struct {
		Seq    uint64            `json:"seq"`
		Phases map[string]string `json:"phases"`
	}
	bb, _ = os.ReadFile(filepath.Join(dOK, "operations.json"))
	_ = json.Unmarshal(bb, &out)
	if out.Seq != 6 || out.Phases[id] != "aborted_recovered" {
		t.Fatalf("expected seq=6 and aborted_recovered, got %+v", out)
	}

	// Missing operations.json or missing dir -> nil (no-op, never created).
	dMiss, uMiss := setupDir(t, "")
	if err := ClearOpsManualFailureAt(dMiss, uMiss); err != nil {
		t.Fatalf("missing operations.json must be a successful no-op, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dMiss, "operations.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing operations.json must NOT be created by clear")
	}
	missingBase := t.TempDir()
	_ = os.Chmod(missingBase, 0700)
	if err := ClearOpsManualFailureAt(filepath.Join(missingBase, "no-such-dir"), uint32(os.Geteuid())); err != nil {
		t.Fatalf("missing ops dir must be a no-op, got %v", err)
	}
}
