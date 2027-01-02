//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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
	if err := ClearOpsManualFailureAt(d1, u1, id); err == nil {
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
		if err := ClearOpsManualFailureAt(d, u, id); err == nil {
			t.Fatalf("strict parser must reject %s", bad)
		}
	}

	// MaxUint64 seq overflow rejected without write.
	dMax, uMax := setupDir(t, `{"seq":18446744073709551615,"phases":{"`+id+`":"failed_manual_required"}}`)
	if err := ClearOpsManualFailureAt(dMax, uMax, id); err == nil {
		t.Fatal("seq == MaxUint64 must be rejected on increment")
	}
	bb, _ := os.ReadFile(filepath.Join(dMax, "operations.json"))
	if !strings.Contains(string(bb), "failed_manual_required") {
		t.Fatal("overflow refusal must not modify operations.json")
	}

	// Valid manual lock converts to aborted_recovered keeping ID and seq+1.
	dOK, uOK := setupDir(t, `{"seq":5,"phases":{"`+id+`":"failed_manual_required"}}`)
	if err := ClearOpsManualFailureAt(dOK, uOK, id); err != nil {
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

	// Missing operations.json or missing dir -> reject (no failed phase to match;
	// never created).
	dMiss, uMiss := setupDir(t, "")
	if err := ClearOpsManualFailureAt(dMiss, uMiss, id); err == nil {
		t.Fatal("missing operations.json must reject missing expected failed phase")
	}
	if _, err := os.Stat(filepath.Join(dMiss, "operations.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing operations.json must NOT be created by clear")
	}
	missingBase := t.TempDir()
	_ = os.Chmod(missingBase, 0700)
	if err := ClearOpsManualFailureAt(filepath.Join(missingBase, "no-such-dir"), uint32(os.Geteuid()), id); err == nil {
		t.Fatal("missing ops dir must reject missing expected failed phase")
	}
}

func TestClearOpsManualFailureSpecialPermFIFOSizeLimits(t *testing.T) {
	id := strings.Repeat("a", 32)
	mkOps := func(t *testing.T, body string) (string, uint32) {
		t.Helper()
		base := t.TempDir()
		_ = os.Chmod(base, 0700)
		d := filepath.Join(base, "ops")
		_ = os.Mkdir(d, 0700)
		os.WriteFile(filepath.Join(d, "operations.json"), []byte(body), 0600)
		return d, uint32(os.Geteuid())
	}

	// 1. Directory setgid/setuid/sticky bit rejected via mode&07777 check.
	for _, mode := range []os.FileMode{0700 | os.ModeSetgid, 0700 | os.ModeSetuid, 0700 | os.ModeSticky} {
		d, u := mkOps(t, `{"seq":1,"phases":{"`+id+`":"failed_manual_required"}}`)
		if err := os.Chmod(d, mode); err != nil {
			t.Skipf("filesystem does not support chmod %v: %v", mode, err)
		}
		if err := ClearOpsManualFailureAt(d, u, id); err == nil {
			t.Fatalf("special bits %v on ops dir must be rejected", mode)
		}
		_ = os.Chmod(d, 0700)
	}

	// operations.lock with setuid/setgid/sticky bit -> rejected.
	dLock, uLock := mkOps(t, `{"seq":1,"phases":{"`+id+`":"failed_manual_required"}}`)
	lfp := filepath.Join(dLock, "operations.lock")
	os.WriteFile(lfp, nil, 0600)
	if err := os.Chmod(lfp, 0600|os.ModeSetuid); err == nil {
		if fi, _ := os.Stat(lfp); fi != nil && fi.Mode()&os.ModeSetuid != 0 {
			if err := ClearOpsManualFailureAt(dLock, uLock, id); err == nil {
				t.Fatal("operations.lock with setuid bit must be rejected")
			}
		}
	}

	// 2. FIFO at operations.json -> O_NONBLOCK prevents blocking open; rejected as non-regular fast.
	dFIFO, uFIFO := mkOps(t, `{"seq":1,"phases":{"`+id+`":"failed_manual_required"}}`)
	fpath := filepath.Join(dFIFO, "operations.json")
	os.Remove(fpath)
	if err := syscall.Mkfifo(fpath, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ClearOpsManualFailureAt(dFIFO, uFIFO, id) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO operations.json must be rejected with error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("FIFO operations.json caused blocking hang (O_NONBLOCK missing)")
	}

	// Also FIFO at operations.lock must not block (O_NONBLOCK|O_NOFOLLOW on open).
	dFIFO2, uFIFO2 := mkOps(t, "")
	syscall.Mkfifo(filepath.Join(dFIFO2, "operations.lock"), 0600)
	done2 := make(chan error, 1)
	go func() { done2 <- ClearOpsManualFailureAt(dFIFO2, uFIFO2, id) }()
	select {
	case err := <-done2:
		if err == nil {
			t.Fatal("FIFO operations.lock must be rejected")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("FIFO operations.lock caused blocking hang")
	}

	// 3. Oversize re-encoded JSON: compact-escapable unicode / HTML chars shrink when compacted?
	// Raw compact input just under 64KiB whose json.Marshal output exceeds 64KiB via key escaping:
	// keys containing '<' or '>' (json.Marshal escapes to < >, expanding 1 byte -> 6 bytes).
	var sb strings.Builder
	sb.WriteString(`{"seq":5,"phases":{`)
	totalKeys := 0
	for i := 0; ; i++ {
		k := strings.Repeat("<", 60) + fmt.Sprint(i) + strings.Repeat("a", 28)
		entry := fmt.Sprintf(`"%s":"failed_manual_required",`, k)
		// Keep raw total <= 64KiB and >0 keys; ensure last key has manual too.
		if sb.Len()+len(entry)+len(id)+40 > 64<<10 {
			break
		}
		sb.WriteString(entry)
		totalKeys++
	}
	sb.WriteString(fmt.Sprintf(`"%s":"failed_manual_required"}}`, id))
	rawBig := sb.String()
	if len(rawBig) > 64<<10 || totalKeys == 0 {
		t.Fatalf("constructed raw size %d must be <=65536 and non-empty keys=%d", len(rawBig), totalKeys)
	}
	dBig, uBig := mkOps(t, rawBig)
	before, _ := os.ReadFile(filepath.Join(dBig, "operations.json"))
	if err := ClearOpsManualFailureAt(dBig, uBig, id); err == nil {
		t.Fatalf("re-encoded JSON exceeding 64KiB (raw=%d) must be refused", len(before))
	}
	after, _ := os.ReadFile(filepath.Join(dBig, "operations.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("oversize re-encoded refusal must leave original operations.json untouched")
	}
}
