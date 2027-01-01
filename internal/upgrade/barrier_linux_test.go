//go:build linux

package upgrade

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// makeTestVault builds a vault directory with valid witness, canonical JSON and
// checksum using production helper rules (test-only constructor helper).
func makeTestVault(t *testing.T, ph phase) (string, record) {
	t.Helper()
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	vp := filepath.Join(base, "vault")
	if err := os.Mkdir(vp, 0700); err != nil {
		t.Fatal(err)
	}
	s := record{Phase: ph, Job: "0123456789abcdef0123456789abcdef", Nonce: "fedcba9876543210fedcba9876543210", Attempts: 0}
	if ph == idle || ph.open() {
		s = record{Phase: idle}
	} else {
		s.Parent = process{Boot: "b", PID: 1, Ticks: 1}
		h := repeatHex("1")
		s.Base = baseline{Dae: process{Boot: "b", PID: 2, Ticks: 1}, Listen: "127.0.0.1:8765", Config: [4]string{h, h, h, h}}
		s.Old.Version, s.Next.Version = "0.4.0", "0.5.0"
		s.Old.SHA = string(make([]byte, 0)) // filled below with hex64
		s.Old.SHA = repeatHex("a")
		s.Next.SHA = repeatHex("b")
		s.Original.Ino = 1
	}
	sum := s.Checksum
	_ = sum
	s.Checksum = ""
	body, _ := json.Marshal(s)
	s.Checksum = digest(body)
	raw, _ := json.Marshal(s)
	var tmpName string
	for _, n := range []string{lockName, stateName} {
		content := []byte("pin")
		if n == stateName {
			content = raw
		}
		if err := os.WriteFile(filepath.Join(vp, n), content, 0600); err != nil {
			t.Fatal(err)
		}
		_ = tmpName
	}
	st, err := os.Stat(filepath.Join(vp, stateName))
	if err != nil {
		t.Fatal(err)
	}
	ids := st.Sys().(*syscall.Stat_t)
	witnessBytes := witness(fileID{ids.Dev, ids.Ino}, raw)
	if err := os.WriteFile(filepath.Join(vp, lockName), witnessBytes, 0600); err != nil {
		t.Fatal(err)
	}
	return vp, s
}

func repeatHex(c string) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c[0]
	}
	return string(b)
}

func TestProbeVaultPhaseReadOnly(t *testing.T) {
	// Absent vault directory -> fresh install allowed.
	nb := t.TempDir()
	_ = os.Chmod(nb, 0700)
	p, err := ProbeVaultPhaseReadOnly(filepath.Join(nb, "nonexistent", "vault"))
	if err != nil || !p.Allowed || p.Exists {
		t.Fatalf("absent vault should be allowed: %+v %v", p, err)
	}

	// idle vault -> open allowed, mtime unchanged, read-only.
	vp, _ := makeTestVault(t, idle)
	fi1, _ := os.Stat(filepath.Join(vp, stateName))
	pr, err := ProbeVaultPhaseReadOnly(vp)
	if err != nil || !pr.Allowed || !pr.Exists {
		t.Fatalf("idle vault should be allowed: %+v %v", pr, err)
	}
	fi2, _ := os.Stat(filepath.Join(vp, stateName))
	if !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Fatal("read-only barrier modified mtime")
	}

	// verifying vault -> forbidden.
	vv, _ := makeTestVault(t, verifying)
	pr, err = ProbeVaultPhaseReadOnly(vv)
	if err != nil || pr.Allowed || pr.Phase != "verifying" {
		t.Fatalf("verifying vault must be blocked: %+v %v", pr, err)
	}

	// rollback_verifying -> forbidden.
	vr, _ := makeTestVault(t, restoring)
	pr, _ = ProbeVaultPhaseReadOnly(vr)
	if pr.Allowed || pr.Phase != "rollback_verifying" {
		t.Fatalf("rollback_verifying must be blocked: %+v", pr)
	}

	// pending-* veto file -> fail closed even if phase is open.
	for _, n := range []string{"pending-deadbeef"} {
		if err := os.WriteFile(filepath.Join(vp, n), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pr, _ = ProbeVaultPhaseReadOnly(vp)
	if pr.Allowed {
		t.Fatal("pending veto file must fail closed")
	}
	os.Remove(filepath.Join(vp, "pending-deadbeef"))

	// Corrupted JSON -> fail closed.
	if err := os.WriteFile(filepath.Join(vp, stateName), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	pr, _ = ProbeVaultPhaseReadOnly(vp)
	if pr.Allowed {
		t.Fatal("corrupted state must fail closed")
	}

	// Symlink state -> O_NOFOLLOW rejection.
	os.Remove(filepath.Join(vp, stateName))
	os.Symlink("/etc/passwd", filepath.Join(vp, stateName))
	pr, _ = ProbeVaultPhaseReadOnly(vp)
	if pr.Allowed {
		t.Fatal("symlink state must fail closed")
	}
}

func writeVaultRecord(vp string, s record) {
	s.Checksum = ""
	body, _ := json.Marshal(s)
	s.Checksum = digest(body)
	raw, _ := json.Marshal(s)
	_ = os.WriteFile(filepath.Join(vp, stateName), raw, 0600)
	st, _ := os.Stat(filepath.Join(vp, stateName))
	ids := st.Sys().(*syscall.Stat_t)
	_ = os.WriteFile(filepath.Join(vp, lockName), witness(fileID{ids.Dev, ids.Ino}, raw), 0600)
}

func TestProbeVaultPhaseLockBeforeReadAndTwoPhase(t *testing.T) {
	// verifying: probe with no lock held -> Allowed=false, Restricted=true.
	vp, s := makeTestVault(t, verifying)
	p, _ := ProbeVaultPhaseReadOnly(vp)
	if p.Allowed || p.Phase != "verifying" || !p.Restricted {
		t.Fatalf("verifying must enter restricted startup, got %+v", p)
	}
	// Exclusive lock held by live writer (upgrader): shared probe still returns
	// verifying Restricted=true so new panel can serve loopback health for self-check.
	lf, err := os.OpenFile(filepath.Join(vp, lockName), os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	// While writer holds LOCK_EX, simulate concurrent writer updating phase -> writer writes AFTER releasing EX; here test phase transition under lock release.
	p2, _ := ProbeVaultPhaseReadOnly(vp)
	if p2.Allowed || p2.Phase != "verifying" || !p2.Restricted {
		t.Fatalf("verifying under LOCK_EX must still allow restricted mode, got %+v", p2)
	}
	// Transition to failed_manual_required under exclusive lock.
	s.Phase = manual
	writeVaultRecord(vp, s)
	p3, _ := ProbeVaultPhaseReadOnly(vp)
	if p3.Allowed || p3.Restricted || p3.Phase != string(manual) {
		t.Fatalf("failed_manual_required under LOCK_EX must be hard closed (not restricted), got %+v", p3)
	}
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	// rollback_verifying: restricted true.
	vr, sr := makeTestVault(t, restoring)
	pr, _ := ProbeVaultPhaseReadOnly(vr)
	if pr.Allowed || !pr.Restricted || pr.Phase != "rollback_verifying" {
		t.Fatalf("rollback_verifying expected restricted, got %+v", pr)
	}
	// failed_manual_required phase (unlocked): hard closed Restricted=false.
	sr.Phase = manual
	writeVaultRecord(vr, sr)
	pf, _ := ProbeVaultPhaseReadOnly(vr)
	if pf.Allowed || pf.Restricted || pf.Phase != string(manual) {
		t.Fatalf("failed phase must be fail-closed with Restricted=false, got %+v", pf)
	}
	// failed-<nonce> seal marker: even verifying restricted candidate must hard-close.
	vs, ss := makeTestVault(t, verifying)
	if err := os.WriteFile(filepath.Join(vs, "failed-"+ss.Nonce), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	ps, _ := ProbeVaultPhaseReadOnly(vs)
	if ps.Allowed || ps.Restricted {
		t.Fatalf("failed seal marker must hard-close, got %+v", ps)
	}
	// Non-open phase switching: Allowed=false (normal startup never runs).
	vsw, _ := makeTestVault(t, switching)
	psw, _ := ProbeVaultPhaseReadOnly(vsw)
	if psw.Allowed {
		t.Fatalf("switching must never allow normal startup: %+v", psw)
	}
}
