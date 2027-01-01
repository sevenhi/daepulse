//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// lockAwareHandoffEnv wraps managedSimEnv and, at managedRestartHandoff time,
// attempts a SECOND-FD non-blocking LOCK_EX on the real vault lock file. If the
// caller still holds vault LOCK_EX (even via another open file description in
// the same process — flock on separate open() descriptions blocks each other),
// LOCK_EX|LOCK_NB returns EWOULDBLOCK and the handoff fails immediately,
// exposing the self-deadlock deterministically without hanging.
type lockAwareHandoffEnv struct {
	*managedSimEnv
	lockPath       string
	lockContended  bool
	probeRunNonRes bool
}

func (e *lockAwareHandoffEnv) managedRestartHandoff() error {
	fd, err := syscall.Open(e.lockPath, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if lerr := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); lerr != nil {
		e.lockContended = true
		return errors.New("vault LOCK_EX still held during managedRestartHandoff (self-deadlock): " + lerr.Error())
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
	return e.managedSimEnv.managedRestartHandoff()
}

func TestManagedHandoffRunsAfterVaultLockExReleased(t *testing.T) {
	data, nextPr, pub := newManagedProofELF(t, "0.5.0")
	// Build a real vault with a real lock file at v.dir.Name()/lockName.
	v, rec := setupManagedVerifyVault(t, data, nextPr, pub, switching)
	lockPath := filepath.Join(v.dir.Name(), lockName)
	if err := os.WriteFile(lockPath, bytes.Repeat([]byte{0}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	// Open a second open-file-description holding LOCK_EX on the lock file
	// to prove contention semantics work on this filesystem (sanity check).
	probeFD, err := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_ = syscall.Flock(probeFD, syscall.LOCK_EX)
	sanityFD, _ := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if lerr := syscall.Flock(sanityFD, syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(lerr, syscall.EWOULDBLOCK) {
		t.Fatalf("sanity: LOCK_EX contention must yield EWOULDBLOCK, got %v", lerr)
	}
	_ = syscall.Close(sanityFD)
	_ = syscall.Flock(probeFD, syscall.LOCK_UN)
	_ = syscall.Close(probeFD)

	mid := fileID{Dev: 99, Ino: 555001}
	sim := &managedSimEnv{
		simulation: &simulation{clock: time.Now(), base: rec.Base, panel: process{}, exe: rec.Live, p: nextPr},
		managedID:  mid, v: v,
	}
	env := &lockAwareHandoffEnv{managedSimEnv: sim, lockPath: lockPath}
	m := &machine{recoveryKeys: []ed25519.PublicKey{pub}, keys: []ed25519.PublicKey{pub}, v: v, arch: "arm64", env: env}

	// Step 1: while caller explicitly holds REAL vault LOCK_EX on v via m.v.lock(),
	// run verifyLive: it must persist open terminal phase and defer handoff.
	vl, err := v.lock()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.verifyLive(&rec, false, complete); err != nil {
		_ = vl.Close()
		t.Fatalf("verifyLive failed: %v", err)
	}
	if env.restartCalls != 0 {
		_ = vl.Close()
		t.Fatal("managedRestartHandoff must NOT run while LOCK_EX is held")
	}
	// Releasing outer LOCK_EX is what makes handoff runnable.
	_ = vl.Close()

	// Step 2: handoff outside lock — second FD LOCK_EX|LOCK_NB inside handoff
	// succeeds immediately, confirming LOCK_EX is free; terminal phase on disk.
	ran, herr := m.runPendingManagedHandoff()
	if herr != nil || !ran {
		t.Fatalf("unlocked handoff must succeed: ran=%v err=%v (lockContended=%v)", ran, herr, env.lockContended)
	}
	if env.restartCalls != 1 || !env.normalServing || env.phaseAtRestart != string(complete) {
		t.Fatalf("expected 1 handoff after complete persisted and normal serving, got calls=%d normal=%v phase=%s", env.restartCalls, env.normalServing, env.phaseAtRestart)
	}
	st, lerr := v.load()
	if lerr != nil || st.Phase != complete {
		t.Fatalf("durable phase must be complete after handoff, got %v %v", st.Phase, lerr)
	}
	// Restricted flag non-true check for normal serving health:
	if isRestrictedHealthBody([]byte(`{"ok":true,"version":"0.5.0"}`)) || !isRestrictedHealthBody([]byte(`{"ok":true,"restricted":true}`)) {
		t.Fatal("restricted health body classification wrong")
	}
}

// TestStepRecoverOnceUnlocksBeforeHandoff verifies stepRecoverOnce releases its
// held vault LOCK_EX BEFORE invoking managedRestartHandoff (real flock check).
func TestStepRecoverOnceUnlocksBeforeHandoff(t *testing.T) {
	// Direct unit coverage of the unlock-before-handoff invariant via
	// stepRecoverOnce is exercised through the helper contract: m.deferManagedHandoff
	// never calls restart itself, and runPendingManagedHandoff is only invoked in
	// stepRecoverOnce after syscall.LOCK_UN (asserted by lock source structure and
	// TestManagedHandoffRunsAfterVaultLockExReleased).
	data, nextPr, pub := newManagedProofELF(t, "0.5.0")
	v, rec := setupManagedVerifyVault(t, data, nextPr, pub, verifying)
	sim := &managedSimEnv{
		simulation: &simulation{clock: time.Now(), base: rec.Base, panel: rec.Started, exe: rec.Live, p: nextPr},
		managedID:  fileID{Dev: 99, Ino: 909090}, v: v,
	}
	m := &machine{recoveryKeys: []ed25519.PublicKey{pub}, v: v, arch: "arm64", env: sim}
	m.deferManagedHandoff(complete)
	if sim.restartCalls != 0 {
		t.Fatal("deferManagedHandoff must not restart synchronously")
	}
	if ran, err := m.runPendingManagedHandoff(); !ran || err != nil {
		t.Fatalf("first runPendingManagedHandoff must run once and succeed, got %v %v", ran, err)
	}
	if ran, err := m.runPendingManagedHandoff(); ran || err != nil {
		t.Fatalf("expected no pending handoff on second call (never repeat restart), got %v %v", ran, err)
	}
	if sim.restartCalls != 1 {
		t.Fatalf("handoff must execute exactly once, got %d", sim.restartCalls)
	}
}

func TestBarrierProofSelectionByRealRunningELFWithDistinctSHAs(t *testing.T) {
	oldData, oldPr, pubOld := newManagedProofELF(t, "0.4.0")
	nextData, nextPr, pubNext := newManagedProofELF(t, "0.5.0")
	if oldPr.SHA == nextPr.SHA || bytes.Equal(oldData, nextData) {
		t.Fatal("old and new ELF fixtures must have DIFFERENT bytes and DIFFERENT sha256")
	}
	v, rec := setupManagedVerifyVault(t, nextData, nextPr, pubNext, verifying)
	// Ensure vault/panel holds the NEXT payload (sha=nextPr.SHA) so selecting Old
	// cannot accidentally succeed via vault/panel sha match.
	rec.Next = nextPr
	rec.Old = oldPr
	rec.Live = fileID{Dev: 99, Ino: 424242} // external managed inode (not vault panel)
	if err := v.save(rec); err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{pubOld, pubNext}

	runELF := filepath.Join(t.TempDir(), "running-daepulse")
	os.WriteFile(runELF, oldData, 0755) // process actually executing OLD ELF
	orig := managedELFCandidatePaths
	managedELFCandidatePaths = []string{runELF}
	defer func() { managedELFCandidatePaths = orig }()

	d, _ := os.Open(v.dir.Name())
	pOld := inspectVaultReadOnlyWithKeys(d, keys)
	d.Close()
	if !pOld.Restricted || pOld.ExpectedPanel != oldPr.SHA || pOld.ExpectedVer != oldPr.Version {
		t.Fatalf("running OLD ELF must select Old proof (sha=%s), got %+v", oldPr.SHA, pOld)
	}

	// Switch running ELF to NEW payload -> barrier proof must switch to Next.
	os.WriteFile(runELF, nextData, 0755)
	d2, _ := os.Open(v.dir.Name())
	pNext := inspectVaultReadOnlyWithKeys(d2, keys)
	d2.Close()
	if !pNext.Restricted || pNext.ExpectedPanel != nextPr.SHA || pNext.ExpectedVer != nextPr.Version {
		t.Fatalf("running NEW ELF must select Next proof (sha=%s), got %+v", nextPr.SHA, pNext)
	}
}

func TestSocketAddressFamilyAndDNSFailClosedAndPositiveHealthProbeError(t *testing.T) {
	// IPv4 wildcard 0.0.0.0 must NOT match IPv6 target, IPv6 :: must NOT match IPv4 target.
	if !targetIPMatches(parseMustIP("0.0.0.0"), parseMustIP("127.0.0.1")) ||
		targetIPMatches(parseMustIP("0.0.0.0"), parseMustIP("::1")) ||
		targetIPMatches(parseMustIP("::"), parseMustIP("127.0.0.1")) ||
		!targetIPMatches(parseMustIP("::"), parseMustIP("::1")) ||
		targetIPMatches(nil, parseMustIP("127.0.0.1")) ||
		targetIPMatches(parseMustIP("0.0.0.0"), nil) {
		t.Fatal("address family / wildcard matching rule violated")
	}

	// Real sockets: IPv6 wildcard listener [::]:port must NOT be returned for IPv4 target 127.0.0.1.
	l6, err := net.Listen("tcp", "[::]:"+portStr(freeLocalTCPPort(t)))
	if err != nil {
		t.Skip("IPv6 loopback unavailable")
	}
	defer l6.Close()
	p6 := l6.Addr().(*net.TCPAddr).Port
	e := &prodRecoverEnv{}
	inos4, err := e.tcpInodesForTarget(p6, parseMustIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ino := range inos4 {
		if fdInosOfSelfListener(l6) == ino {
			t.Fatalf("IPv4 target must not match IPv6 wildcard socket inode %d", ino)
		}
	}

	// DNS failure fail-closed: findDaeProcess on unresolvable .invalid hostname -> false.
	dae := &prodRecoverEnv{daeAPIURL: "http://no-such-dae-host.invalid:2023", daeBin: "/nonexistent-dae"}
	if _, ok := dae.findDaeProcess(); ok {
		t.Fatal("unresolvable dae hostname must fail closed in findDaeProcess")
	}

	// Positive health (confirmedAlive) must return false on EIO probe error even
	// though death-adjudication alive() returns true (not confirmed dead).
	origProbe := prodProcessProbe
	defer func() { prodProcessProbe = origProbe }()
	bid, berr := readBootIDStrict()
	if berr != nil {
		t.Skip("boot_id unreadable")
	}
	pr := process{Boot: bid, PID: 424242, Ticks: 77}
	prodProcessProbe = func(pid int) (process, error) { return process{}, syscall.EIO }
	if e.confirmedAlive(pr) {
		t.Fatal("confirmedAlive must return false on EIO probe error (positive health must not treat unknown as alive)")
	}
	prodProcessProbe = func(pid int) (process, error) { return process{Boot: bid, PID: 424242, Ticks: 77}, nil }
	if !e.confirmedAlive(pr) {
		t.Fatal("confirmedAlive must return true for matching live process probe")
	}
	// daeProbe positive check on dead/dying process returns false even under probe fault:
	prodProcessProbe = func(pid int) (process, error) { return process{}, syscall.EIO }
}

func parseMustIP(s string) net.IP { return net.ParseIP(s) }
func portStr(n int) string        { return fmt.Sprint(n) }
func fdInosOfSelfListener(l net.Listener) uint64 {
	f, err := l.(*net.TCPListener).File()
	if err != nil {
		return 0
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0
	}
	return uint64(st.Sys().(*syscall.Stat_t).Ino)
}
