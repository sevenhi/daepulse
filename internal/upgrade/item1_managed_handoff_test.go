//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// managedSimEnv wraps simulation for the managed procd lifecycle contract.
type managedSimEnv struct {
	*simulation
	mu             sync.Mutex
	managedID      fileID
	restartCalls   int
	phaseAtRestart string
	v              *vault
	failRestart    bool
	normalServing  bool
}

func (m *managedSimEnv) managedPanelExeID() (fileID, bool) { return m.managedID, m.managedID.Ino != 0 }
func (m *managedSimEnv) managedDiskSHAOK(sha string) bool  { return sha == m.p.SHA }

func (m *managedSimEnv) start(p proof, id fileID) bool {
	// Under procd the started process runs the managed target inode, NOT vault id.
	if !m.quiet() {
		return m.exe == m.managedID
	}
	m.starts++
	m.panel = process{m.base.Dae.Boot, 7, int64(100 + m.starts)}
	m.exe = m.managedID
	m.p = p
	m.normalServing = false // restricted handler while verifying phase on disk
	return true
}

func (m *managedSimEnv) observe() sample {
	s := m.simulation.observe()
	s.Exe = m.managedID
	return s
}

func (m *managedSimEnv) managedRestartHandoff() error {
	m.mu.Lock()
	m.restartCalls++
	m.mu.Unlock()
	if st, err := m.v.load(); err == nil {
		m.phaseAtRestart = string(st.Phase)
	}
	if m.failRestart {
		return errors.New("simulated procd restart failure")
	}
	m.normalServing = true
	return nil
}

func newManagedProofELF(t *testing.T, version string) ([]byte, proof, ed25519.PublicKey) {
	t.Helper()
	data, pr, pub, _ := buildLargeSignedPanel(t, version)
	return data, pr, pub
}

func setupManagedVerifyVault(t *testing.T, data []byte, pr proof, pub ed25519.PublicKey, phase phase) (*vault, record) {
	t.Helper()
	v, err := newVault()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = v.pin.Close()
		_ = v.dir.Close()
		_ = os.RemoveAll(v.dir.Name())
	})
	id, err := v.create("panel", data, 0555)
	if err != nil {
		t.Fatal(err)
	}
	stageID, err := v.create("new-"+validManualRecord().Job, data, 0555)
	if err != nil {
		t.Fatal(err)
	}
	base := baseline{Dae: process{Boot: "B", PID: 1, Ticks: 1}, Listen: "127.0.0.1:8765"}
	for i := range base.Config {
		base.Config[i] = digest([]byte{byte(i)})
	}
	rec := validManualRecord()
	rec.Phase = phase
	rec.Base = base
	rec.Parent = process{"B", 4242, 10}
	rec.Started = process{"B", 7, 100}
	rec.Live = id
	rec.Stage = stageID
	rec.Original = id
	rec.Old = pr
	rec.Next = pr
	rec.BootUntil = time.Now().Add(time.Hour)
	rec.Until = time.Now().Add(time.Hour)
	if err := v.save(rec); err != nil {
		t.Fatal(err)
	}
	return v, rec
}

func TestManagedVerifyLiveRestartHandoffAndIdlePersist(t *testing.T) {
	data, nextPr, pub := newManagedProofELF(t, "0.5.0")
	v, rec := setupManagedVerifyVault(t, data, nextPr, pub, switching)

	mid := fileID{Dev: 99, Ino: 777777} // managed /usr/bin/daepulse inode != vault id
	env := &managedSimEnv{
		simulation: &simulation{clock: time.Now(), base: rec.Base, panel: process{}, exe: rec.Live, p: nextPr},
		managedID:  mid, v: v,
	}
	m := &machine{recoveryKeys: []ed25519.PublicKey{pub}, keys: []ed25519.PublicKey{pub}, v: v, arch: "arm64", env: env, gate: gate{}}

	// Simulate m.access's hard invariant when comparing live o.Exe vs vault panel:
	// In managed mode s.Live is synced to mid (managed inode), so if healthy() tried
	// to compare against a different sha/proof it would fail; our healthy() managed
	// branch verifies live disk sha + route policy and returns true.
	if err := m.verifyLive(&rec, false, complete); err != nil {
		t.Fatalf("managed verifyLive must succeed: %v", err)
	}
	// Handoff must NOT run while caller still holds vault lock — run it now
	// explicitly outside the lock via runPendingManagedHandoff.
	if env.restartCalls != 0 {
		t.Fatalf("handoff must NOT run synchronously inside verifyLive before lock release, got %d calls", env.restartCalls)
	}
	if ran, herr := m.runPendingManagedHandoff(); herr != nil || !ran {
		t.Fatalf("post-unlock runPendingManagedHandoff: ran=%v err=%v", ran, herr)
	}
	if env.restartCalls != 1 {
		t.Fatalf("expected exactly 1 managed procd restart handoff, got %d", env.restartCalls)
	}
	if env.phaseAtRestart != string(complete) {
		t.Fatalf("restart handoff must occur AFTER terminal phase durably persisted, phase at restart=%q", env.phaseAtRestart)
	}
	if !env.normalServing {
		t.Fatal("after restart handoff daemon must serve normal routes")
	}
	final, err := v.load()
	if err != nil || final.Phase != complete {
		t.Fatalf("persisted phase must be complete: %+v err=%v", final.Phase, err)
	}
	if final.Live != mid {
		t.Fatalf("persisted s.Live must equal managed target inode %v, got %v", mid, final.Live)
	}
}

func TestManagedRestartFailureReturnsErrorNotFakeSuccess(t *testing.T) {
	data, nextPr, pub := newManagedProofELF(t, "0.5.0")
	v, rec := setupManagedVerifyVault(t, data, nextPr, pub, switching)
	env := &managedSimEnv{
		simulation: &simulation{clock: time.Now(), base: rec.Base, panel: process{}, exe: rec.Live, p: nextPr},
		managedID:  fileID{Dev: 99, Ino: 888888}, v: v, failRestart: true,
	}
	m := &machine{recoveryKeys: []ed25519.PublicKey{pub}, keys: []ed25519.PublicKey{pub}, v: v, arch: "arm64", env: env, gate: gate{}}
	if err := m.verifyLive(&rec, false, complete); err != nil {
		t.Fatalf("verifyLive itself must succeed before handoff: %v", err)
	}
	_, err := m.runPendingManagedHandoff()
	if err == nil || !strings.Contains(err.Error(), "restart failure") {
		t.Fatalf("restart handoff failure must be returned as error (not nil success), got %v", err)
	}
}

func TestNonManagedVerifyLiveZeroExtraSaveNoRestart(t *testing.T) {
	data, nextPr, pub := newManagedProofELF(t, "0.5.0")
	v, rec := setupManagedVerifyVault(t, data, nextPr, pub, switching)

	// Plain simulation does NOT implement managedPanelLifecycle: exact legacy path.
	sim := &simulation{clock: time.Now(), base: rec.Base, panel: rec.Started, exe: rec.Live, p: nextPr}
	m := &machine{recoveryKeys: []ed25519.PublicKey{pub}, keys: []ed25519.PublicKey{pub}, v: v, arch: "arm64", env: sim, gate: gate{}}
	var points []string
	m.fault = func(name string) error {
		points = append(points, name)
		return nil
	}
	if err := m.verifyLive(&rec, false, complete); err != nil {
		t.Fatalf("non-managed verifyLive failed: %v", err)
	}
	// Non-managed persists exactly verifying (persist) then complete (finish->persist),
	// with startChecked's single existing v.save — NO extra syncLive save/persist.
	var persists []string
	for _, p := range points {
		if strings.HasPrefix(p, "after:") {
			persists = append(persists, strings.TrimPrefix(p, "after:"))
		}
	}
	if strings.Join(persists, ",") != "verifying,completed" {
		t.Fatalf("non-managed persist sequence must stay [verifying,completed], got %v", persists)
	}
	final, _ := v.load()
	if final.Live != rec.Live {
		t.Fatalf("non-managed s.Live must remain vault panel inode %v, got %v", rec.Live, final.Live)
	}
}

func TestProdFiveDetailRegressions(t *testing.T) {
	t.Run("1 wrong init flags rejected", func(t *testing.T) {
		base := t.TempDir()
		_ = os.Chmod(base, 0700)
		// Init script lacking -addr/-data-dir forwarding -> fail closed before install.
		initP := filepath.Join(base, "init.sh")
		os.WriteFile(initP, []byte("#!/bin/sh\nprocd_set_param command /usr/bin/daepulse -config /etc/daepulse/config.yaml\n"), 0755)
		cfgP := filepath.Join(base, "config.yaml")
		os.WriteFile(cfgP, []byte("server:\n  port: 19001\n"), 0644)
		e := &prodRecoverEnv{initScript: initP, configPath: cfgP, dataDir: "/etc/daepulse"}
		if err := e.effectiveConfigReady(); err != nil {
			t.Fatal(err)
		}
		if err := e.ensureInitForwardsConfigArgs(); err == nil {
			t.Fatal("init script without -addr/-data-dir must fail ensureInitForwardsConfigArgs")
		}
		// Stock OpenWrt init format passes.
		os.WriteFile(initP, []byte("procd_set_param command \"$BIN\" -addr \"$ADDR\" -data-dir \"$DATA_DIR\"\n"), 0755)
		if err := e.ensureInitForwardsConfigArgs(); err != nil {
			t.Fatalf("stock init format must pass: %v", err)
		}
		args := strings.Join(e.procdPanelCommandArgs(), " ")
		for _, want := range []string{"-config " + cfgP, "-addr 0.0.0.0:19001", "-data-dir /etc/daepulse"} {
			if !strings.Contains(args, want) {
				t.Fatalf("procdPanelCommandArgs %q missing %q", args, want)
			}
		}
	})

	t.Run("2 probe EIO fails closed not treated dead", func(t *testing.T) {
		origProbe := prodProcessProbe
		defer func() { prodProcessProbe = origProbe }()
		bid, berr := readBootIDStrict()
		if berr != nil {
			t.Skip("boot_id unreadable")
		}
		p := process{Boot: bid, PID: 999999, Ticks: 12345}
		prodProcessProbe = func(pid int) (process, error) { return process{}, syscall.EIO }
		e := &prodRecoverEnv{}
		// alive() fails closed by reporting still-alive on EIO (never false=dead).
		if e.alive(p) != true || !e.hasProbeErr() {
			t.Fatal("EIO probe must be treated as alive/unknown (fail-closed), never dead")
		}
		prodProcessProbe = func(pid int) (process, error) { return process{}, syscall.ESRCH }
		if e.alive(p) != false {
			t.Fatal("ESRCH probe must return genuinely dead (false)")
		}
	})

	t.Run("3 FsyncDir failure after rename propagated", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "panel")
		origFsync := installDirFsyncHook
		defer func() { installDirFsyncHook = origFsync }()
		installDirFsyncHook = func(d *os.File) error { return syscall.EIO }
		err := installPanelBinary(target, []byte("hello"), 0755)
		if !errors.Is(err, syscall.EIO) {
			t.Fatalf("directory Fsync EIO after rename must be propagated, got %v", err)
		}
	})

	t.Run("4 daeProbe requires string version", func(t *testing.T) {
		for _, b := range [][]byte{[]byte(`{"api":false}`), []byte(`{"version":""}`), []byte(`{"version":null}`), []byte(`{"version":123}`), []byte(`{"version":true}`)} {
			if validDAEVersionBody(b) {
				t.Fatalf("body %s must be rejected", b)
			}
		}
		if !validDAEVersionBody([]byte(`{"version":"v0.2.9"}`)) {
			t.Fatal("string version must be accepted")
		}
	})

	t.Run("5 socket inode bound to target IP and port", func(t *testing.T) {
		// Bind two real sockets on same port: one loopback 127.0.0.1, one on another
		// local IP (127.0.0.2 loopback alias works on Linux without config).
		port := freeLocalTCPPort(t)
		l1, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer l1.Close()
		l2, err2 := net.Listen("tcp", fmt.Sprintf("127.0.0.2:%d", port))
		if err2 != nil {
			t.Skip("cannot bind 127.0.0.2 secondary loopback IP")
		}
		defer l2.Close()

		e := &prodRecoverEnv{}
		gotLoop1, err := e.tcpInodesForTarget(port, net.ParseIP("127.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		if len(gotLoop1) != 1 {
			t.Fatalf("127.0.0.1 target IP match must find ONLY the 127.0.0.1 socket inode (not 127.0.0.2), got %v", gotLoop1)
		}
		gotAny, err := e.tcpInodesForTarget(port, nil)
		if err == nil || len(gotAny) != 0 {
			t.Fatalf("nil target IP must fail closed (never port-only match), got %v err=%v", gotAny, err)
		}
		// Wildcard 0.0.0.0 listener matches specific target IP:
		l3, err3 := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port+1))
		if err3 == nil {
			defer l3.Close()
			gotWild, _ := e.tcpInodesForTarget(port+1, net.ParseIP("127.0.0.1"))
			if len(gotWild) != 1 {
				t.Fatalf("0.0.0.0 wildcard listener must match 127.0.0.1 target IP, got %v", gotWild)
			}
		}
	})
}

func TestManagedProbeVaultRestrictedExpectedMatchesLiveELF(t *testing.T) {
	data, nextPr, pub := newManagedProofELF(t, "0.5.0")
	oldPr := nextPr
	oldPr.Version = "0.4.0"
	v, rec := setupManagedVerifyVault(t, data, nextPr, pub, verifying)
	rec.Old = oldPr
	rec.Stage = rec.Live // Stage remains vault panel inode
	// Managed s.Live points to /usr/bin/daepulse installed inode (not vault inode).
	mid := fileID{Dev: 99, Ino: 999001}
	rec.Live = mid
	if err := v.save(rec); err != nil {
		t.Fatal(err)
	}
	// Simulate power cut / concurrent lock holding state=verifying with s.Live=mid.
	d, err := os.Open(v.dir.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	elfPath := filepath.Join(t.TempDir(), "daepulse-installed")
	os.WriteFile(elfPath, data, 0755)
	origPaths := managedELFCandidatePaths
	managedELFCandidatePaths = []string{elfPath}
	defer func() { managedELFCandidatePaths = origPaths }()
	p := inspectVaultReadOnlyWithKeys(d, []ed25519.PublicKey{pub})
	if !p.Restricted || p.ExpectedPanel != nextPr.SHA {
		t.Fatalf("managed verifying probe must select proof matching installed ELF sha (%s), got %+v", nextPr.SHA, p)
	}
}
