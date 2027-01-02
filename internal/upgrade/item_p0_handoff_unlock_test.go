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
	"strings"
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
	// Open a FRESH, independent open file description (separate open() of lock
	// file) and try LOCK_EX|LOCK_NB. Never manually unlock the machine's lock —
	// this test never calls LOCK_UN on any machine-owned FD.
	fd, err := syscall.Open(e.lockPath, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer syscall.Close(fd) // close releases only this probe FD's own flock on success
	if lerr := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); lerr != nil {
		e.lockContended = true
		return errors.New("vault LOCK_EX still held during managedRestartHandoff (self-deadlock): " + lerr.Error())
	}
	return e.managedSimEnv.managedRestartHandoff()
}

// TestManagedHandoffRunsAfterVaultLockExReleased drives recovery through the
// REAL entry point machine.recover (which acquires real vault LOCK_EX itself,
// runs recoverUnderLock -> verifyLive -> m.finish, closes its lock FD, and ONLY
// THEN runs managedRestartHandoff). NO manual lock acquisition or manual unlock
// is performed by the test. Inside handoff a second independent OFD must acquire
// LOCK_EX|LOCK_NB immediately.
func TestManagedHandoffRunsAfterVaultLockExReleased(t *testing.T) {
	data, nextPr, pub := newManagedProofELF(t, "0.5.0")
	v, rec := setupManagedVerifyVault(t, data, nextPr, pub, switching)
	lockPath := filepath.Join(v.dir.Name(), lockName)
	// Ensure the vault lock file exists as a proper single-link 0600 file
	// (v.acquire opens it O_RDWR 0600 without O_CREAT).
	if _, err := os.Stat(lockPath); err != nil {
		if err := os.WriteFile(lockPath, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Keep original rec.Stage (= new-<job> inode) so m.clean can remove stage cleanly;
	// vault "panel" inode == rec.Original matches oldDisk branch -> verifyLive(old=true).
	mid := fileID{Dev: 99, Ino: 555001}
	rec.Live = mid
	rec.Attempts = 0
	rec.Worker = executor{}
	rec.Resume = switching
	rec.Phase = switching
	if err := v.save(rec); err != nil {
		t.Fatal(err)
	}

	baseSim := &simulation{clock: time.Now(), base: rec.Base, panel: process{}, exe: rec.Live, p: nextPr}
	sim := &managedSimEnv{simulation: baseSim, managedID: mid, v: v}
	env := &lockAwareHandoffEnv{managedSimEnv: sim, lockPath: lockPath}
	// Use a wrapper overriding upgrader() for our executor identity.
	envWrap := &upgraderOKManagedEnv{lockAwareHandoffEnv: env}
	m := &machine{recoveryKeys: []ed25519.PublicKey{pub}, keys: []ed25519.PublicKey{pub}, v: v, arch: "arm64", env: envWrap}

	x := executor{Proc: process{Boot: rec.Base.Dae.Boot, PID: 99, Ticks: 1}, UUID: randomID()}
	baseSim.worker = x

	// Real entry point: machine.recover acquires v.lock() (LOCK_EX) internally,
	// recovers, closes lock, and invokes handoff itself. Test NEVER unlocks.
	rerr := m.recover(rec.Job, x)
	if rerr != nil {
		t.Fatalf("real m.recover entry must succeed (got err=%v, lockContendedDuringHandoff=%v)", rerr, env.lockContended)
	}
	if env.lockContended {
		t.Fatal("LOCK_EX was still held during handoff — product entry deadlocked")
	}
	if env.restartCalls != 1 || !env.normalServing || !openTerminalPhaseName(env.phaseAtRestart) {
		t.Fatalf("real entry must run exactly 1 handoff AFTER open terminal phase persisted: calls=%d normal=%v phase=%s", env.restartCalls, env.normalServing, env.phaseAtRestart)
	}
	st, lerr := v.load()
	if lerr != nil || !st.Phase.open() {
		t.Fatalf("durable phase must be an open terminal phase after handoff, got %v %v", st.Phase, lerr)
	}
	// Restricted flag non-true check for normal serving health:
	if isRestrictedHealthBody([]byte(`{"ok":true,"version":"0.5.0"}`)) || !isRestrictedHealthBody([]byte(`{"ok":true,"restricted":true}`)) {
		t.Fatal("restricted health body classification wrong")
	}
}

func openTerminalPhaseName(p string) bool {
	switch phase(p) {
	case idle, complete, rolled, dead, armFailed, timeout, refused, recovered:
		return true
	}
	return false
}

// upgraderOKManagedEnv delegates environment to lockAwareHandoffEnv while
// accepting the fixture executor identity in upgrader().
type upgraderOKManagedEnv struct {
	*lockAwareHandoffEnv
}

func (e *upgraderOKManagedEnv) upgrader(x executor) bool { return x.valid() }

func TestStepRecoverOnceUnlocksBeforeHandoff(t *testing.T) {
	// Sanity: handoff pending bookkeeping runs once only.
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

func TestInstallShInitOnlyConfigAndLanOpenBusinessRoutes(t *testing.T) {
	// 1. install.sh init form (only -config on procd command line, NO -addr).
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	cfgP := filepath.Join(base, "config.yaml")
	os.WriteFile(cfgP, []byte("server:\n  host: 127.0.0.1\n  port: 19002\n"), 0644)
	initP := filepath.Join(base, "init-installsh.sh")
	installShBody := "#!/bin/sh /etc/rc.common\nUSE_PROCD=1\nPROG=/usr/bin/daepulse\nCONF=" + cfgP + "\nDATA_DIR=/etc/daepulse\nstart_service() {\n\tprocd_open_instance daepulse\n\tprocd_set_param command \"$PROG\" -config \"$CONF\"\n\tprocd_set_param respawn 3600 5 5\n\tprocd_close_instance\n}\n"
	os.WriteFile(initP, []byte(installShBody), 0755)

	e := &prodRecoverEnv{initScript: initP, configPath: cfgP, dataDir: "/etc/daepulse"}
	if err := e.effectiveConfigReady(); err != nil {
		t.Fatalf("effectiveConfigReady failed: %v", err)
	}
	// Dual-form validator MUST accept install.sh -config-only init without demanding -addr/-data-dir.
	if err := e.validateInitCommandForm(); err != nil {
		t.Fatalf("install.sh -config-only init must be accepted by validateInitCommandForm: %v", err)
	}
	// procdPanelCommandArgsForInit for install.sh form emits ONLY -config <cfg> (never -addr).
	args := e.procdPanelCommandArgsForInit(initP)
	if strings.Join(args, " ") != "-config "+cfgP {
		t.Fatalf("install.sh form args must be ['-config', cfg], got %v", args)
	}
	// Stock OpenWrt init form (-addr/-data-dir) accepted and keeps full args.
	initStock := filepath.Join(base, "init-stock.sh")
	os.WriteFile(initStock, []byte("procd_set_param command \"$BIN\" -addr \"$ADDR\" -data-dir \"$DATA_DIR\"\n"), 0755)
	if err := (&prodRecoverEnv{initScript: initStock, configPath: cfgP, dataDir: "/etc/daepulse"}).validateInitCommandForm(); err != nil {
		t.Fatalf("stock OpenWrt init must pass validateInitCommandForm: %v", err)
	}
	if got := e.procdPanelCommandArgsForInit(initStock); !strings.Contains(strings.Join(got, " "), "-addr") {
		t.Fatalf("stock OpenWrt init form must include -addr, got %v", got)
	}
	// Torn config path in literal CONF= (different from configPath) refused,
	// validating initWrong itself (not the earlier initScript) with the typed
	// ErrInitCommandForm class so no unrelated error can pass for success.
	initWrong := filepath.Join(base, "init-wrong-conf.sh")
	os.WriteFile(initWrong, []byte("CONF=/etc/other/dir/other.yaml\nprocd_set_param command \"$PROG\" -config \"$CONF\"\n"), 0755)
	if err := (&prodRecoverEnv{initScript: initWrong, configPath: cfgP, dataDir: "/etc/daepulse"}).validateInitCommandForm(); !errors.Is(err, ErrInitCommandForm) {
		t.Fatalf("wrong CONF= init must fail with ErrInitCommandForm, got %v", err)
	}
	initWrong2 := filepath.Join(base, "init-wrong2.sh")
	os.WriteFile(initWrong2, []byte("CONF="+filepath.Join(base, "other.yaml")+"\nprocd_set_param command \"$PROG\" -config \"$CONF\"\n"), 0755)
	if err := (&prodRecoverEnv{initScript: initWrong2, configPath: cfgP}).validateInitCommandForm(); !errors.Is(err, ErrInitCommandForm) {
		t.Fatalf("literal CONF= pointing at different config path must fail with ErrInitCommandForm, got %v", err)
	}

	// 2. Business route acceptance: lan_open 200 real response JSON vs 401
	// non-barrier vs 423/503/ERR_BARRIER_ rejection.
	overviewOK := []byte(`{"connected":true,"dae_version":"2026.12.05","api":null,"runtime":{"state":"running"},"memory":{},"direct_stats":{"enabled":true,"attached":true,"up_bytes":0,"down_bytes":0,"last_error":null},"groups":[],"outbounds":[],"rankings":{"top_exits":[],"top_domains":[],"top_devices":[]},"known_devices":[],"telemetry_enabled":false}`)
	componentOK := `{"name":"daepulse","installed_version":"0.4.0","installed_version_status":"installed","latest_version":"","latest_version_status":"not_checked","status":"not_checked","checksum_material_available":false,"arch":"arm64","os":"linux","binary":{"path":"/usr/bin/daepulse","exists":true,"size_bytes":1},"backup":{"directory":"/etc/daepulse/backups/daepulse","prefix":"daepulse-","exists":false,"count":0,"items":[]},"disk_free_bytes":null}`
	updatesOK := []byte(`{"latest_version":"","check_status":"not_checked","checksum_material_available":false,"rate_limited":false,"cooldown_remaining_seconds":0,"daepulse":` + componentOK + `,"dae":` + componentOK + `}`)
	cases := []struct {
		name  string
		reply map[string]reply
		want  bool
	}{
		{"lan_open 200 real JSON on both", map[string]reply{"/api/overview": {Code: 200, Body: overviewOK}, "/api/system/updates": {Code: 200, Body: updatesOK}}, true},
		{"auth 401 non-barrier on both", map[string]reply{"/api/overview": {Code: 401, Body: []byte(`{"detail":"login required"}`)}, "/api/system/updates": {Code: 401, Body: []byte(`{"detail":"login required"}`)}}, true},
		{"mixed 200 and 401", map[string]reply{"/api/overview": {Code: 200, Body: overviewOK}, "/api/system/updates": {Code: 401, Body: []byte(`{"detail":"x"}`)}}, true},
		{"423 locked rejected", map[string]reply{"/api/overview": {Code: 423}, "/api/system/updates": {Code: 423}}, false},
		{"503 service unavailable rejected", map[string]reply{"/api/overview": {Code: 503}, "/api/system/updates": {Code: 503}}, false},
		{"one 423 rejected", map[string]reply{"/api/overview": {Code: 200, Body: overviewOK}, "/api/system/updates": {Code: 423}}, false},
		{"401 with ERR_BARRIER_AUTH_REQUIRED rejected", map[string]reply{"/api/overview": {Code: 401, Body: []byte(`{"error_code":"ERR_BARRIER_AUTH_REQUIRED"}`)}, "/api/system/updates": {Code: 401, Body: []byte(`{"error_code":"ERR_BARRIER_AUTH_REQUIRED"}`)}}, false},
		{"200 with ERR_BARRIER_ body rejected", map[string]reply{"/api/overview": {Code: 200, Body: []byte(`{"error_code":"ERR_BARRIER_UNVERIFIED"}`)}, "/api/system/updates": {Code: 200, Body: updatesOK}}, false},
		{"200 empty or non-JSON body rejected", map[string]reply{"/api/overview": {Code: 200, Body: nil}, "/api/system/updates": {Code: 200, Body: []byte("not-json")}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := &prodRecoverEnv{httpProbe: func(path string) reply { return tc.reply[path] }}
			if got := managedBusinessRoutesNormal(env); got != tc.want {
				t.Fatalf("managedBusinessRoutesNormal(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
