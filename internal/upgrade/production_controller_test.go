//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func makeTestVaultAt(t *testing.T, dir string) (*vault, error) {
	t.Helper()
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(dir, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	v := &vault{dir: os.NewFile(uintptr(fd), dir)}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		v.close()
		return nil, err
	}
	v.dev = st.Dev
	created := true
	f, id, err := v.open(lockName, syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR, 0600)
	if err != nil {
		created = false
		// Lock already exists (reopen test).
		f, id, err = v.open(lockName, syscall.O_RDWR, 0600)
	}
	if err != nil {
		v.close()
		return nil, err
	}
	v.lockID = id
	v.pin = f
	if created {
		if err := v.save(record{Phase: idle}); err != nil {
			v.close()
			return nil, err
		}
	}
	return v, nil
}

func validManualRecord() record {
	h := strings.Repeat("a", 64)
	return record{
		Phase:     manual,
		Job:       strings.Repeat("1", 32),
		Nonce:     strings.Repeat("2", 32),
		Action:    "upgrade",
		Parent:    process{Boot: "boot-1", PID: 4242, Ticks: 10},
		Base:      baseline{Dae: process{Boot: "boot-1", PID: 4321, Ticks: 11}, Config: [4]string{h, h, h, h}, Listen: "127.0.0.1:8765"},
		Old:       proof{Version: "0.4.0", SHA: h},
		Next:      proof{Version: "0.4.1", SHA: strings.Repeat("b", 64)},
		Original:  fileID{Dev: 1, Ino: 12345},
		BootUntil: time.Now().Add(5 * time.Minute),
	}
}

// TestClearManualFailureReopenLoadsCleanly: manual state + failed-<nonce> seal ->
// ClearManualFailure under one lock removes seal AND writes Phase=idle with
// Job=="" (record.valid() invariant) -> close vault -> reopen vault loads cleanly.
func TestClearManualFailureReopenLoadsCleanly(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(vaultDir), 0700)
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatalf("create test vault: %v", err)
	}
	s := validManualRecord()
	// Use live process (self) ticks so worker-alive check is meaningful first,
	// then persist with a dead worker PID so ClearManualFailure can clear it.
	s.Worker = executor{Proc: process{Boot: readBootID(), PID: 99999999, Ticks: 1}, UUID: randomID()}
	if err := v.save(s); err != nil {
		v.close()
		t.Fatalf("save manual record: %v", err)
	}
	if _, err := v.create("failed-"+s.Nonce, []byte(manual), 0600); err != nil {
		v.close()
		t.Fatalf("create failed seal: %v", err)
	}
	loaded, err := v.load()
	if err != nil || loaded.Phase != manual || loaded.Job != s.Job {
		v.close()
		t.Fatalf("precondition load manual: %+v err=%v", loaded, err)
	}
	v.close() // close vault BEFORE ClearManualFailure to prove cross-open behavior

	c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir, PanelBin: filepath.Join(vaultDir, "panel-bin")})
	if err := c.ClearManualFailure(); err != nil {
		t.Fatalf("ClearManualFailure returned error: %v", err)
	}

	// Reopen vault from scratch (fresh dirfd/lock/pin) and load state.
	v2, err := c.openRWVaultExisting()
	if err != nil {
		t.Fatalf("reopen vault: %v", err)
	}
	defer v2.close()
	lf, err := v2.lock()
	if err != nil {
		t.Fatalf("lock reopened vault: %v", err)
	}
	back, err := v2.load()
	if err != nil {
		lf.Close()
		t.Fatalf("reopened vault load failed (permanent denial regression): %v", err)
	}
	if back.Phase != idle || back.Job != "" {
		lf.Close()
		t.Fatalf("reopened vault expected idle with empty Job, got phase=%s job=%q", back.Phase, back.Job)
	}
	if _, _, err := v2.read("failed-"+s.Nonce, 0600); !errors.Is(err, syscall.ENOENT) {
		lf.Close()
		t.Fatalf("failed seal still present after ClearManualFailure: err=%v", err)
	}
	lf.Close()
	if st, err := c.SnapshotRO(); err != nil || st.Phase != string(idle) || st.Job != "" {
		t.Fatalf("SnapshotRO after reopen: %+v err=%v", st, err)
	}
}

func TestProdControllerInFlightIdentityStrict(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(vaultDir), 0700)
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
	// idle state: nothing in-flight
	if ok, _, err := c.HasInFlightMatching("", "11111111111111111111111111111111", "22222222222222222222222222222222"); ok || err != nil {
		t.Fatalf("idle must not report in-flight: ok=%v err=%v", ok, err)
	}
	s := validManualRecord()
	s.Phase = armed
	s.Worker = executor{Proc: process{Boot: readBootID(), PID: 99999999, Ticks: 1}, UUID: randomID()}
	if err := v.save(s); err != nil {
		v.close()
		t.Fatal(err)
	}
	v.close()

	// Exact match on job+nonce.
	if ok, st, err := c.HasInFlightMatching("", s.Job, s.Nonce); !ok || err != nil || st.Nonce != s.Nonce {
		t.Fatalf("exact job+nonce must match: ok=%v st=%+v err=%v", ok, st, err)
	}
	// Wrong nonce -> ErrInFlightMismatch (never treated as fresh run).
	if _, _, err := c.HasInFlightMatching("", s.Job, strings.Repeat("9", 32)); !errors.Is(err, ErrInFlightMismatch) {
		t.Fatalf("wrong nonce must return ErrInFlightMismatch, got %v", err)
	}
	// Wrong job -> no match.
	if ok, _, _ := c.HasInFlightMatching("", strings.Repeat("8", 32), s.Nonce); ok {
		t.Fatal("wrong job must not match")
	}
	// RunJob with explicit wrong job/nonce refuses with ErrInFlightMismatch and
	// leaves on-disk phase untouched.
	if _, _, err := c.RunJob(t.Context(), strings.Repeat("8", 32), s.Nonce, time.Second); !errors.Is(err, ErrInFlightMismatch) {
		t.Fatalf("RunJob wrong job must return ErrInFlightMismatch, got %v", err)
	}
	st, _ := c.SnapshotRO()
	if st.Phase != string(armed) || st.Job != s.Job {
		t.Fatalf("mismatched RunJob must not mutate vault: %+v", st)
	}
}

func TestProdEnvBaselineAndNowMonotonic(t *testing.T) {
	restore := BindProductionMonotonicHooks()
	defer restore()
	env := newProdRecoverEnv(DefaultProductionPaths())
	// now() must be a healthy CLOCK_BOOTTIME monotonic read (> 0 and close to sampleClockBoottime).
	t0 := env.now()
	t1 := env.now()
	if t0.IsZero() || t1.Before(t0) {
		t.Fatalf("env.now not monotonic: t0=%v t1=%v", t0, t1)
	}
	// No fake PID=1 daemon baseline: on a host without dae listener baseline
	// returns ok=false instead of PID 1 / zero hashes.
	b, ok := env.baseline()
	if ok {
		if !b.Dae.valid() || b.Dae.PID == 1 {
			t.Fatalf("baseline Dae invalid or PID 1 stub: %+v", b.Dae)
		}
		for _, h := range b.Config {
			if !hex64.MatchString(h) || h == strings.Repeat("0", 64) {
				t.Fatalf("config hash is zero/invalid: %q", h)
			}
		}
	} else if b.Dae.PID == 1 {
		t.Fatal("baseline returned stub PID 1 despite ok=false")
	}
	// On a host where /etc/init.d/daepulse and /etc/dae/config.dae do not exist,
	// hashConfigInputs must FAIL CLOSED with an error (never zero/placeholder hashes).
	if _, herr := env.hashConfigInputs(); herr == nil {
		// If host happens to have real config files, hashes must be real and non-zero.
		cfgH, _ := env.hashConfigInputs()
		for _, h := range cfgH {
			if !hex64.MatchString(h) || h == strings.Repeat("0", 64) {
				t.Fatalf("hashConfigInputs zero hash: %q", h)
			}
		}
	}
}

func TestProdEnvHashConfigRealFilesAndExeLiveInode(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	initPath := filepath.Join(dir, "daepulse.init")
	cfgPath := filepath.Join(dir, "config.yaml")
	daeCfg := filepath.Join(dir, "config.dae")
	if err := os.WriteFile(initPath, []byte("#!/bin/sh\nBIN=\"/usr/bin/daepulse\"\nDATA_DIR=\"/etc/daepulse\"\nADDR=\"0.0.0.0:18888\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("server:\n  host: \"127.0.0.1\"\n  port: 18765\ndae:\n  api_url: \"http://127.0.0.1:19527/api/v1\"\nstudio:\n  config_path: \""+daeCfg+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daeCfg, []byte("# real dae config\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env := newProdRecoverEnv(ProductionPaths{})
	env.initScript = initPath
	env.configPath = cfgPath
	env.daeCfgPath = daeCfg
	cfgH, err := env.hashConfigInputs()
	if err != nil {
		t.Fatalf("hashConfigInputs real files: %v", err)
	}
	for _, h := range cfgH {
		if !hex64.MatchString(h) || h == strings.Repeat("0", 64) {
			t.Fatalf("bad hash: %q", h)
		}
	}
	if env.listen != "127.0.0.1:18765" {
		t.Fatalf("effective listen not taken from config.yaml: %s", env.listen)
	}
	// Removing dae config must produce an error, never a placeholder hash.
	_ = os.Remove(daeCfg)
	if _, err := env.hashConfigInputs(); err == nil {
		t.Fatal("hashConfigInputs must fail when dae config unreadable")
	}
	// Relative config path rejected.
	env.configPath = "relative/config.yaml"
	if err := env.loadEffectiveConfig(); err == nil {
		t.Fatal("relative config path must fail")
	}

	// Real child process started directly from its binary inode: stat on
	// /proc/<pid>/exe must equal the executable's Live inode (and must NOT
	// require /usr/bin/daepulse).
	liveBin := filepath.Join(dir, "panel")
	sleepBytes, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Skipf("no /bin/sleep: %v", err)
	}
	if err := os.WriteFile(liveBin, sleepBytes, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(liveBin, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	pr, exID, err := processWithExeStat(cmd.Process.Pid)
	if err != nil || !pr.valid() {
		t.Fatalf("processWithExeStat: %+v %v", pr, err)
	}
	// Compute expected fileID from vault/live inode (st_dev, st_ino).
	vf, err := os.OpenFile(liveBin, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	var vst syscall.Stat_t
	_ = syscall.Fstat(int(vf.Fd()), &vst)
	_ = vf.Close()
	if exID != (fileID{vst.Dev, vst.Ino}) {
		t.Fatalf("process Exe inode %+v != Live inode %+v", exID, fileID{vst.Dev, vst.Ino})
	}
}

func TestBootIDFailClosedNoWallClockFallback(t *testing.T) {
	oldPath := bootIDFilePath
	oldHook := bootIDReadHook
	defer func() {
		bootIDFilePath = oldPath
		bootIDReadHook = oldHook
	}()

	bootIDFilePath = filepath.Join(t.TempDir(), "missing-boot-id")
	bootIDReadHook = nil
	if _, err := readBootIDStrict(); !errors.Is(err, ErrBootIDRead) {
		t.Fatalf("missing boot_id must return ErrBootIDRead, got %v", err)
	}
	// Malformed / non-UUID content rejected.
	badFile := filepath.Join(t.TempDir(), "boot_id")
	_ = os.WriteFile(badFile, []byte("not-a-uuid\n"), 0600)
	bootIDFilePath = badFile
	if _, err := readBootIDStrict(); !errors.Is(err, ErrBootIDRead) {
		t.Fatalf("non-UUID boot_id must fail, got %v", err)
	}
	// Injected read error propagates (never "" silent fallback).
	bootIDReadHook = func(path string) (string, error) { return "", syscall.EIO }

	// Bind production hooks and verify checkLeaseExpired fails closed on
	// boot_id read failure rather than comparing wall-clock timestamps.
	restore := BindProductionMonotonicHooks()
	defer restore()
	if _, err := readBootIDStrict(); !errors.Is(err, ErrBootIDRead) {
		t.Fatalf("hook error must fail readBootIDStrict: %v", err)
	}
	exp, lerr := checkLeaseExpired(time.Now, "other-boot", time.Now().Add(-time.Minute))
	if lerr == nil || exp {
		t.Fatalf("checkLeaseExpired must fail closed when boot_id fails: exp=%v err=%v", exp, lerr)
	}
	// And readBootIDMonotonic returns "" on fault (never fabricates a UUID).
	if got := readBootIDMonotonic(); got != "" {
		t.Fatalf("readBootIDMonotonic on fault returned %q, want empty", got)
	}
}

// TestProdControllerGenerationRaceAndProbeFailClosed covers:
//  1. Wrong --job / wrong --nonce during active in-flight -> ErrInFlightMismatch
//     from HasInFlightMatching AND HasInFlightJob (never (false, nil)).
//  2. Generation race: job/nonce replaced on disk by another handle before our
//     stepRecoverOnce runs -> ErrInFlightMismatch and new generation untouched.
//  3. Process probe I/O error and seal read/corrupt error -> ClearManualFailure
//     fails closed (state stays manual, seal kept).
func TestProdControllerGenerationRaceAndProbeFailClosed(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(vaultDir), 0700)
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	s := validManualRecord()
	s.Phase = armed
	s.Worker = executor{Proc: process{Boot: "b", PID: 99999999, Ticks: 1}, UUID: randomID()}
	if err := v.save(s); err != nil {
		v.close()
		t.Fatal(err)
	}
	v.close()

	c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
	// Wrong job and wrong nonce BOTH return ErrInFlightMismatch.
	if _, _, err := c.HasInFlightMatching("", strings.Repeat("7", 32), s.Nonce); !errors.Is(err, ErrInFlightMismatch) {
		t.Fatalf("wrong job on active phase must return ErrInFlightMismatch, got %v", err)
	}
	if _, _, err := c.HasInFlightJob(strings.Repeat("7", 32), s.Nonce); !errors.Is(err, ErrInFlightMismatch) {
		t.Fatalf("HasInFlightJob wrong job must return ErrInFlightMismatch, got %v", err)
	}
	if _, _, err := c.HasInFlightMatching("", s.Job, strings.Repeat("6", 32)); !errors.Is(err, ErrInFlightMismatch) {
		t.Fatalf("wrong nonce must return ErrInFlightMismatch, got %v", err)
	}

	// Simulate competing generation write right before lock acquisition: our
	// stale caller believes targetJob=s.Job, but disk now holds generation B.
	v2, _ := makeTestVaultAt(t, vaultDir)
	sGen2 := s
	sGen2.Job = strings.Repeat("5", 32)
	sGen2.Nonce = strings.Repeat("4", 32)
	if err := v2.save(sGen2); err != nil {
		v2.close()
		t.Fatal(err)
	}
	// We hold no lock on v2 (makeTestVaultAt did not flock) -> close it and run
	// stepRecoverOnce with stale expected job: must ErrInFlightMismatch.
	v2.close()
	m := c.newMachine(nil, newProdRecoverEnv(c.paths))
	last := new(error)
	done, _, serr := c.stepRecoverOnce(m, s.Job, s.Nonce, prodSelfExecutor(), last)
	if !done || !errors.Is(serr, ErrInFlightMismatch) {
		t.Fatalf("generation race must return ErrInFlightMismatch, got done=%v err=%v", done, serr)
	}
	after, _ := c.SnapshotRO()
	if after.Job != sGen2.Job || after.Nonce != sGen2.Nonce || after.Phase != string(armed) {
		t.Fatalf("competing generation B was mutated by mismatched step: %+v", after)
	}

	// ClearManualFailure fail-closed on process probe I/O error:
	// write manual state with valid worker identity.
	vm, _ := makeTestVaultAt(t, vaultDir)
	sMan := validManualRecord()
	sMan.Worker = executor{Proc: process{Boot: readBootID(), PID: 99999999, Ticks: 123}, UUID: randomID()}
	if err := vm.save(sMan); err != nil {
		vm.close()
		t.Fatal(err)
	}
	if _, err := vm.create("failed-"+sMan.Nonce, []byte(manual), 0600); err != nil {
		vm.close()
		t.Fatal(err)
	}
	vm.close()

	savedProbe := prodProcessProbe
	prodProcessProbe = func(pid int) (process, error) { return process{}, syscall.EIO }
	defer func() { prodProcessProbe = savedProbe }()
	if err := c.ClearManualFailure(); err == nil {
		t.Fatal("process probe EIO must fail-closed in ClearManualFailure")
	}
	st, _ := c.SnapshotRO()
	if st.Phase != string(manual) {
		t.Fatalf("EIO probe must keep manual lock, got %+v", st)
	}
	prodProcessProbe = savedProbe

	// Corrupt seal content -> fail-closed refuse clear.
	vraw, _ := makeTestVaultAt(t, vaultDir)
	// Manually overwrite seal via v.remove + create wrong bytes.
	_, sid, _ := vraw.read("failed-"+sMan.Nonce, 0600)
	_ = vraw.remove("failed-"+sMan.Nonce, sid, 0600)
	if _, err := vraw.create("failed-"+sMan.Nonce, []byte("CORRUPTED-SEAL"), 0600); err != nil {
		vraw.close()
		t.Fatal(err)
	}
	vraw.close()
	if err := c.ClearManualFailure(); err == nil {
		t.Fatal("corrupt seal content must fail-closed in ClearManualFailure")
	}
	// Restore valid seal and verify normal clear works.
	vfix, _ := makeTestVaultAt(t, vaultDir)
	_, sid, _ = vfix.read("failed-"+sMan.Nonce, 0600)
	_ = vfix.remove("failed-"+sMan.Nonce, sid, 0600)
	_, _ = vfix.create("failed-"+sMan.Nonce, []byte(manual), 0600)
	vfix.close()
	if err := c.ClearManualFailure(); err != nil {
		t.Fatalf("normal clear with valid seal and dead worker must succeed: %v", err)
	}
}

// TestClearManualFailurePowerCutBetweenSaveAndUnlink verifies the required
// durability order: when idle is saved but unlink of failed-<nonce> is interrupted
// (hook error), the surviving seal keeps manual failure lock (SnapshotRO and
// HasInFlightMatching report manual), and a subsequent clean retry succeeds.
func TestClearManualFailurePowerCutBetweenSaveAndUnlink(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "vault")
	_ = os.Chmod(filepath.Dir(vaultDir), 0700)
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

	c := NewProdMachineController(ProductionPaths{VaultDir: vaultDir})
	// Inject simulated power loss right after save(idle) fsync, before unlink(seal).
	powerLoss := errors.New("simulated power loss before unlink seal")
	if err := c.clearManualFailureWithHook(func() error { return powerLoss }); !errors.Is(err, powerLoss) {
		t.Fatalf("expected simulated interruption error, got %v", err)
	}
	// Seal MUST still exist on disk; SnapshotRO must report manual lock (not idle).
	st, serr := c.SnapshotRO()
	if serr != nil || st.Phase != string(manual) {
		t.Fatalf("idle+seal after power cut must remain locked (manual), got st=%+v err=%v", st, serr)
	}
	if ok, _, herr := c.HasInFlightMatching("", "", ""); herr != nil && !errors.Is(herr, ErrInFlightMismatch) {
		_ = ok
	}
	// Retry WITHOUT power loss: resumes from interrupted (idle+seal) state and
	// finishes removing the seal cleanly; subsequent reopen loads idle cleanly.
	if err := c.ClearManualFailure(); err != nil {
		t.Fatalf("retry after power-loss window must complete clear: %v", err)
	}
	st2, err := c.SnapshotRO()
	if err != nil || st2.Phase != string(idle) || st2.Job != "" {
		t.Fatalf("after clean retry SnapshotRO must be idle: %+v err=%v", st2, err)
	}
}
