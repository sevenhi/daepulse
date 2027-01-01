//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"errors"
	"os"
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
	// Config hashes never return zero hashes.
	cfgH := env.hashConfigInputs()
	for _, h := range cfgH {
		if !hex64.MatchString(h) || h == strings.Repeat("0", 64) {
			t.Fatalf("hashConfigInputs zero hash: %q", h)
		}
	}
}
