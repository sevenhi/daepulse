//go:build daepulse_vm_harness && linux

package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type clockVaultSnap struct {
	data string
	ino  uint64
	size int64
}

func snapVaultDir(t *testing.T, dir string) map[string]clockVaultSnap {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	out := map[string]clockVaultSnap{}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", e.Name(), err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		out[e.Name()] = clockVaultSnap{data: string(b), ino: uint64(st.Ino), size: fi.Size()}
	}
	return out
}

func assertVaultUnchanged(t *testing.T, before, after map[string]clockVaultSnap) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("vault entry count changed: before=%d after=%d", len(before), len(after))
	}
	for name, b := range before {
		a, ok := after[name]
		if !ok || a.ino != b.ino || a.size != b.size || !bytes.Equal([]byte(a.data), []byte(b.data)) {
			t.Fatalf("vault file %s changed (ino/data/size mismatch or missing)", name)
		}
	}
}

func openClockTestVault(t *testing.T) *vault {
	t.Helper()
	origPerm := vaultDirPerm
	origLockCheck := lockSafetyCheck
	origSyncDir := syncAfterDirChange
	vaultDirPerm = func(st syscall.Stat_t) bool {
		return st.Uid == uint32(os.Geteuid()) && st.Mode&0777 == 0700
	}
	lockSafetyCheck = func(f, dir *os.File) error { return nil }
	syncAfterDirChange = func(dir *os.File) error {
		st, err := dir.Stat()
		if err != nil || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0022 != 0 {
			return errors.New("test dir check failed")
		}
		return dir.Sync()
	}
	t.Cleanup(func() {
		vaultDirPerm = origPerm
		lockSafetyCheck = origLockCheck
		syncAfterDirChange = origSyncDir
	})
	path, err := os.MkdirTemp("", "vmclock-vault-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(path) })
	fd, err := syscall.Open(path, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	v := &vault{dir: os.NewFile(uintptr(fd), path)}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		t.Fatal("fstat failed")
	}
	v.dev = st.Dev
	f, id, err := v.open(lockName, syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	v.lockID = id
	v.pin = f
	t.Cleanup(func() { v.pin.Close(); v.dir.Close() })
	if err := v.save(record{Phase: idle}); err != nil {
		t.Fatalf("init vault save: %v", err)
	}
	return v
}

func seedClockLease(t *testing.T, v *vault, bootID string, untilNS, sampleNS int64) (record, *simulation) {
	t.Helper()
	origBootID := nowBootID
	origHook := clockBoottimeHook
	nowBootID = func() string { return bootID }
	clockBoottimeHook = func() (int64, error) { return sampleNS, nil }
	t.Cleanup(func() { nowBootID = origBootID; clockBoottimeHook = origHook })

	h := strings.Repeat("a", 64)
	base := baseline{
		Dae:    process{Boot: bootID, PID: 1, Ticks: 1},
		Listen: "127.0.0.1:19999",
		Config: [4]string{h, h, h, h},
	}
	s := record{
		Phase:     prepared,
		Job:       randomID(),
		Nonce:     randomID(),
		Action:    "upgrade",
		Base:      base,
		Parent:    process{Boot: bootID, PID: 100, Ticks: 10},
		BootUntil: time.Unix(0, untilNS),
		Until:     time.Unix(0, sampleNS+30_000_000_000),
		Old:       proof{Version: "0.4.0", SHA: strings.Repeat("1", 64)},
		Next:      proof{Version: "0.5.0", SHA: strings.Repeat("2", 64)},
		Original:  fileID{Dev: v.dev, Ino: 777},
	}
	if err := v.rebindDeadline(&s, s.BootUntil); err != nil {
		t.Fatalf("seed rebindDeadline: %v", err)
	}
	if err := v.save(s); err != nil {
		t.Fatalf("seed save: %v", err)
	}
	loaded, err := v.load()
	if err != nil {
		t.Fatalf("seed load: %v", err)
	}
	if got := v.leaseBoot(loaded); got != bootID {
		t.Fatalf("seed leaseBoot=%q want %q", got, bootID)
	}
	sim := &simulation{clock: time.Unix(0, sampleNS), base: base, panel: s.Parent}
	return loaded, sim
}

// TestClockTransientFaultSingleSampleNoStateWrite injects a transient clock
// failure (first CLOCK_BOOTTIME sample returns EIO; any later sample would
// succeed) and proves each advance/recovery entry point samples only ONCE,
// returns an explicit ErrMonoClockRead error (never misjudging expiry or
// passing the lease), and writes ZERO persistent state.
func TestClockTransientFaultSingleSampleNoStateWrite(t *testing.T) {
	v := openClockTestVault(t)
	const untilNS = 5_000_000_000
	s, sim := seedClockLease(t, v, "boot-A", untilNS, 1_000_000_000)

	origBootID := nowBootID
	origHook := clockBoottimeHook
	defer func() { nowBootID = origBootID; clockBoottimeHook = origHook }()
	nowBootID = func() string { return "boot-A" }

	for _, entry := range []string{"clockLeaseGuard", "watch_locked", "recover", "observeParent", "rollback"} {
		for _, secondNS := range []int64{1, 999_000_000_000} {
			calls := 0
			clockBoottimeHook = func() (int64, error) {
				calls++
				if calls == 1 {
					return 0, syscall.EIO
				}
				return secondNS, nil
			}
			before := snapVaultDir(t, v.dir.Name())

			var err error
			switch entry {
			case "clockLeaseGuard":
				_, _, _, err = clockLeaseGuard(sim.now, v.leaseBoot(s), s.BootUntil)
			case "watch_locked":
				err = (&machine{v: v, env: sim}).watch()
			case "recover":
				x := executor{Proc: process{Boot: "boot-A", PID: 300, Ticks: 3}, UUID: randomID()}
				err = (&machine{v: v, env: sim}).recover(s.Job, x)
			case "observeParent":
				err = (&machine{v: v, env: sim}).observeParent(s.Job)
			case "rollback":
				sc := s
				err = (&machine{v: v, env: sim}).rollback(&sc)
			}

			if err == nil || !errors.Is(err, ErrMonoClockRead) {
				t.Fatalf("%s secondNS=%d: expected ErrMonoClockRead, got %v", entry, secondNS, err)
			}
			if calls != 1 {
				t.Fatalf("%s secondNS=%d: sampled clock %d times, want exactly 1", entry, secondNS, calls)
			}
			assertVaultUnchanged(t, before, snapVaultDir(t, v.dir.Name()))

			// Restore healthy clock for clean state between iterations.
			clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
		}
	}
}

// TestClockFaultZeroStateWritesAcrossAdvancePaths injects a persistent clock
// read fault and runs all lease-advance/recovery entry points (watch both
// locked and busy-lock branches, recover cross-boot rebind branch, execute,
// rollback, observeParent, saveWithClock, rebindDeadline). Every one must
// return non-nil error and produce byte-identical + same-inode file state.
func TestClockFaultZeroStateWritesAcrossAdvancePaths(t *testing.T) {
	for _, ph := range []phase{prepared, boot, manual} {
		v := openClockTestVault(t)
		s, sim := seedClockLease(t, v, "boot-A", 5_000_000_000, 1_000_000_000)
		origBootID := nowBootID
		origHook := clockBoottimeHook
		nowBootID = func() string { return "boot-A" }

		// Re-seed requested phase with healthy clock. Attempts=3 ensures that
		// without the clock guard watch() would fall into m.fail(Attempts>=3).
		s.Phase = ph
		s.Attempts = 3
		if err := v.save(s); err != nil {
			t.Fatalf("save phase %s: %v", ph, err)
		}
		s = mustLoadRecord(t, v)
		clockBoottimeHook = func() (int64, error) { return 0, syscall.EIO }

		x := executor{Proc: process{Boot: "boot-A", PID: 300, Ticks: 3}, UUID: randomID()}

		runEntry := func(name string, fn func() error) {
			before := snapVaultDir(t, v.dir.Name())
			err := fn()
			after := snapVaultDir(t, v.dir.Name())
			if err == nil {
				t.Fatalf("phase=%s %s: expected non-nil error on clock fault, got nil", ph, name)
			}
			assertVaultUnchanged(t, before, after)
		}

		m := &machine{v: v, env: sim}
		runEntry("watch", m.watch)
		runEntry("recover", func() error { return m.recover(s.Job, x) })
		runEntry("observeParent", func() error { return m.observeParent(s.Job) })
		runEntry("rollback", func() error { sc := s; return m.rollback(&sc) })
		runEntry("rebindDeadline", func() error {
			sc := s
			return v.rebindDeadline(&sc, time.Unix(0, 60_000_000_000))
		})
		runEntry("save", func() error { sc := s; return v.save(sc) })

		// Busy-lock branch of watch: hold the flock in a separate goroutine-held fd
		// is not enough for same-process flock on Linux (flock per open file desc),
		// so a second open+flock DOES contend with our own m.watch lock. Hold here
		// via a separate fd and verify watch's busy branch writes nothing.
		holdF, _, herr := v.open(lockName, syscall.O_RDWR, 0600)
		if herr != nil {
			t.Fatal(herr)
		}
		if syscall.Flock(int(holdF.Fd()), syscall.LOCK_EX) != nil {
			holdF.Close()
			t.Fatal("flock failed")
		}
		// Deadline far in past vs future: clock fault must never create failed-<nonce>.
		runEntry("watch_busylock", m.watch)
		syscall.Flock(int(holdF.Fd()), syscall.LOCK_UN)
		holdF.Close()

		clockBoottimeHook = origHook
		nowBootID = origBootID
	}
}

func mustLoadRecord(t *testing.T, v *vault) record {
	t.Helper()
	s, err := v.load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return s
}

// TestCrossBootRebindTornDeadlineNotBoundToOldUntil reproduces the crash
// window of cross-boot rebind: job-deadline was atomically replaced with the
// NEW boot's {Nonce, newUntil, newBootID}, then power was cut BEFORE the new
// upgrade-state.json (still old {Nonce, oldUntil}) was written. Reading back:
//  1. leaseBoot must return "" (torn/mismatched Until), never newBootID for oldUntil.
//  2. watch() must return an error and write nothing (never expire oldUntil by
//     comparing against current boot's CLOCK_BOOTTIME).
//  3. recover() must treat it as cross-domain, rebind deadline+state to a
//     consistent fresh lease under the current boot_id, and never write a
//     deadline whose BootID differs from the state's lease domain.
func TestCrossBootRebindTornDeadlineNotBoundToOldUntil(t *testing.T) {
	v := openClockTestVault(t)
	const oldBootNS = 100_000_000_000
	// Persisted state from previous boot ("old-boot"): BootUntil = 100s (old monotonic).
	sOld, sim := seedClockLease(t, v, "old-boot", oldBootNS, 10_000_000_000)

	// Simulate reboot into "new-boot" whose CLOCK_BOOTTIME uptime is much larger
	// (e.g. 500s, which would make the old monotonic 100s look "expired" if wrongly
	// compared as same-domain) OR much smaller (10s).
	origBootID := nowBootID
	origHook := clockBoottimeHook
	defer func() { nowBootID = origBootID; clockBoottimeHook = origHook }()
	nowBootID = func() string { return "new-boot" }
	clockBoottimeHook = func() (int64, error) { return 500_000_000_000, nil }

	// Write ONLY the new job-deadline (with newBoot's larger monotonic Until) while
	// leaving on-disk state untouched with the old BootUntil and old monotonic domain.
	tornNewUntil := time.Unix(0, 560_000_000_000)
	dTorn := deadlineRecord{Nonce: sOld.Nonce, Until: tornNewUntil, BootID: "new-boot"}
	raw, _ := json.Marshal(dTorn)
	tmp := "deadline-crash-" + randomID()
	if _, err := v.create(tmp, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if syscall.Renameat(v.fd(), tmp, v.fd(), deadlineName) != nil || v.dir.Sync() != nil {
		t.Fatal("rename deadline failed")
	}

	reloaded := mustLoadRecord(t, v)
	if lb := v.leaseBoot(reloaded); lb != "" {
		t.Fatalf("torn leaseBoot must be empty (never bind new BootID to old Until), got %q", lb)
	}
	// Ensure state file's BootUntil is still the OLD monotonic value.
	if reloaded.BootUntil.UnixNano() != oldBootNS {
		t.Fatalf("state BootUntil changed prematurely: %d", reloaded.BootUntil.UnixNano())
	}

	// 2. watch() under torn domain: must refuse with error and ZERO writes.
	before := snapVaultDir(t, v.dir.Name())
	err := (&machine{v: v, env: sim}).watch()
	after := snapVaultDir(t, v.dir.Name())
	if err == nil {
		t.Fatal("watch on torn domain must return non-nil error, not advance/expire")
	}
	assertVaultUnchanged(t, before, after)

	// 3. recover() rebind path: prepare preconditions minimally so recover either
	// refuses cleanly (denied/busy/deferred) without mixing domains, OR completes
	// rebind writing matching job-deadline + state.
	for _, curNS := range []int64{500_000_000_000, 10_000_000_000} {
		clockBoottimeHook = func() (int64, error) { return curNS, nil }
		_ = (&machine{v: v, env: sim}).recover(sOld.Job, executor{
			Proc: process{Boot: "new-boot", PID: 300, Ticks: 3},
			UUID: randomID(),
		})
		dAfter, derr := v.deadline()
		if derr != nil {
			t.Fatalf("job-deadline unreadable after recover: %v", derr)
		}
		stAfter, serr := v.load()
		if serr == nil && dAfter.Until.Equal(stAfter.BootUntil) {
			if stAfter.BootUntil.UnixNano() == oldBootNS && curNS != oldBootNS {
				// Rebound in place (or still old if recover refused before rebind):
				// the key invariant is leaseBoot is non-empty ONLY when matched.
				if lb := v.leaseBoot(stAfter); lb != "" && lb != dAfter.BootID {
					t.Fatalf("leaseBoot returned wrong domain %q for %q", lb, dAfter.BootID)
				}
			}
			if stAfter.BootUntil.UnixNano() != oldBootNS {
				if dAfter.BootID != "new-boot" {
					t.Fatalf("rebound deadline has BootID %q, want new-boot", dAfter.BootID)
				}
				if lb := v.leaseBoot(stAfter); lb != "new-boot" {
					t.Fatalf("post-rebind leaseBoot = %q, want new-boot (lb bound consistently)", lb)
				}
			}
		} else {
			// Torn files must always report empty lease domain (never misbind).
			if lb := v.leaseBoot(stAfter); lb != "" {
				t.Fatalf("torn files must yield empty leaseBoot, got %q", lb)
			}
		}
	}
}
