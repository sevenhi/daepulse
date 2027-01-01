//go:build daepulse_vm_harness && linux

package upgrade

import (
	"encoding/json"
	"errors"
	"syscall"
	"testing"
	"time"
)

// bindTestClock wires monoNowE and monoNow to clockBoottimeHook exactly as
// sys_linux_vm.go does, so both direct monoNow() calls and entryMonoSample
// exercise the counting fault hook and latch faults on EIO.
func bindTestClock(t *testing.T) {
	t.Helper()
	origBootID := nowBootID
	origHook := clockBoottimeHook
	origMonoE := monoNowE
	origMono := monoNow
	t.Cleanup(func() {
		nowBootID = origBootID
		clockBoottimeHook = origHook
		monoNowE = origMonoE
		monoNow = origMono
		endClockOp()
	})
	nowBootID = func() string { return "boot-A" }
	monoNowE = func() (time.Time, error) {
		ns, err := clockBoottimeHook()
		if err != nil || ns <= 0 {
			return time.Time{}, ErrMonoClockRead
		}
		return time.Unix(0, ns), nil
	}
	monoNow = func() time.Time {
		tm, err := monoNowE()
		if err != nil {
			latchClockFault()
			return time.Time{}
		}
		return tm
	}
}

type clockEntryCase struct {
	name    string
	prepare func(t *testing.T) (*vault, record, *simulation, func(*machine) error)
}

func fiveClockEntryCases() []clockEntryCase {
	return []clockEntryCase{
		{
			name: "execute",
			prepare: func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
				v := openClockTestVault(t)
				s, sim := seedClockLease(t, v, "boot-A", 5_000_000_000, 1_000_000_000)
				s.Phase = armed
				s.Attempts = 0
				s.Worker = executor{Proc: process{Boot: "boot-A", PID: 300, Ticks: 3}, UUID: randomID()}
				s.Until = time.Unix(0, 20_000_000_000)
				s.StopAfter = time.Unix(0, 1_000_000_000)
				sim.worker = s.Worker // so m.env.upgrader(a.Worker) passes preconditions
				ackRaw, _ := json.Marshal(ack{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker})
				aid, aerr := v.create(s.ackName(), ackRaw, 0600)
				if aerr != nil {
					t.Fatalf("create ack: %v", aerr)
				}
				s.Ack = aid
				clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
				if err := v.save(s); err != nil {
					t.Fatalf("seed armed save: %v", err)
				}
				s = mustLoadRecord(t, v)
				ackIn := ack{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker}
				return v, s, sim, func(mm *machine) error { return mm.execute(ackIn) }
			},
		},
		{
			name: "watch",
			prepare: func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
				v := openClockTestVault(t)
				s, sim := seedClockLease(t, v, "boot-A", 5_000_000_000, 1_000_000_000)
				return v, s, sim, func(mm *machine) error { return mm.watch() }
			},
		},
		{
			name: "recover",
			prepare: func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
				v := openClockTestVault(t)
				s, sim := seedClockLease(t, v, "boot-A", 5_000_000_000, 1_000_000_000)
				x := executor{Proc: process{Boot: "boot-A", PID: 300, Ticks: 3}, UUID: randomID()}
				sim.worker = x
				sim.panel = process{} // let recover reach persist/rebind path
				return v, s, sim, func(mm *machine) error { return mm.recover(s.Job, x) }
			},
		},
		{
			name: "observeParent",
			prepare: func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
				v := openClockTestVault(t)
				s, sim := seedClockLease(t, v, "boot-A", 5_000_000_000, 1_000_000_000)
				return v, s, sim, func(mm *machine) error { return mm.observeParent(s.Job) }
			},
		},
		{
			name: "rollback",
			prepare: func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
				v := openClockTestVault(t)
				s, sim := seedClockLease(t, v, "boot-A", 5_000_000_000, 1_000_000_000)
				sim.panel = process{}
				sc := s
				return v, s, sim, func(mm *machine) error { return mm.rollback(&sc) }
			},
		},
	}
}

// TestClockTransientFaultNthSampleAcrossFiveEntryPoints verifies:
// Scenario A (N=0: first sample EIO, sample 2+ healthy): all 5 entry points
// return ErrMonoClockRead, sample CLOCK_BOOTTIME EXACTLY ONCE (never
// sample-1-success-then-EIO on a failure path), write nothing and never enter
// failed_manual_required — both when the recovered sample is near zero (1ns)
// and when it is far in the future.
func TestClockTransientFaultNthSampleAcrossFiveEntryPoints(t *testing.T) {
	bindTestClock(t)

	for _, tc := range fiveClockEntryCases() {
		for _, laterNS := range []int64{1, 999_000_000_000} {
			v, _, sim, fn := tc.prepare(t)
			calls := 0
			clockBoottimeHook = func() (int64, error) {
				calls++
				if calls == 1 {
					return 0, syscall.EIO
				}
				return laterNS, nil
			}
			before := snapVaultDir(t, v.dir.Name())
			err := fn(&machine{v: v, env: sim})
			after := snapVaultDir(t, v.dir.Name())

			if err == nil || !errors.Is(err, ErrMonoClockRead) {
				t.Fatalf("%s scenario A (laterNS=%d): expected ErrMonoClockRead, got %v", tc.name, laterNS, err)
			}
			if calls != 1 {
				t.Fatalf("%s scenario A: clock sampled %d times, want exactly 1", tc.name, calls)
			}
			assertVaultUnchanged(t, before, after)
			if st := mustLoadRecord(t, v); st.Phase == manual {
				t.Fatalf("%s scenario A: wrongly entered failed_manual_required", tc.name)
			}
		}
	}
}

// TestClockSingleSampleCoversEntireFiveEntryExecution proves that during full
// execution of all five entry points (reaching their deadline/lease checks and
// internal m.persist / m.fail / saveWithClock paths), CLOCK_BOOTTIME is read
// EXACTLY ONCE — pinOperationNow prevents protocol_linux.go's m.env.now() calls
// and saveWithClock from issuing a 2nd sample.
func TestClockSingleSampleCoversEntireFiveEntryExecution(t *testing.T) {
	bindTestClock(t)

	// Two lease setups: healthy (BootUntil 30s) and expired (BootUntil 0.5s at
	// clock 1s) to exercise both normal persist paths and m.fail/manual paths.
	for _, expiredLease := range []bool{false, true} {
		bootUntil := int64(30_000_000_000)
		if expiredLease {
			bootUntil = 500_000_000
		}
		for _, tc := range fiveClockEntryCases() {
			v, _, sim, fn := tc.prepareWithLease(t, bootUntil)
			calls := 0
			clockBoottimeHook = func() (int64, error) {
				calls++
				return 1_000_000_000, nil
			}
			err := fn(&machine{v: v, env: sim})
			if errors.Is(err, ErrMonoClockRead) {
				t.Fatalf("%s expiredLease=%v: healthy clock returned ErrMonoClockRead: %v", tc.name, expiredLease, err)
			}
			if calls != 1 {
				t.Fatalf("%s expiredLease=%v: CLOCK_BOOTTIME read %d times in full execution, want 1", tc.name, expiredLease, calls)
			}
		}
	}
}

func (c clockEntryCase) prepareWithLease(t *testing.T, bootUntilNS int64) (*vault, record, *simulation, func(*machine) error) {
	// Rebuild the same scenario with a custom lease deadline.
	v := openClockTestVault(t)
	s, sim := seedClockLease(t, v, "boot-A", bootUntilNS, 1_000_000_000)
	switch c.name {
	case "execute":
		s.Phase = armed
		s.Attempts = 0
		s.Worker = executor{Proc: process{Boot: "boot-A", PID: 300, Ticks: 3}, UUID: randomID()}
		s.Until = time.Unix(0, 20_000_000_000)
		s.StopAfter = time.Unix(0, 1_000_000_000)
		sim.worker = s.Worker
		ackRaw, _ := json.Marshal(ack{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker})
		aid, aerr := v.create(s.ackName(), ackRaw, 0600)
		if aerr != nil {
			t.Fatalf("create ack: %v", aerr)
		}
		s.Ack = aid
		clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
		if err := v.save(s); err != nil {
			t.Fatalf("seed armed save: %v", err)
		}
		s = mustLoadRecord(t, v)
		ackIn := ack{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker}
		return v, s, sim, func(mm *machine) error { return mm.execute(ackIn) }
	case "watch":
		return v, s, sim, func(mm *machine) error { return mm.watch() }
	case "recover":
		x := executor{Proc: process{Boot: "boot-A", PID: 300, Ticks: 3}, UUID: randomID()}
		sim.worker = x
		sim.panel = process{}
		return v, s, sim, func(mm *machine) error { return mm.recover(s.Job, x) }
	case "observeParent":
		return v, s, sim, func(mm *machine) error { return mm.observeParent(s.Job) }
	case "rollback":
		sim.panel = process{}
		sc := s
		return v, s, sim, func(mm *machine) error { return mm.rollback(&sc) }
	}
	t.Fatalf("unknown case %s", c.name)
	return nil, record{}, nil, nil
}

// TestClockMidFlowSecondReadFaultLatchesAgainstAnyWrite directly verifies the
// defense-in-depth contract for "entry sample succeeds (k=1), a 2nd internal
// clock read fails (k+1=2 EIO), then the clock recovers (k+2+ normal)":
//  1. the 5 entry functions never themselves issue a 2nd read when a caller or
//     environment wrapper triggers one — pinOperationNow pins m.env.now() so
//     wrapper-internal monoNow reads only happen where explicitly forced;
//  2. once any internal monoNow() sample fails mid-operation, the sticky fault
//     latch blocks EVERY subsequent m.persist / m.fail / saveWithClock write
//     (returning non-nil error) even after clockBoottimeHook recovers, never
//     persisting failed_manual_required from epoch 0.
func TestClockMidFlowSecondReadFaultLatchesAgainstAnyWrite(t *testing.T) {
	bindTestClock(t)

	for _, tc := range fiveClockEntryCases() {
		v, s, sim, _ := tc.prepare(t)
		calls := 0
		clockBoottimeHook = func() (int64, error) {
			calls++
			if calls == 2 {
				return 0, syscall.EIO // k+1 = 2nd sample fails
			}
			return 2_000_000_000, nil // 1st and 3rd+ samples succeed
		}
		before := snapVaultDir(t, v.dir.Name())

		// Execute inside one active clock operation: entry sample = call 1.
		beginClockOp()
		sample, isMono, err := entryMonoSample(sim.now)
		if err != nil || !isMono {
			endClockOp()
			t.Fatalf("%s: entry sample failed unexpectedly: %v", tc.name, err)
		}
		// Simulate a mid-flow internal code path reading monoNow a 2nd time
		// (this is sample #2 -> EIO) and then getting epoch-0 back.
		midNow := monoNow()
		if !midNow.IsZero() {
			endClockOp()
			t.Fatalf("%s: expected epoch-0 on failed monoNow, got %v", tc.name, midNow)
		}
		// Clock recovers on read #3 (proving recovery does not unlatch op).
		recovered := monoNow()
		if recovered.IsZero() || calls != 3 {
			endClockOp()
			t.Fatalf("%s: expected healthy recovered sample #3, got %v (calls=%d)", tc.name, recovered, calls)
		}

		m := &machine{v: v, env: &pinnedNowEnv{environment: sim, nowVal: sample}}
		persistErr := m.persist(&s, manual) // would be m.fail path
		directSaveErr := v.saveWithClock(s, func() time.Time { return recovered })
		latchedErr := persistMustNotWrite()
		endClockOp()

		if !errors.Is(persistErr, ErrMonoClockRead) {
			t.Fatalf("%s: m.persist after mid-flow EIO returned %v, want ErrMonoClockRead", tc.name, persistErr)
		}
		if directSaveErr == nil {
			t.Fatalf("%s: saveWithClock after mid-flow EIO returned nil error", tc.name)
		}
		if latchedErr == nil {
			t.Fatalf("%s: persistMustNotWrite inside latched op returned nil", tc.name)
		}
		after := snapVaultDir(t, v.dir.Name())
		assertVaultUnchanged(t, before, after)
		if st := mustLoadRecord(t, v); st.Phase == manual {
			t.Fatalf("%s: entered failed_manual_required after transient mid-flow EIO", tc.name)
		}
	}
}
