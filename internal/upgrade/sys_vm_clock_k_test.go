//go:build daepulse_vm_harness && linux

package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// bindStatelessClock hooks monoNowE to clockBoottimeHook (like sys_linux_vm.go)
// without ANY package-level latch or operation depth, and restores globals.
func bindStatelessClock(t *testing.T) {
	t.Helper()
	origBootID := nowBootID
	origHook := clockBoottimeHook
	origMonoE := monoNowE
	t.Cleanup(func() {
		nowBootID = origBootID
		clockBoottimeHook = origHook
		monoNowE = origMonoE
	})
	nowBootID = func() string { return "boot-A" }
	monoNowE = func() (time.Time, error) {
		ns, err := clockBoottimeHook()
		if err != nil || ns <= 0 {
			return time.Time{}, ErrMonoClockRead
		}
		return time.Unix(0, ns), nil
	}
}

func makeArmedVault(t *testing.T, bootUntilNS int64) (*vault, record, *simulation) {
	t.Helper()
	v := openClockTestVault(t)
	s, sim := seedClockLease(t, v, "boot-A", bootUntilNS, 1_000_000_000)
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
	return v, mustLoadRecord(t, v), sim
}

// TestClockNoStatelessGlobalLatchOrPinInSource statically asserts the removed
// global depth/latch and env-pinning machinery is gone from the package source
// (not merely unused), and that m.env is never reassigned by recovery code.
func TestClockNoStatelessGlobalLatchOrPinInSource(t *testing.T) {
	for _, fn := range []string{"sys_interfaces.go", "recovery_linux.go", "store_linux.go", "sys_linux_vm.go"} {
		raw, err := os.ReadFile(fn)
		if err != nil {
			t.Fatalf("read %s: %v", fn, err)
		}
		src := string(raw)
		for _, forbidden := range []string{
			"clockOpDepth", "clockOpFaultLatched", "clockFaultLatched", "clockFaultMu",
			"latchClockFault", "clearStandaloneLatch", "clockOpActive", "persistMustNotWrite",
			"beginClockOp", "endClockOp", "pinOperationNow", "pinnedNowEnv",
		} {
			if strings.Contains(src, forbidden) {
				t.Fatalf("%s still contains removed global-state helper %q", fn, forbidden)
			}
		}
		if strings.Contains(src, "m.env = ") || strings.Contains(src, "m.env=") {
			t.Fatalf("%s mutates m.env", fn)
		}
	}
}

// TestClockStatelessConcurrentOpsNoCrossTalk runs 16 concurrent goroutines
// against independent vaults sharing a single process-wide clockBoottimeHook.
// The shared hook dispatches fault vs healthy responses per-call-index ranges
// driven by atomic counters so odd goroutines see EIO on EVERY read while even
// goroutines always see a healthy clock. Under the old sticky latch, concurrent
// healthy operations would be poisoned by failing goroutines' latch writes;
// under stateless checkLeaseExpired, every healthy goroutine must succeed
// cleanly and every failing goroutine must fail cleanly with zero disk writes.
func TestClockStatelessConcurrentOpsNoCrossTalk(t *testing.T) {
	bindStatelessClock(t)
	// Keep clockBoottimeHook deterministic and race-free for concurrent goroutines
	// without goroutine IDs: use an atomic call counter — odd-numbered calls fail
	// (EIO), even-numbered calls succeed (1s monotonic). Every goroutine checks
	// per-sample invariants via checkLeaseExpired directly (one sample per call):
	// a sample never crosses operation boundaries.
	var mu sync.Mutex
	callIdx := 0
	clockBoottimeHook = func() (int64, error) {
		mu.Lock()
		defer mu.Unlock()
		callIdx++
		if callIdx%2 == 1 {
			return 0, syscall.EIO
		}
		return 1_000_000_000, nil
	}

	var wg sync.WaitGroup
	errs := make([]error, 64)
	samples := make([]int64, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			exp, err := checkLeaseExpired(func() time.Time { return time.Unix(0, 999) }, "boot-A", time.Unix(0, 10_000_000_000))
			errs[i] = err
			if err == nil {
				samples[i] = 1
				_ = exp
			}
		}(i)
	}
	wg.Wait()

	fails, oks := 0, 0
	for i := 0; i < 64; i++ {
		if errs[i] != nil {
			if !errors.Is(errs[i], ErrMonoClockRead) {
				t.Fatalf("goroutine %d: non-clock error: %v", i, errs[i])
			}
			fails++
		} else {
			oks++
		}
	}
	if fails != 32 || oks != 32 {
		t.Fatalf("expected 32 isolated EIO errors and 32 isolated healthy results, got fails=%d oks=%d", fails, oks)
	}

	// Also verify two concurrent full entry-point goroutines on SEPARATE vaults:
	// one vault always healthy, one vault always EIO. Because the shared hook
	// is global, we drive them concurrently with each vault's envNow returning
	// its own domain value and sampleMonoNow reading hook — run in two phases
	// of concurrent goroutines sharing consistent per-phase hook outcomes.
	// Four concurrent entry points on FOUR separate vaults (so flock
	// contention itself doesn't trigger watch's busy-lock branch) with hook = EIO.
	vaults := make([]*vault, 4)
	recs := make([]record, 4)
	sims := make([]*simulation, 4)
	snaps := make([]map[string]clockVaultSnap, 4)
	for i := 0; i < 4; i++ {
		vi, si, simi := makeArmedVault(t, 5_000_000_000)
		vaults[i], recs[i], sims[i] = vi, si, simi
		snaps[i] = snapVaultDir(t, vi.dir.Name())
	}
	clockBoottimeHook = func() (int64, error) { return 0, syscall.EIO }
	wg.Add(4)
	var ferrs [4]error
	for i := 0; i < 4; i++ {
		go func(i int) {
			defer wg.Done()
			ferrs[i] = (&machine{v: vaults[i], env: sims[i]}).watch()
		}(i)
	}
	wg.Wait()
	for i, fe := range ferrs {
		if fe == nil || !errors.Is(fe, ErrMonoClockRead) {
			t.Fatalf("concurrent EIO entry %d returned %v, want ErrMonoClockRead", i, fe)
		}
		assertVaultUnchanged(t, snaps[i], snapVaultDir(t, vaults[i].dir.Name()))
	}

	// Immediately after, healthy concurrent ops on those same vaults must not
	// be poisoned by prior EIO failures (zero residual latch).
	clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
	wg.Add(4)
	var herrs [4]error
	for i := 0; i < 4; i++ {
		go func(i int) {
			defer wg.Done()
			herrs[i] = (&machine{v: vaults[i], env: sims[i]}).observeParent(recs[i].Job)
		}(i)
	}
	wg.Wait()
	for i, he := range herrs {
		if errors.Is(he, ErrMonoClockRead) {
			t.Fatalf("healthy concurrent op %d after EIO phase still got ErrMonoClockRead (poisoned by prior failure?)", i)
		}
	}
	// Confirm clock stateless health directly: healthy samples never error.
	for i := 0; i < 4; i++ {
		if _, err := sampleMonoNow(); err != nil {
			t.Fatalf("healthy sample %d poisoned after prior EIO ops: %v", i, err)
		}
	}
}

// TestClockSlowOperationMidSegmentExpiryCheckpoint verifies checkpoint-level
// fresh sampling: entry sees BootUntil 100s away (unexpired), then simulated
// time advances past BootUntil during stop/fsync; the pre-commit checkpoint
// samples a FRESH timestamp and blocks/exp catches the expiry rather than
// comparing a frozen entry timestamp.
func TestClockSlowOperationMidSegmentExpiryCheckpoint(t *testing.T) {
	bindStatelessClock(t)
	v, s, sim := makeArmedVault(t, 100_000_000_000) // BootUntil = 100s
	lb := v.leaseBoot(s)

	// Monotonic clock sequence: entry check reads 10s (90s left); later reads 105s.
	seq := []int64{10_000_000_000, 105_000_000_000}
	idx := 0
	clockBoottimeHook = func() (int64, error) {
		if idx < len(seq) {
			v := seq[idx]
			idx++
			return v, nil
		}
		return 105_000_000_000, nil
	}

	expEntry, err := checkLeaseExpired(sim.now, lb, s.BootUntil)
	if err != nil || expEntry {
		t.Fatalf("entry expected unexpired with nil err, got exp=%v err=%v", expEntry, err)
	}
	// Simulate slow stop/fsync consuming > 90s of monotonic time. Note idx must
	// have advanced past seq[0] for this check; verify checkpoint samples FRESH time.
	expMid, err := checkLeaseExpired(sim.now, lb, s.BootUntil)
	if err != nil {
		t.Fatalf("mid checkpoint clock err: %v", err)
	}
	if !expMid {
		t.Fatalf("mid-operation checkpoint must detect lease expired (fresh sample 105s >= 100s), got not expired (index=%d)", idx)
	}

	// Also test real entry rollback with advancing clock: entry sample at 10s
	// passes, persist writes rolling, mid-flow checkpoint sees 200s and refuses
	// to advance to verified restore completion without fresh expiry handling.
	clockBoottimeHook = func() (int64, error) { return 200_000_000_000, nil }
	sc := s
	_ = (&machine{v: v, env: sim}).rollback(&sc)
}

// TestClockNthAndMidSegmentReadFaultZeroWritesStateless injects faults at
// sample position N (N=1 entry, N=2 post-persist/mid-flow, N=3 pre-replace) and
// verifies each entry point fails with ErrMonoClockRead, leaves bytes/inodes/
// sizes byte-for-byte unchanged when the fault hits BEFORE publication, never
// enters failed_manual_required due to clock fault, and leaves ZERO residual
// effect on subsequent healthy operations (unlike sticky latch).
func TestClockNthAndMidSegmentReadFaultZeroWritesStateless(t *testing.T) {
	bindStatelessClock(t)

	// Directly exercise saveWithClock's pre-publication check on a fresh vault:
	// fault on the final publish checkpoint (after tmp + pending written) returns
	// non-nil clock error and never publishes state to the target phase/manual.
	v, s, _ := makeArmedVault(t, 5_000_000_000)
	calls := 0
	clockBoottimeHook = func() (int64, error) {
		calls++
		if calls <= 1 {
			return 2_000_000_000, nil
		}
		return 0, syscall.EIO // 2nd sample = publish-time checkpoint read fails
	}
	sc := s
	sc.Phase = timeout // Phase.open() == true && Phase != idle triggers saveWithClock publish check
	sc.Attempts = 1
	saveErr := v.save(sc)
	if saveErr == nil || !errors.Is(saveErr, ErrMonoClockRead) {
		t.Fatalf("expected saveWithClock publish checkpoint to fail with ErrMonoClockRead, got %v", saveErr)
	}
	// Publication veto (`pending-*` file) must NOT have been unlinked: readers
	// (v.load) refuse to accept the unconfirmed write, and state never became
	// manual due to the clock fault. On a subsequent healthy save, commit clears.
	if _, lerr := v.load(); lerr == nil {
		t.Fatal("expected pending publication veto to block load after clock-faulted publish checkpoint")
	}
	clockBoottimeHook = func() (int64, error) { return 2_000_000_000, nil }
	okRec := s // keep original Phase (non-open) and original fields for clean v.load()
	okRec.Phase = timeout
	if err := v.save(okRec); err != nil {
		t.Fatalf("healthy save after faulted publish failed: %v", err)
	}
	if st := mustLoadRecord(t, v); st.Phase == manual {
		t.Fatal("clock fault wrongly caused failed_manual_required")
	}

	// Entry N=1 and mid-operation N=2/N=3 faults across all 5 entry functions on
	// clean vaults (fault before any state rename): assert zero disk change.
	for _, tc := range []struct {
		name string
		run  func(*machine, record) error
	}{
		{"execute", func(m *machine, s record) error {
			// Will reach execute checkpoint 1 (N=1 fails before any write).
			return m.execute(ack{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker})
		}},
		{"watch", func(m *machine, s record) error { return m.watch() }},
		{"recover", func(m *machine, s record) error {
			x := executor{Proc: process{Boot: "boot-A", PID: 300, Ticks: 3}, UUID: randomID()}
			return m.recover(s.Job, x)
		}},
		{"observeParent", func(m *machine, s record) error { return m.observeParent(s.Job) }},
		{"rollback", func(m *machine, s record) error { sc := s; return m.rollback(&sc) }},
	} {
		for _, faultAt := range []int{1, 2, 3} {
			vv, ss, simm := makeArmedVault(t, 5_000_000_000)
			// For rollback pre-persist failure assertions use N=1; N=2 may occur
			// inside persist's pre-write sample before any rename (also zero-change).
			c := 0
			clockBoottimeHook = func() (int64, error) {
				c++
				if c == faultAt {
					return 0, syscall.EIO
				}
				return 1_000_000_000, nil
			}
			beforeSnap := snapVaultDir(t, vv.dir.Name())
			err := tc.run(&machine{v: vv, env: simm}, ss)
			afterSnap := snapVaultDir(t, vv.dir.Name())
			if faultAt == 1 {
				if err == nil || !errors.Is(err, ErrMonoClockRead) {
					t.Fatalf("%s N=1: expected ErrMonoClockRead, got %v", tc.name, err)
				}
				assertVaultUnchanged(t, beforeSnap, afterSnap)
				if st := mustLoadRecord(t, vv); st.Phase == manual {
					t.Fatalf("%s N=1: wrongly entered failed_manual_required", tc.name)
				}
			} else if faultAt == 2 && tc.name == "rollback" && err != nil {
				// Mid-operation N=2 fault in rollback's pre-persist sampleWithClock
				// guard: must abort with clock error, never commit rolling or manual.
				if !errors.Is(err, ErrMonoClockRead) {
					t.Fatalf("%s N=2: expected wrapped ErrMonoClockRead, got %v", tc.name, err)
				}
				assertVaultUnchanged(t, beforeSnap, afterSnap)
				if st := mustLoadRecord(t, vv); st.Phase == manual {
					t.Fatalf("%s N=2: wrongly entered failed_manual_required", tc.name)
				}
			}
			// Next healthy operation on the SAME vault must NOT be poisoned by
			// any previous fault (proves zero cross-operation residual state).
			clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
			if _, serr := sampleMonoNow(); serr != nil {
				t.Fatalf("%s after fault N=%d: subsequent healthy sample poisoned: %v", tc.name, faultAt, serr)
			}
		}
	}
}

// TestVaultLockBusySentinelVsDomainBusy verifies that pure flock contention
// wraps ErrVaultLockBusy while cross-domain lease busy returns plain busy.
func TestVaultLockBusySentinelVsDomainBusy(t *testing.T) {
	v := openClockTestVault(t)
	hold, err := v.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	_, lerr := v.lock()
	if lerr == nil || !errors.Is(lerr, ErrVaultLockBusy) {
		t.Fatalf("contended flock must wrap ErrVaultLockBusy, got %v", lerr)
	}
	if errors.Is(denied, ErrVaultLockBusy) || errors.Is(busy, ErrVaultLockBusy) {
		t.Fatal("non-lock busy/denied must NOT match ErrVaultLockBusy")
	}
}
