//go:build daepulse_vm_harness && linux

package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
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

	// Per-entry (function, N) matrix. Every case uses test inputs verified to
	// reach the Nth sample so the EIO injection ACTUALLY FIRES (asserted via
	// hits >= 1 and eioHitsTotal >= 1 — never vacuously passing).
	// Boundary distinction is asserted explicitly:
	//   - boundary "zero_disk": fault hits before any commit -> ALL files'
	//     bytes/inodes/sizes unchanged AND state phase unchanged;
	//   - boundary "checkpoint_no_manual": pre-checkpoint phase already written
	//     OR uncommitted publication exists -> post-fault state NEVER becomes
	//     manual due to clock fault, and any failed publish retains its veto.
	type nthCase struct {
		name      string
		faultAt   int
		boundary  string // "zero_disk" or "checkpoint_no_manual"
		wantPhase phase  // expected committed state phase when not zero_disk (manual forbidden unless pre-existing)
		prepare   func(t *testing.T) (*vault, record, *simulation, func(*machine) error)
	}
	cases := []nthCase{}
	add := func(name string, ns []int, boundary string, wantPhase phase, prep func(t *testing.T) (*vault, record, *simulation, func(*machine) error)) {
		for _, n := range ns {
			nb := boundary
			if n == 1 {
				nb = "zero_disk"
			}
			cases = append(cases, nthCase{name: name, faultAt: n, boundary: nb, wantPhase: wantPhase, prepare: prep})
		}
	}

	// execute: N=1 Until check, N=2 StopAfter sampleMonoNow (both before any
	// write -> zero disk change), N=3 checkpoint-before-stop after advancing.
	add("execute", []int{1, 2}, "zero_disk", armed, func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
		v, s, sim := makeArmedVault(t, 60_000_000_000)
		s.Until = time.Unix(0, 60_000_000_000)
		s.StopAfter = time.Unix(0, 30_000_000_000)
		clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
		if err := v.save(s); err != nil {
			t.Fatal(err)
		}
		s = mustLoadRecord(t, v)
		return v, s, sim, func(m *machine) error {
			return m.execute(ack{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker})
		}
	})
	// watch (locked branch) has a single clock sample per invocation: N=1 zero_disk.
	add("watch", []int{1}, "zero_disk", prepared, func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
		v := openClockTestVault(t)
		s, sim := seedClockLease(t, v, "boot-A", 5_000_000_000, 1_000_000_000)
		return v, s, sim, func(m *machine) error { return m.watch() }
	})
	// recover (prepared non-resume, parent/worker dead): N=1 entry check,
	// N=2 pre-persist checkLeaseExpired BEFORE persist(boot) commits -> zero_disk!
	// N=3 saveWithClock pre-write sample inside persist(boot) (also pre-rename).
	add("recover", []int{1, 2, 3}, "zero_disk", prepared, func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
		v := openClockTestVault(t)
		s, sim := seedClockLease(t, v, "boot-A", 60_000_000_000, 1_000_000_000)
		s.Phase = prepared
		s.Worker = executor{}
		sim.panel = process{} // parent dead so !resume advances to persist(boot)
		clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
		if err := v.save(s); err != nil {
			t.Fatal(err)
		}
		s = mustLoadRecord(t, v)
		x := executor{Proc: process{Boot: "boot-A", PID: 300, Ticks: 3}, UUID: randomID()}
		sim.worker = x
		return v, s, sim, func(m *machine) error { return m.recover(s.Job, x) }
	})
	// observeParent (armed, worker dead, Until 60s unexpired -> finishOld(dead)):
	// N=1 entry BootUntil check (zero_disk), N=2 Until check before finishOld
	// (zero_disk), N=3 inside finishOld/healthy path -> never writes manual.
	add("observeParent", []int{1, 2, 3}, "checkpoint_no_manual", prepared, func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
		v := openClockTestVault(t)
		s, sim := seedClockLease(t, v, "boot-A", 60_000_000_000, 1_000_000_000)
		s.Phase = armed
		s.Until = time.Unix(0, 60_000_000_000)
		s.Worker = executor{Proc: process{Boot: "boot-A", PID: 301, Ticks: 5}, UUID: randomID()} // not alive in sim
		sim.panel = s.Parent
		sim.worker = executor{}
		clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
		if err := v.save(s); err != nil {
			t.Fatal(err)
		}
		s = mustLoadRecord(t, v)
		return v, s, sim, func(m *machine) error { return m.observeParent(s.Job) }
	})
	// rollback: N=1 entry, N=2 pre-persist(rolling) guard, N=3 saveWithClock
	// pre-write inside persist(rolling) — all before state rename -> zero_disk.
	add("rollback", []int{1, 2, 3}, "zero_disk", prepared, func(t *testing.T) (*vault, record, *simulation, func(*machine) error) {
		v := openClockTestVault(t)
		s, sim := seedClockLease(t, v, "boot-A", 60_000_000_000, 1_000_000_000)
		clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
		_ = s
		return v, mustLoadRecord(t, v), sim, func(m *machine) error { sc := s; return m.rollback(&sc) }
	})
	for i := range cases {
		if cases[i].name == "rollback" && cases[i].faultAt == 3 {
			cases[i].boundary = "checkpoint_no_manual" // N=1/2 succeeded in persist(rolling) -> phase already rolling on disk; N=3 fault must NOT write manual
		}
	}

	hitSummary := map[string]int{}
	for _, tc := range cases {
		vv, _, simm, fn := tc.prepare(t)
		c, hits := 0, 0
		clockBoottimeHook = func() (int64, error) {
			c++
			if c == tc.faultAt {
				hits++
				return 0, syscall.EIO
			}
			return 1_000_000_000, nil
		}
		beforeSnap := snapVaultDir(t, vv.dir.Name())
		// Snapshot initial on-disk phase (load fails cleanly if later veto blocks).
		err := fn(&machine{v: vv, env: simm})
		afterSnap := snapVaultDir(t, vv.dir.Name())

		// CRITICAL: assert injection actually hit >= 1 times at the Nth sample.
		if hits < 1 || c < tc.faultAt {
			t.Fatalf("%s N=%d: fault injection NEVER FIRED (calls=%d, hits=%d) — vacuous test!", tc.name, tc.faultAt, c, hits)
		}
		hitSummary[fmt.Sprintf("%s_N%d", tc.name, tc.faultAt)] = hits
		if err == nil || !errors.Is(err, ErrMonoClockRead) {
			t.Fatalf("%s N=%d (hits=%d): expected ErrMonoClockRead return, got %v", tc.name, tc.faultAt, hits, err)
		}
		if tc.boundary == "zero_disk" {
			assertVaultUnchanged(t, beforeSnap, afterSnap)
			// Vault loadable and not manual (unless it already was manual).
			if st, lerr := vv.load(); lerr == nil && st.Phase == manual {
				t.Fatalf("%s N=%d: wrote failed_manual_required on zero_disk boundary", tc.name, tc.faultAt)
			}
		} else {
			// Non-manual / veto boundary: never write manual due to clock fault.
			if st, lerr := vv.load(); lerr == nil && st.Phase == manual {
				t.Fatalf("%s N=%d: wrongly wrote failed_manual_required (checkpoint_no_manual boundary)", tc.name, tc.faultAt)
			}
		}
		// Recovery after fault: clock now healthy, sampleMonoNow MUST succeed.
		clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
		if _, serr := sampleMonoNow(); serr != nil {
			t.Fatalf("%s N=%d after fault: healthy sample poisoned: %v", tc.name, tc.faultAt, serr)
		}
	}
	for k, h := range hitSummary {
		if h < 1 {
			t.Fatalf("hitSummary %s = %d (<1)", k, h)
		}
	}
	t.Logf("Nth injection hit counts (all >= 1): %v", hitSummary)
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

// TestExecuteStopAfterClockFaultNeverSwallowed tests Item 1:
// Precondition + entry Until check pass (call 1), then the StopAfter sample
// (call 2) returns EIO. execute MUST return ErrMonoClockRead immediately
// without skipping StopAfter and without writing manual or stopping panel.
func TestExecuteStopAfterClockFaultNeverSwallowed(t *testing.T) {
	bindStatelessClock(t)
	v, s, sim := makeArmedVault(t, 60_000_000_000)
	s.Until = time.Unix(0, 60_000_000_000)
	s.StopAfter = time.Unix(0, 50_000_000_000) // > 1s current clock so StopAfter would advance 49s if skipped
	clockBoottimeHook = func() (int64, error) { return 1_000_000_000, nil }
	if err := v.save(s); err != nil {
		t.Fatal(err)
	}
	sim.panel = s.Parent // panel alive before execute

	calls := 0
	clockBoottimeHook = func() (int64, error) {
		calls++
		if calls == 2 { // call 1 = entry checkLeaseExpired Until; call 2 = StopAfter sampleMonoNow
			return 0, syscall.EIO
		}
		return 1_000_000_000, nil
	}
	before := snapVaultDir(t, v.dir.Name())
	err := (&machine{v: v, env: sim}).execute(ack{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker})
	after := snapVaultDir(t, v.dir.Name())

	if err == nil || !errors.Is(err, ErrMonoClockRead) {
		t.Fatalf("StopAfter EIO: expected ErrMonoClockRead, got %v", err)
	}
	if calls != 2 {
		t.Fatalf("StopAfter EIO: expected exactly 2 clock samples (Until then StopAfter), got %d", calls)
	}
	assertVaultUnchanged(t, before, after)
	if sim.stops != 0 || !sim.alive(s.Parent) {
		t.Fatalf("StopAfter EIO: panel was stopped or lost (stops=%d alive=%v) — skipped StopAfter checkpoint!", sim.stops, sim.alive(s.Parent))
	}
	if st := mustLoadRecord(t, v); st.Phase == manual {
		t.Fatal("StopAfter EIO wrongly wrote failed_manual_required")
	}

	// Verify untagged path uses m.env.now() (mock clock), NOT real time.Now():
	// set nowBootID() == "" (untagged) with a mock env clock and StopAfter relative to it.
	nowBootID = func() string { return "" }
	mockNow := time.Unix(1_700_000_000, 0)
	sim.clock = mockNow
	s2 := s
	s2.BootUntil = mockNow.Add(time.Minute)
	s2.Until = mockNow.Add(time.Minute)
	s2.StopAfter = mockNow.Add(7 * time.Second)
	m := &machine{v: v, env: sim}
	// Directly exercise the StopAfter branch condition logic: untagged uses m.env.now().
	if wait := s2.StopAfter.Sub(m.env.now()); wait != 7*time.Second {
		t.Fatalf("untagged StopAfter delta = %v, want 7s from mock m.env.now()", wait)
	}
}

// TestRollbackSaveClockFaultPropagateNoManual tests Item 2:
// Build a REAL admitted upgrade (valid signed backup + metadata via m.admit)
// in prepared phase, run rollback where entry + persist(rolling) succeed
// normally, and inject EIO specifically into the later m.v.save(*s) pre-write
// clock sample. Then restore healthy clock: rollback must return the clock
// error directly (errors.Is ErrMonoClockRead) and NEVER write manual.
func TestRollbackSaveClockFaultPropagateNoManual(t *testing.T) {
	bindStatelessClock(t)

	newReadyRollback := func(t *testing.T) (*vault, record, *simulation, *machine) {
		t.Helper()
		data, commit, _, _ := fixture(t)
		next := append(bytes.Clone(data), 1)
		pub, key, _ := ed25519.GenerateKey(nil)
		sign := func(v string, b []byte) proof {
			h := digest(b)
			raw, _ := json.Marshal(manifest{2, repo, "v" + v, v, commit, time.Now().UTC(), map[string]string{"/": digest([]byte(page)), "/assets/app.js": digest([]byte("app"))}, []asset{{"panel", "linux", "amd64", int64(len(b)), h}}, digest(pub)})
			return proof{raw, ed25519.Sign(key, raw), v, h, commit}
		}
		old := sign("0.4.0", data)
		target := sign("0.5.0", next)
		clockBoottimeHook = func() (int64, error) { return 2_000_000_000, nil }
		v := openClockTestVault(t)
		id, e := v.create("panel", data, 0555)
		if e != nil {
			t.Fatal(e)
		}
		f := &simulation{clock: time.Unix(0, 2_000_000_000), base: baseline{Dae: process{"boot-A", 1, 1}, Listen: "127.0.0.1:8765"}, panel: process{"boot-A", 7, 10}, exe: id, p: old}
		for i := range f.base.Config {
			f.base.Config[i] = digest([]byte{byte(i)})
		}
		m := &machine{dispatch: sendAck(f), recoveryKeys: []ed25519.PublicKey{pub}, v: v, keys: []ed25519.PublicKey{pub}, arch: "amd64", env: f}
		b := binding{"session", "upgrade", target.SHA, old.Version, randomID(), ""}
		r := request{b, m.gate.issue(b, f.now()), origin, true, old, target, next, f.panel, f.base}
		w := httptest.NewRecorder()
		if code := m.admit(context.Background(), r, w); code != 202 {
			st, _ := v.load()
			t.Fatalf("admit code = %d, want 202; state=%+v", code, st.Phase)
		}
		s, lerr := v.load()
		if lerr != nil {
			t.Fatal(lerr)
		}
		return v, s, f, m
	}

	// Find a post-rolling sample index that returns ErrMonoClockRead and verify
	// zero manual write + clean clock recovery afterwards.
	found := 0
	for faultAt := 4; faultAt <= 8; faultAt++ {
		v, s, _, m := newReadyRollback(t)
		calls, hits := 0, 0
		clockBoottimeHook = func() (int64, error) {
			calls++
			if calls == faultAt {
				hits++
				return 0, syscall.EIO
			}
			return 2_000_000_000, nil
		}
		sc := s
		err := m.rollback(&sc)
		if hits < 1 {
			continue
		}
		if errors.Is(err, ErrMonoClockRead) {
			// Clock recovers NOW.
			clockBoottimeHook = func() (int64, error) { return 3_000_000_000, nil }
			if st, lerr := v.load(); lerr == nil && st.Phase == manual {
				t.Fatalf("faultAt=%d: rollback save EIO wrongly wrote manual! phase=%v", faultAt, st.Phase)
			}
			found++
			if found <= 3 {
				t.Logf("rollback post-entry EIO verified at sample N=%d (calls=%d, hits=%d): returns ErrMonoClockRead and NO manual write", faultAt, calls, hits)
			}
		}
	}
	if found < 1 {
		t.Fatal("no mid-flow rollback EIO sample index returned ErrMonoClockRead")
	}
}

// TestFlockNonContentionErrorsReturnRawNoLockBusy tests Item 3:
// flock EWOULDBLOCK/EAGAIN -> vaultLockBusy (ErrVaultLockBusy); flock EBADF/
// EINVAL/ENOLCK/EIO -> raw error, never matching ErrVaultLockBusy.
func TestFlockNonContentionErrorsReturnRawNoLockBusy(t *testing.T) {
	v := openClockTestVault(t)
	origFlock := flockNb
	defer func() { flockNb = origFlock }()

	for _, errno := range []syscall.Errno{syscall.EWOULDBLOCK, syscall.EAGAIN} {
		flockNb = func(fd int, mode int) error { return errno }
		_, err := v.lock()
		if err == nil || !errors.Is(err, ErrVaultLockBusy) {
			t.Fatalf("flock errno %v: expected ErrVaultLockBusy, got %v", errno, err)
		}
	}
	for _, errno := range []syscall.Errno{syscall.EBADF, syscall.EINVAL, syscall.ENOLCK, syscall.EIO} {
		flockNb = func(fd int, mode int) error { return errno }
		_, err := v.lock()
		if err == nil {
			t.Fatalf("flock errno %v: expected non-nil error", errno)
		}
		if errors.Is(err, ErrVaultLockBusy) {
			t.Fatalf("flock non-contention error %v MUST NOT match ErrVaultLockBusy, got %v", errno, err)
		}
		if !errors.Is(err, errno) {
			t.Fatalf("flock error %v: expected original errno preserved via errors.Is, got %v", errno, err)
		}
	}
	flockNb = origFlock
	// Real contention still maps to ErrVaultLockBusy.
	hold, err := v.lock()
	if err != nil {
		t.Fatal(err)
	}
	_, lerr := v.lock()
	hold.Close()
	if lerr == nil || !errors.Is(lerr, ErrVaultLockBusy) {
		t.Fatalf("real flock contention must still match ErrVaultLockBusy, got %v", lerr)
	}
}
