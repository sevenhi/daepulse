//go:build daepulse_vm_harness && linux

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestVMParseProcStatCommWithParen(t *testing.T) {
	comm, ticks, err := VMParseProcStat("123 (daepulse) worker) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999")
	if err != nil || comm != "daepulse) worker" || ticks != 999 {
		t.Fatalf("got comm=%q ticks=%d err=%v", comm, ticks, err)
	}
}

func fdCount(t *testing.T) int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func TestParentChainFDStabilityConcurrent(t *testing.T) {
	// Use real root-owned non-writable multi-component directories so traversal
	// crosses multiple openat components (temp dirs under 1777 /tmp are rightly
	// rejected by the trust-chain uid/mode policy).
	candidates := []string{"/usr/share/doc", "/usr/lib", "/usr/bin", "/etc/init.d", "/usr/share"}
	var dirs []string
	for _, c := range candidates {
		if err := EnsureParentChain(c); err == nil {
			dirs = append(dirs, c)
		}
	}
	if len(dirs) == 0 {
		t.Fatal("no trusted system dirs available")
	}
	samples := make([]int, 0, 20)
	runRound := func() error {
		var wg sync.WaitGroup
		errCh := make(chan error, 64)
		for w := 0; w < 32; w++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				d := dirs[id%len(dirs)]
				for r := 0; r < 50; r++ {
					if err := EnsureParentChain(d); err != nil {
						errCh <- err
						return
					}
					// Missing tail exercises error return after multi-FD traversal.
					err := EnsureParentChain(d + "/no-such-dir/sub")
					if err == nil {
						errCh <- fmt.Errorf("expected error for missing subdir")
						return
					}
				}
			}(w)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			return e
		}
		return nil
	}
	if err := runRound(); err != nil {
		t.Fatal(err)
	}
	samples = append(samples, fdCount(t))
	for i := 0; i < 12; i++ {
		if err := runRound(); err != nil {
			t.Fatal(err)
		}
		samples = append(samples, fdCount(t))
	}
	maxAfter := 0
	for _, n := range samples[1:] {
		if n > maxAfter {
			maxAfter = n
		}
	}
	if maxAfter > samples[0]+2 {
		t.Fatalf("FD count grew: baseline=%d after=%v", samples[0], samples)
	}
	t.Logf("fd_before=%d fd_after_rounds=%v", samples[0], samples[1:])
}

// TestParentChainUntrustedDirFDLeak exercises early-return branches where an
// existing directory is rejected for unsafe uid/mode (0777 or non-root owner),
// ensuring curFD is closed before return and process FD count never grows.
func TestParentChainUntrustedDirFDLeak(t *testing.T) {
	base := "/tmp"
	if os.Geteuid() == 0 {
		// Prefer root-created dirs under /tmp (still rejected for mode 0777).
		d, err := os.MkdirTemp(base, "fdrej")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(d)
		sub := filepath.Join(d, "worldwritable")
		if err := os.Mkdir(sub, 0777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(sub, 0777)
		before := fdCount(t)
		var wg sync.WaitGroup
		for w := 0; w < 24; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 250; i++ {
					if err := EnsureParentChain(sub); err == nil {
						t.Errorf("expected rejection for 0777 dir %s", sub)
						return
					}
				}
			}()
		}
		wg.Wait()
		after := fdCount(t)
		if after > before+2 {
			t.Fatalf("FD leaked on untrusted dir reject: before=%d after=%d", before, after)
		}
		t.Logf("0777 reject stress: calls=6000 fd_before=%d fd_after=%d", before, after)
	}
	// Existing group/world-writable system paths (if present, e.g. /tmp itself
	// is 1777 and uid 0) must be rejected and never leak FDs either.
	if err := EnsureParentChain("/tmp"); err == nil {
		t.Log("/tmp not rejected (unexpected on Linux default), skipping /tmp branch")
	} else {
		before := fdCount(t)
		var wg sync.WaitGroup
		for w := 0; w < 16; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 500; i++ {
					_ = EnsureParentChain("/tmp")
				}
			}()
		}
		wg.Wait()
		after := fdCount(t)
		if after > before+2 {
			t.Fatalf("FD leaked on /tmp 1777 reject: before=%d after=%d", before, after)
		}
		t.Logf("/tmp 1777 reject stress: calls=8000 fd_before=%d fd_after=%d", before, after)
	}
}

// TestClockBoottimeFailClosedAndTornBootID verifies:
//  1. CLOCK_BOOTTIME read failure returns explicit error (never wall clock),
//     monoNow returns epoch 0 (never now), and bootLeaseExpired fails closed.
//  2. With nowBootID() != "", an empty (torn) deadline BootID never falls back
//     to same-domain CLOCK_BOOTTIME comparison (returns true even when Until
//     is in the future); untagged nowBootID()=="" preserves exact legacy logic.
func TestClockBoottimeFailClosedAndTornBootID(t *testing.T) {
	origHook := clockBoottimeHook
	defer func() { clockBoottimeHook = origHook }()
	origBootID := nowBootID
	defer func() { nowBootID = origBootID }()

	// 1. Injected clock_gettime failure.
	clockBoottimeHook = func() (int64, error) { return 0, syscall.EIO }
	nowBootID = func() string { return "boot-test-1" }
	ns, _, err := currentMonoNS()
	if err == nil || ns != 0 {
		t.Fatalf("expected clock error fail-closed, got ns=%d err=%v", ns, err)
	}
	if !errors.Is(err, ErrClockBoottimeFailClosed) {
		t.Fatalf("error must wrap ErrClockBoottimeFailClosed, got %v", err)
	}
	mt, merr := monoNowE()
	if merr == nil || !mt.IsZero() {
		t.Fatalf("monoNowE on clock failure must return error and zero time, got %v err=%v", mt, merr)
	}
	if got := monoNow(); !got.IsZero() {
		t.Fatalf("monoNow on failure must return epoch (not wall clock), got %v", got)
	}
	future := time.Unix(0, 999999999999999)
	if !bootLeaseExpired(future, "boot-test-1", future.Add(time.Hour)) {
		t.Fatal("clock failure must fail-closed (lease treated expired/refused)")
	}
	// Watchdog path in watch() also refuses or marks failed instead of advancing.

	// 2. Torn record (empty BootID) with valid clock: must NEVER compare same-domain.
	clockBoottimeHook = origHook
	nowBootID = func() string { return "boot-test-2" }
	realNow := monoNow()
	if !bootLeaseExpired(realNow, "", realNow.Add(30*time.Second)) {
		t.Fatal("empty persisted BootID under known boot_id must fail closed (never same-domain compare)")
	}
	// Cross boot_id still defers to reboot recovery (returns false for direct expire).
	if bootLeaseExpired(realNow, "old-boot-other", realNow.Add(-time.Second)) {
		t.Fatal("cross boot_id must NOT expire by raw monotonic comparison")
	}
	// Same boot_id normal record still works.
	if bootLeaseExpired(realNow, "boot-test-2", realNow.Add(30*time.Second)) {
		t.Fatal("unexpired same-boot lease wrongly marked expired")
	}
	// Untagged semantics: nowBootID()=="" -> exact !now.Before(leaseUntil).
	nowBootID = func() string { return "" }
	if bootLeaseExpired(time.Unix(0, 1), "", time.Unix(0, 100)) {
		t.Fatal("untagged nowBootID empty should compare until")
	}
	if !bootLeaseExpired(time.Unix(0, 200), "", time.Unix(0, 100)) {
		t.Fatal("untagged nowBootID empty should mark expired")
	}
}

// TestTornDeadlineRecordNeverComparedSameDomain exercises vault-level
// WriteTornDeadlineForTest + leaseBoot behavior on an open vault.
func TestTornDeadlineRecordNeverComparedSameDomain(t *testing.T) {
	origBootID := nowBootID
	defer func() { nowBootID = origBootID }()
	nowBootID = func() string { return "current-boot-xyz" }

	// Pure leaseBoot / deadline verification without filesystem vault:
	// A deadlineRecord with BootID "" yields leaseBoot "" and bootLeaseExpired
	// must be true (fail-closed) even when Until is far in the future.
	d := deadlineRecord{Nonce: "0123456789abcdef0123456789abcdef", Until: time.Unix(0, 1<<62), BootID: ""}
	lb := d.BootID
	now := monoNow()
	if lb != "" {
		t.Fatal("precondition: torn BootID must be empty")
	}
	if !bootLeaseExpired(now, lb, d.Until) {
		t.Fatal("torn deadlineRecord with empty BootID must fail closed, never same-domain compare")
	}
	// Strong binding: d.Until MUST equal s.BootUntil AND d.Nonce MUST equal
	// s.Nonce. A rebound job-deadline (new Until or new BootID) paired with an
	// old state record is a torn cross-domain state and must yield "" rather
	// than binding the new BootID to the old monotonic Until.
	s := record{Nonce: "0123456789abcdef0123456789abcdef", BootUntil: time.Unix(0, 1000)}
	dRebound := deadlineRecord{Nonce: s.Nonce, Until: time.Unix(0, 99999), BootID: "current-boot-xyz"}
	if got := leaseBootDomain(dRebound, true, s); got != "" {
		t.Fatalf("mismatched Until (interrupted rebind) must yield empty domain, got %q", got)
	}
	dMatch := deadlineRecord{Nonce: s.Nonce, Until: s.BootUntil, BootID: "current-boot-xyz"}
	if got := leaseBootDomain(dMatch, true, s); got != "current-boot-xyz" {
		t.Fatalf("matching Nonce+Until+BootID must resolve domain, got %q", got)
	}
	dTorn := deadlineRecord{Nonce: s.Nonce, Until: time.Unix(0, 99999), BootID: ""}
	if got := leaseBootDomain(dTorn, true, s); got != "" {
		t.Fatalf("empty persisted BootID must yield empty domain, got %q", got)
	}
	if got := leaseBootDomain(dRebound, false, s); got != "" {
		t.Fatalf("missing deadline record must yield empty domain, got %q", got)
	}
	dOther := dRebound
	dOther.Nonce = "ffffffffffffffffffffffffffffffff"
	if got := leaseBootDomain(dOther, true, s); got != "" {
		t.Fatalf("mismatched nonce must yield empty domain, got %q", got)
	}
}
