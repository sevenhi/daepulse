//go:build daepulse_vm_harness && linux

package upgrade

import (
	"fmt"
	"os"
	"sync"
	"testing"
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
