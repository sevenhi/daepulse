//go:build linux

package upgrade

import (
	"testing"
	"time"
)

func TestSampleClockBoottimeHealthyAndLeaseRebind(t *testing.T) {
	ns, err := clockBoottime()
	if err != nil || ns <= 0 {
		t.Fatalf("CLOCK_BOOTTIME read failed: ns=%d err=%v", ns, err)
	}
	// Healthy monotonic read through shared helper.
	restore := BindProductionMonotonicHooks()
	defer restore()
	t0, err := sampleMonoNow()
	if err != nil || t0.IsZero() {
		t.Fatalf("sampleMonoNow failed: %v %v", t0, err)
	}
	time.Sleep(2 * time.Millisecond)
	t1, err := sampleMonoNow()
	if err != nil || t1.Before(t0) {
		t.Fatalf("CLOCK_BOOTTIME not monotonic: t0=%v t1=%v", t0, t1)
	}
	// Lease bound to another boot_id is cross-domain (requires rebind).
	nowBid := readBootIDBounded()
	if nowBid == "" {
		t.Fatal("boot_id must be readable on linux")
	}
	if cross, _ := leaseCrossDomain("other-boot-id"); !cross {
		t.Fatal("different boot_id lease must be crossBoot")
	}
	if cross, torn := leaseCrossDomain(nowBid); cross || torn {
		t.Fatal("same boot_id lease must not be cross-domain or torn")
	}
}
