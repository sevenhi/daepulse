//go:build linux

package upgrade

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

// Shared CLOCK_BOOTTIME + boot_id monotonic lease helpers for both the VM
// harness (sys_linux_vm.go init) and untagged production recovery
// (prod_env_linux.go). Single-source clock_gettime(CLOCK_BOOTTIME) via
// clockBoottimeHook and /proc/sys/kernel/random/boot_id via readBootID().

const maxBootIDFileBytes = 4 << 10

// sampleClockBoottime reads CLOCK_BOOTTIME once through clockBoottimeHook and
// returns it as a monotonic-domain time.Unix(0, ns) timestamp. On syscall error
// or non-positive reading it returns a non-nil ErrMonoClockRead-wrapped error
// and NEVER falls back to wall-clock time.Now().
func sampleClockBoottime() (time.Time, error) {
	ns, err := clockBoottimeHook()
	if err != nil || ns <= 0 {
		return time.Time{}, fmt.Errorf("%w: ns=%d err=%v", ErrMonoClockRead, ns, err)
	}
	return time.Unix(0, ns), nil
}

func sampleMonoNowForHooks() time.Time {
	t, err := sampleClockBoottime()
	if err != nil {
		return time.Time{}
	}
	return t
}

// readBootIDBounded reads /proc/sys/kernel/random/boot_id with a bounded
// reader (4 KiB max) and trims surrounding newline/space.
func readBootIDBounded() string {
	f, err := os.OpenFile("/proc/sys/kernel/random/boot_id", syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBootIDFileBytes))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	if len(s) != 36 || strings.Count(s, "-") != 4 {
		// Still return non-empty valid UUID-like strings; fall back to strict
		// non-empty token rejection for absurdly malformed content.
		if s == "" || strings.ContainsAny(s, " \t\n\r\x00") {
			return ""
		}
	}
	return s
}

// BindProductionMonotonicHooks binds the package-level lease clock hooks to
// real CLOCK_BOOTTIME + kernel boot_id so untagged production recovery uses
// cross-boot monotonic lease comparison (recover() rebinds cross-boot leases
// rather than mis-comparing wall clock timestamps). Unit tests using simulated
// clocks must NOT call this (or must restore via the returned cleanup func).
// sys_linux_vm.go init() also binds these hooks so tagged and production share
// the exact same CLOCK_BOOTTIME implementation.
func BindProductionMonotonicHooks() (restore func()) {
	prevMonoNowE, prevMonoNow := monoNowE, monoNow
	prevNowBootID, prevClockBootID := nowBootID, clockBootID
	prevMonoOffset := monoOffset
	monoNowE = func() (time.Time, error) { return sampleClockBoottime() }
	monoNow = sampleMonoNowForHooks
	nowBootID = readBootIDBounded
	clockBootID = readBootIDBounded
	monoOffset = func() time.Duration { return 0 }
	return func() {
		monoNowE, monoNow = prevMonoNowE, prevMonoNow
		nowBootID, clockBootID = prevNowBootID, prevClockBootID
		monoOffset = prevMonoOffset
	}
}
