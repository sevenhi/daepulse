//go:build linux

package upgrade

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

// Shared CLOCK_BOOTTIME + boot_id monotonic lease helpers used by BOTH the VM
// harness (sys_linux_vm.go init) and untagged production recovery
// (BindProductionMonotonicHooks + prodRecoverEnv). Single source of boot_id
// reading: readBootIDStrict() (fail-closed on missing/malformed/IO error).

const maxBootIDFileBytes = 4 << 10

// ErrBootIDRead marks a fail-closed kernel boot_id read/parse failure.
var ErrBootIDRead = errors.New("boot_id read failed (fail-closed)")

// Injectable for unit tests of fail-closed boot_id behavior.
var (
	bootIDFilePath = "/proc/sys/kernel/random/boot_id"
	bootIDReadHook func(path string) (string, error) // nil => real file read
)

func validUUIDFormat(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range []byte(s) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// readBootIDStrict reads kernel boot_id once with a bounded reader and requires
// a strict 36-char UUID. ANY read error, empty content or malformed non-UUID
// content returns a non-nil error — NEVER returns "" with nil error, and callers
// must NEVER fall back to wall-clock time.Now() on this error.
func readBootIDStrict() (string, error) {
	var raw string
	var err error
	if bootIDReadHook != nil {
		raw, err = bootIDReadHook(bootIDFilePath)
	} else {
		f, oerr := os.OpenFile(bootIDFilePath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if oerr != nil {
			return "", fmt.Errorf("%w: open %s: %v", ErrBootIDRead, bootIDFilePath, oerr)
		}
		b, rerr := io.ReadAll(io.LimitReader(f, maxBootIDFileBytes))
		_ = f.Close()
		if rerr != nil {
			return "", fmt.Errorf("%w: read %s: %v", ErrBootIDRead, bootIDFilePath, rerr)
		}
		raw = string(b)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBootIDRead, err)
	}
	s := strings.TrimSpace(raw)
	if !validUUIDFormat(s) {
		return "", fmt.Errorf("%w: malformed UUID (len=%d): %q", ErrBootIDRead, len(s), s)
	}
	return s, nil
}

// readBootIDMonotonic is the shared string-returning adapter for clock hooks
// (used by both sys_linux_vm.go init and BindProductionMonotonicHooks).
func readBootIDMonotonic() string {
	bid, _ := readBootIDStrict()
	return bid
}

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

// readBootIDBounded kept as thin alias for internal callers; prefer readBootIDStrict
// when error visibility is required.
func readBootIDBounded() string { return readBootIDMonotonic() }

// BindProductionMonotonicHooks binds the package-level lease clock hooks to
// real CLOCK_BOOTTIME + strict kernel boot_id (fail-closed: boot_id read errors
// surface via strictBootIDCheck in checkLeaseExpired, never wall-clock fallback).
func BindProductionMonotonicHooks() (restore func()) {
	prevMonoNowE, prevMonoNow := monoNowE, monoNow
	prevNowBootID, prevClockBootID := nowBootID, clockBootID
	prevMonoOffset := monoOffset
	prevStrict := strictBootIDCheck
	monoNowE = func() (time.Time, error) { return sampleClockBoottime() }
	monoNow = sampleMonoNowForHooks
	nowBootID = readBootIDMonotonic
	clockBootID = readBootIDMonotonic
	strictBootIDCheck = readBootIDStrict
	monoOffset = func() time.Duration { return 0 }
	return func() {
		monoNowE, monoNow = prevMonoNowE, prevMonoNow
		nowBootID, clockBootID = prevNowBootID, prevClockBootID
		monoOffset = prevMonoOffset
		strictBootIDCheck = prevStrict
	}
}
