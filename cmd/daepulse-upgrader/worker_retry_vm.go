//go:build daepulse_vm_harness && linux

package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

// errWorkerLeaseExpired marks explicit lease expiry refusal by the worker.
var errWorkerLeaseExpired = errors.New("worker lease deadline expired: refuse retry")

const (
	workerBusyMaxRetries = 10
	workerBusyBackoff    = 200 * time.Millisecond
)

var workerBusySleep = time.Sleep

// executeWorkerWithBusyRetry executes run once and retries ONLY genuine lock
// contention (VMBusy, never non-VMBusy error wrappers or errWorkerLeaseExpired)
// while the persisted state re-read via stateFn still matches the exact
// captured job, nonce and phase="armed", and the lease is not expired (neither
// s.BootUntil nor s.Until is <= current monotonic sample).
//
// It returns the number of run() invocations and a non-nil error on refusal or
// exhausted bounded retries (max 10 retries with fixed 200ms backoff).
func executeWorkerWithBusyRetry(
	capturedJob, capturedNonce string,
	nowFn func() time.Time,
	run func() error,
	stateFn func() (upgrade.VMState, error),
) (int, error) {
	if capturedJob == "" || capturedNonce == "" {
		return 0, fmt.Errorf("worker captured job/nonce must be non-empty")
	}
	for attempt := 0; ; attempt++ {
		err := run()
		calls := attempt + 1
		if err == nil {
			return calls, nil
		}
		if !errors.Is(err, upgrade.VMBusy) || errors.Is(err, errWorkerLeaseExpired) {
			return calls, err
		}
		// Busy path only: re-read persisted state and verify identity + phase + lease.
		s, serr := stateFn()
		if serr != nil {
			return calls, fmt.Errorf("re-read state after VMBusy failed (refuse retry): %w", serr)
		}
		if s.Job != capturedJob || s.Nonce != capturedNonce {
			return calls, fmt.Errorf("vault job/nonce mismatch after VMBusy (refuse retry): job=%s nonce=%s", s.Job, s.Nonce)
		}
		if s.Phase != "armed" {
			return calls, fmt.Errorf("vault phase=%s is not armed after VMBusy (refuse retry)", s.Phase)
		}
		now := nowFn()
		if (!s.BootUntil.IsZero() && !now.Before(s.BootUntil)) || (!s.Until.IsZero() && !now.Before(s.Until)) {
			return calls, errWorkerLeaseExpired
		}
		if attempt >= workerBusyMaxRetries {
			return calls, fmt.Errorf("worker busy retry limit exceeded after %d retries: %w", workerBusyMaxRetries, err)
		}
		workerBusySleep(workerBusyBackoff)
	}
}
