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

// executeWorkerWithBusyRetry executes run with BOUNDED retries ONLY on PURE
// vault lock contention: errors.Is(err, upgrade.ErrVaultLockBusy) must be true
// AND the error must not wrap lease expiry. Lease expiry, cross-domain busy
// (which returns busy without ErrVaultLockBusy), or any other error returns
// immediately after that single run() call (calls == 1).
//
// capturedJob and capturedNonce MUST come strictly from CLI flags (--job,
// --nonce). If either is empty, or a pre-flight stateFn() read finds the
// on-disk state belongs to a different Job/Nonce, it refuses BEFORE calling
// run() and returns (0, err) (zero run invocations, zero retries).
//
// Before each retry it ALSO verifies a fresh monotonic clock sample via
// nowFn(): no error, non-zero value (> 0 ns since epoch), and within both
// s.BootUntil and non-zero s.Until on re-read state. Max 10 retries with fixed
// 200ms backoff (at most 11 total run() invocations).
func executeWorkerWithBusyRetry(
	capturedJob, capturedNonce string,
	nowFn func() (time.Time, error),
	run func() error,
	stateFn func() (upgrade.VMState, error),
) (int, error) {
	if capturedJob == "" || capturedNonce == "" {
		return 0, fmt.Errorf("missing required --job/--nonce CLI parameters (job=%q nonce=%q): refuse worker retry", capturedJob, capturedNonce)
	}
	pre, perr := stateFn()
	if perr != nil {
		return 0, fmt.Errorf("pre-flight state read failed (refuse worker run): %w", perr)
	}
	if pre.Job != capturedJob || pre.Nonce != capturedNonce {
		return 0, fmt.Errorf("CLI --job/--nonce (%s/%s) mismatch on-disk state (%s/%s): refuse to run", capturedJob, capturedNonce, pre.Job, pre.Nonce)
	}

	for attempt := 0; ; attempt++ {
		err := run()
		calls := attempt + 1
		if err == nil {
			return calls, nil
		}
		if !errors.Is(err, upgrade.ErrVaultLockBusy) || errors.Is(err, errWorkerLeaseExpired) {
			// Cross-domain/expiry busy returns `busy` WITHOUT ErrVaultLockBusy,
			// so it exits here immediately with calls == 1.
			return calls, err
		}
		// Pure lock-busy path only. Fresh clock sample MUST succeed and be > 0.
		if nowFn == nil {
			return calls, fmt.Errorf("nil clock sampler: refuse retry")
		}
		now, nerr := nowFn()
		if nerr != nil || now.IsZero() || now.UnixNano() <= 0 {
			return calls, fmt.Errorf("clock unhealthy (now=%v err=%v): refuse retry without state change", now, nerr)
		}

		s, serr := stateFn()
		if serr != nil {
			return calls, fmt.Errorf("re-read state after ErrVaultLockBusy failed (refuse retry): %w", serr)
		}
		if s.Job != capturedJob || s.Nonce != capturedNonce {
			return calls, fmt.Errorf("vault job/nonce mismatch after ErrVaultLockBusy (refuse retry): job=%s nonce=%s", s.Job, s.Nonce)
		}
		if s.Phase != "armed" {
			return calls, fmt.Errorf("vault phase=%s is not armed after ErrVaultLockBusy (refuse retry)", s.Phase)
		}
		if (!s.BootUntil.IsZero() && !now.Before(s.BootUntil)) || (!s.Until.IsZero() && !now.Before(s.Until)) {
			return calls, errWorkerLeaseExpired
		}
		if attempt >= workerBusyMaxRetries {
			return calls, fmt.Errorf("worker busy retry limit exceeded after %d retries: %w", workerBusyMaxRetries, err)
		}
		workerBusySleep(workerBusyBackoff)
	}
}
