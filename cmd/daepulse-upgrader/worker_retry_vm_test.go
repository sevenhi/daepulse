//go:build daepulse_vm_harness && linux

package main

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

func stubWorkerSleep(t *testing.T) *[]time.Duration {
	t.Helper()
	orig := workerBusySleep
	var sleeps []time.Duration
	workerBusySleep = func(d time.Duration) { sleeps = append(sleeps, d) }
	t.Cleanup(func() { workerBusySleep = orig })
	return &sleeps
}

func futureState(job, nonce string, now time.Time) upgrade.VMState {
	return upgrade.VMState{
		Phase:     "armed",
		Job:       job,
		Nonce:     nonce,
		BootUntil: now.Add(60 * time.Second),
		Until:     now.Add(30 * time.Second),
	}
}

func healthyNow(now time.Time) func() (time.Time, error) {
	return func() (time.Time, error) { return now, nil }
}

func TestWorkerRetryCLIMismatchRefusesBeforeRun(t *testing.T) {
	sleeps := stubWorkerSleep(t)
	now := time.Unix(0, 10_000_000_000)
	nowFn := healthyNow(now)

	for _, tc := range []struct {
		name   string
		cliJob string
		cliNce string
		dskJob string
		dskNce string
	}{
		{"missing_cli_job", "", "nonce1", "job1", "nonce1"},
		{"missing_cli_nonce", "job1", "", "job1", "nonce1"},
		{"both_empty_cli", "", "", "job1", "nonce1"},
		{"job_mismatch_on_disk", "jobCLI", "nonce1", "jobOther", "nonce1"},
		{"nonce_mismatch_on_disk", "job1", "nonceCLI", "job1", "nonceOther"},
	} {
		calls := 0
		gotCalls, err := executeWorkerWithBusyRetry(tc.cliJob, tc.cliNce, nowFn, func() error {
			calls++
			return upgrade.ErrVaultLockBusy
		}, func() (upgrade.VMState, error) {
			return futureState(tc.dskJob, tc.dskNce, now), nil
		})
		// Entry pre-flight refuses BEFORE run() is ever invoked: explicitly
		// assert calls == 0 and returned count == 0.
		if err == nil || gotCalls != 0 || calls != 0 {
			t.Fatalf("%s: expected pre-flight refusal with calls==0, got err=%v gotCalls=%d calls=%d", tc.name, err, gotCalls, calls)
		}
	}
	if len(*sleeps) != 0 {
		t.Fatalf("CLI mismatch refusals must not sleep, slept %d times", len(*sleeps))
	}
}

func TestWorkerRetryZeroClockOrClockFaultNoRetry(t *testing.T) {
	sleeps := stubWorkerSleep(t)
	now := time.Unix(0, 10_000_000_000)

	for _, tc := range []struct {
		name  string
		nowFn func() (time.Time, error)
	}{
		{"zero_clock", func() (time.Time, error) { return time.Time{}, nil }},
		{"epoch_zero_ns", func() (time.Time, error) { return time.Unix(0, 0), nil }},
		{"clock_read_error", func() (time.Time, error) { return time.Time{}, upgrade.ErrMonoClockRead }},
		{"clock_error_nonzero_time", func() (time.Time, error) { return now, errors.New("EIO clock") }},
	} {
		calls := 0
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", tc.nowFn, func() error {
			calls++
			return fmt.Errorf("flock contended: %w", upgrade.ErrVaultLockBusy)
		}, func() (upgrade.VMState, error) {
			return futureState("job1", "nonce1", now), nil
		})
		if err == nil || calls != 1 {
			t.Fatalf("%s: expected non-nil error and calls==1 (no retry on bad clock), got err=%v calls=%d", tc.name, err, calls)
		}
	}
	if len(*sleeps) != 0 {
		t.Fatalf("clock fault refusals must not sleep, slept %d times", len(*sleeps))
	}
}

func TestWorkerRetryCrossDomainOrExpiryBusyNoRetry(t *testing.T) {
	sleeps := stubWorkerSleep(t)
	now := time.Unix(0, 10_000_000_000)
	nowFn := healthyNow(now)

	// Cross-domain / lease-expiry busy: NOT wrapping ErrVaultLockBusy.
	// upgrade.VMBusy is the internal `busy` sentinel (errors.Is(..., ErrVaultLockBusy) == false).
	if errors.Is(upgrade.VMBusy, upgrade.ErrVaultLockBusy) {
		t.Fatal("VMBusy must not be ErrVaultLockBusy")
	}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"cross_domain_busy", upgrade.VMBusy},
		{"plain_busy_wrapped", fmt.Errorf("cross-domain lease: %w", upgrade.VMBusy)},
		{"lease_expiry_error", errWorkerLeaseExpired},
		{"lockbusy_plus_expiry", errors.Join(upgrade.ErrVaultLockBusy, errWorkerLeaseExpired)},
	} {
		calls := 0
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			return tc.err
		}, func() (upgrade.VMState, error) {
			return futureState("job1", "nonce1", now), nil
		})
		if err == nil || calls != 1 {
			t.Fatalf("%s: expected calls==1 immediate failure, got calls=%d err=%v", tc.name, calls, err)
		}
	}

	// Lease expired on disk (BootUntil passed) even with pure ErrVaultLockBusy -> no retry.
	calls := 0
	expSt := futureState("job1", "nonce1", now)
	expSt.BootUntil = now
	_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
		calls++
		return upgrade.ErrVaultLockBusy
	}, func() (upgrade.VMState, error) { return expSt, nil })
	if err == nil || calls != 1 {
		t.Fatalf("expired BootUntil on re-read: expected calls==1 error, got calls=%d err=%v", calls, err)
	}

	if len(*sleeps) != 0 {
		t.Fatalf("cross-domain/expiry refusals must not sleep, slept %d times", len(*sleeps))
	}
}

func TestWorkerRetryPureLockBusyBoundedAndPositive(t *testing.T) {
	sleeps := stubWorkerSleep(t)
	now := time.Unix(0, 10_000_000_000)
	nowFn := healthyNow(now)
	stateFn := func() (upgrade.VMState, error) { return futureState("job1", "nonce1", now), nil }

	t.Run("positive_transient_lock_busy_then_success", func(t *testing.T) {
		*sleeps = nil
		calls := 0
		gotCalls, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			if calls <= 3 {
				return fmt.Errorf("flock EWOULDBLOCK: %w", upgrade.ErrVaultLockBusy)
			}
			return nil
		}, stateFn)
		if err != nil || gotCalls != 4 || calls != 4 {
			t.Fatalf("expected success after 3 retries (4 calls), got calls=%d err=%v", gotCalls, err)
		}
		if len(*sleeps) != 3 {
			t.Fatalf("expected 3 backoff sleeps, got %d", len(*sleeps))
		}
		for i, d := range *sleeps {
			if d != 200*time.Millisecond || workerBusyBackoff != 200*time.Millisecond {
				t.Fatalf("sleep[%d]=%v, want fixed 200ms", i, d)
			}
		}
	})

	t.Run("persistent_pure_busy_capped_at_10_retries", func(t *testing.T) {
		*sleeps = nil
		calls := 0
		gotCalls, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			return upgrade.ErrVaultLockBusy
		}, stateFn)
		wantCalls := workerBusyMaxRetries + 1
		if err == nil || gotCalls != wantCalls || calls != wantCalls {
			t.Fatalf("expected non-nil error after %d calls, got gotCalls=%d calls=%d err=%v", wantCalls, gotCalls, calls, err)
		}
		if len(*sleeps) != workerBusyMaxRetries {
			t.Fatalf("expected %d sleeps, got %d", workerBusyMaxRetries, len(*sleeps))
		}
	})

	t.Run("mismatch_appearing_after_first_retry_stops", func(t *testing.T) {
		calls := 0
		seq := 0
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			return upgrade.ErrVaultLockBusy
		}, func() (upgrade.VMState, error) {
			seq++
			st := futureState("job1", "nonce1", now)
			if seq > 1 {
				st.Nonce = "other-nonce" // state changed mid-retry
			}
			return st, nil
		})
		if err == nil || calls != 1 {
			t.Fatalf("expected stop at calls==1 when re-read state mismatches, got calls=%d err=%v", calls, err)
		}
	})

	t.Run("raw_syscall_non_lock_busy_never_retried", func(t *testing.T) {
		*sleeps = nil
		for _, errno := range []syscall.Errno{syscall.EBADF, syscall.EINVAL, syscall.ENOLCK, syscall.EIO} {
			calls := 0
			_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
				calls++
				return errno // raw non-EWOULDBLOCK flock error, NOT ErrVaultLockBusy
			}, stateFn)
			if !errors.Is(err, errno) || calls != 1 {
				t.Fatalf("errno %v: expected calls==1 and original errno preserved, got calls=%d err=%v", errno, calls, err)
			}
		}
		if len(*sleeps) != 0 {
			t.Fatalf("non-lock-busy errno must not back off, slept %d times", len(*sleeps))
		}
	})
}
