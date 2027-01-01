//go:build daepulse_vm_harness && linux

package main

import (
	"errors"
	"fmt"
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

func TestWorkerRetryLeaseExpiryNoRetry(t *testing.T) {
	sleeps := stubWorkerSleep(t)
	now := time.Unix(0, 10_000_000_000)
	nowFn := func() time.Time { return now }

	t.Run("expiry_error_not_wrapping_vmbusy", func(t *testing.T) {
		calls := 0
		run := func() error {
			calls++
			return fmt.Errorf("lease expired: %w", errWorkerLeaseExpired)
		}
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, run, func() (upgrade.VMState, error) {
			return futureState("job1", "nonce1", now), nil
		})
		if err == nil || calls != 1 {
			t.Fatalf("expected non-nil error and calls==1, got err=%v calls=%d", err, calls)
		}
	})

	t.Run("expiry_error_also_wrapping_vmbusy", func(t *testing.T) {
		calls := 0
		run := func() error {
			calls++
			return errors.Join(upgrade.VMBusy, errWorkerLeaseExpired)
		}
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, run, func() (upgrade.VMState, error) {
			return futureState("job1", "nonce1", now), nil
		})
		if err == nil || calls != 1 {
			t.Fatalf("expected non-nil error and calls==1, got err=%v calls=%d", err, calls)
		}
	})

	t.Run("non_busy_error_never_retried", func(t *testing.T) {
		calls := 0
		perm := errors.New("denied: signature mismatch")
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			return perm
		}, func() (upgrade.VMState, error) {
			return futureState("job1", "nonce1", now), nil
		})
		if !errors.Is(err, perm) || calls != 1 {
			t.Fatalf("expected perm error and calls==1, got err=%v calls=%d", err, calls)
		}
	})

	t.Run("boot_until_expired_on_reread", func(t *testing.T) {
		calls := 0
		st := futureState("job1", "nonce1", now)
		st.BootUntil = now // exactly expired (!now.Before(BootUntil))
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			return fmt.Errorf("lock held: %w", upgrade.VMBusy)
		}, func() (upgrade.VMState, error) {
			return st, nil
		})
		if err == nil || calls != 1 {
			t.Fatalf("expected non-nil error and calls==1 for expired BootUntil, got err=%v calls=%d", err, calls)
		}
	})

	t.Run("phase_not_armed_on_reread", func(t *testing.T) {
		for _, phase := range []string{"switching", "prepared", "failed_manual_required", "idle", ""} {
			calls := 0
			st := futureState("job1", "nonce1", now)
			st.Phase = phase
			_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
				calls++
				return upgrade.VMBusy
			}, func() (upgrade.VMState, error) {
				return st, nil
			})
			if err == nil || calls != 1 {
				t.Fatalf("phase=%q: expected non-nil error and calls==1, got err=%v calls=%d", phase, err, calls)
			}
		}
	})

	if len(*sleeps) != 0 {
		t.Fatalf("expiry/non-busy refusals must not sleep/backoff, slept %d times", len(*sleeps))
	}
}

func TestWorkerRetryMismatchedJobNonceNoRetry(t *testing.T) {
	sleeps := stubWorkerSleep(t)
	now := time.Unix(0, 10_000_000_000)
	nowFn := func() time.Time { return now }

	for _, tc := range []struct {
		name     string
		vaultJob string
		vaultNce string
	}{
		{"different_job", "job2", "nonce1"},
		{"different_nonce", "job1", "nonce2"},
		{"both_different", "job2", "nonce2"},
		{"empty_nonce", "job1", ""},
	} {
		calls := 0
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			return upgrade.VMBusy
		}, func() (upgrade.VMState, error) {
			return futureState(tc.vaultJob, tc.vaultNce, now), nil
		})
		if err == nil || calls != 1 {
			t.Fatalf("%s: expected non-nil error and calls==1, got err=%v calls=%d", tc.name, err, calls)
		}
	}
	if len(*sleeps) != 0 {
		t.Fatalf("mismatched job/nonce refusals must not sleep, slept %d times", len(*sleeps))
	}
}

func TestWorkerRetryGenuineBusyBoundedAndPositive(t *testing.T) {
	sleeps := stubWorkerSleep(t)
	now := time.Unix(0, 10_000_000_000)
	nowFn := func() time.Time { return now }
	stateFn := func() (upgrade.VMState, error) { return futureState("job1", "nonce1", now), nil }

	t.Run("positive_transient_busy_then_success", func(t *testing.T) {
		calls := 0
		gotCalls, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			if calls <= 3 {
				return fmt.Errorf("flock EWOULDBLOCK: %w", upgrade.VMBusy)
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
			if d != workerBusyBackoff || workerBusyBackoff != 200*time.Millisecond {
				t.Fatalf("sleep[%d]=%v, want 200ms fixed backoff", i, d)
			}
		}
	})

	t.Run("persistent_busy_capped_at_max_retries", func(t *testing.T) {
		*sleeps = nil
		calls := 0
		gotCalls, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			return upgrade.VMBusy
		}, stateFn)
		// Initial attempt + workerBusyMaxRetries retries = 11 run calls.
		wantCalls := workerBusyMaxRetries + 1
		if err == nil || gotCalls != wantCalls || calls != wantCalls {
			t.Fatalf("expected non-nil error after %d calls, got gotCalls=%d calls=%d err=%v", wantCalls, gotCalls, calls, err)
		}
		if len(*sleeps) != workerBusyMaxRetries {
			t.Fatalf("expected %d sleeps, got %d", workerBusyMaxRetries, len(*sleeps))
		}
	})

	t.Run("busy_then_state_transitions_stops_immediately", func(t *testing.T) {
		calls := 0
		seq := 0
		_, err := executeWorkerWithBusyRetry("job1", "nonce1", nowFn, func() error {
			calls++
			return upgrade.VMBusy
		}, func() (upgrade.VMState, error) {
			seq++
			st := futureState("job1", "nonce1", now)
			if seq >= 2 {
				st.Phase = "switching" // job started by someone else / advanced
			}
			return st, nil
		})
		if err == nil || calls != 2 {
			t.Fatalf("expected stop at call 2 once phase changes, got calls=%d err=%v", calls, err)
		}
	})
}
