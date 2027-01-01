package quality

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestDrainWritersWaitsForTrackedCallbacks(t *testing.T) {
	m := &Manager{
		stopCh: make(chan struct{}),
		wakeCh: make(chan struct{}, 1),
	}
	// Simulate a long-running completion callback tracked by m.wg (same pattern
	// as executeRun's callback launch).
	m.wg.Add(1)
	finished := make(chan struct{})
	go func() {
		defer m.wg.Done()
		time.Sleep(250 * time.Millisecond)
		atomic.StoreInt32(new(int32), 1)
		close(finished)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	m.DrainWriters(ctx)
	if time.Since(start) < 200*time.Millisecond {
		t.Fatalf("DrainWriters returned before tracked work completed (%v)", time.Since(start))
	}
	select {
	case <-finished:
	default:
		t.Fatal("callback still running after DrainWriters returned")
	}
}
