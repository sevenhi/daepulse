package telemetry

import (
	"context"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

func TestBuiltinTelemetryConfigAndSnapshots(t *testing.T) {
	dir := t.TempDir()
	a := NewAdapter(config.TelemetryConfig{Enabled: false}, WithDataDir(dir))
	defer a.Stop()

	// Default disabled, toggleable built-in mode
	sum0 := a.GetSummary(nil)
	if sum0["enabled"] != false || sum0["builtin"] != true || sum0["can_toggle"] != true {
		t.Fatalf("unexpected initial summary: %+v", sum0)
	}
	if a.IsAvailable() {
		t.Fatal("expected unavailable when disabled")
	}

	// Write a snapshot and enable config (skipping background network probe by seeding recent snapshot first)
	nowMs := time.Now().UnixMilli()
	snap := map[string]any{
		"at":    nowMs,
		"since": nowMs,
		"groups": []any{
			map[string]any{"name": "ai_service", "member_count": 3, "tcp": "NodeA", "udp": "NodeB"},
		},
		"dns": map[string]any{"PTR": true, "TCP": true, "UDP": true},
		"sites": []any{
			map[string]any{"host": "www.google.com/generate_204", "code": 204, "ms": 120, "expected": 204},
			map[string]any{"host": "www.baidu.com/", "code": 200, "ms": 40, "expected": 200},
		},
		"sample": map[string]any{"continuous": true, "source": "builtin"},
		"lan":    map[string]any{},
		"app":    map[string]any{},
	}
	if err := a.appendBuiltinSnapshot(snap); err != nil {
		t.Fatal(err)
	}

	// Stale snapshot (>7d) should be pruned on next append
	stale := map[string]any{"at": time.Now().Add(-8 * 24 * time.Hour).UnixMilli(), "sites": []any{}}
	if err := a.appendBuiltinSnapshot(stale); err != nil {
		t.Fatal(err)
	}
	if got := a.loadBuiltinSnapshots(); len(got) != 1 {
		t.Fatalf("expected stale snapshot pruned (1 remaining), got %d", len(got))
	}

	rc, err := a.SetRuntimeConfig(context.Background(), true, 15)
	if err != nil {
		t.Fatal(err)
	}
	if !rc.Enabled || rc.IntervalMinutes != 15 {
		t.Fatalf("unexpected runtime config: %+v", rc)
	}

	// Reload from disk verifies persistence
	b := NewAdapter(config.TelemetryConfig{Enabled: false}, WithDataDir(dir))
	defer b.Stop()
	if !b.RuntimeConfig().Enabled || b.RuntimeConfig().IntervalMinutes != 15 {
		t.Fatalf("runtime config did not persist: %+v", b.RuntimeConfig())
	}
	if !b.IsAvailable() {
		t.Fatal("expected available once enabled")
	}

	sum := b.GetSummary(nil)
	if sum["enabled"] != true || sum["available"] != true || sum["snapshot_count"] != 1 {
		t.Fatalf("unexpected enabled summary: %+v", sum)
	}
	aiHist, ok := sum["ai_history"].([]map[string]any)
	if !ok || len(aiHist) != 1 || aiHist[0]["tcp"] != "NodeA" {
		t.Fatalf("unexpected ai_history: %+v", sum["ai_history"])
	}

	probes := b.GetProbes()
	rows, ok := probes["probes"].([]map[string]any)
	if !ok || len(rows) != 2 {
		t.Fatalf("expected 2 probe rows, got %+v", probes["probes"])
	}
}
