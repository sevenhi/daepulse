package quality

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

func syntheticSourceSnap(gen uint64, incomplete bool, credential string) subscriptions.Snapshot {
	node := subscriptions.ParsedNode{
		Name:        "SYNTH_TROJAN_SRC",
		Proto:       "trojan",
		Server:      "192.0.2.10",
		Port:        443,
		SourceID:    "sub-synth",
		OriginalURI: "trojan://" + credential + "@192.0.2.10:443?sni=a.example.invalid#SYNTH_TROJAN_SRC",
	}
	return subscriptions.Snapshot{
		MergedNodes:            []subscriptions.ParsedNode{node},
		EnabledRawNodes:        []subscriptions.ParsedNode{node},
		Generation:             gen,
		TrojanSourceIncomplete: incomplete,
	}
}

func TestTrojanSidecarBoundedMemoryOnlyAndGenerationInvalidation(t *testing.T) {
	dir := t.TempDir()
	qm, err := NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap1 := syntheticSourceSnap(1, false, "SYNTH_CRED_SIDECAR")
	qm.ObserveSourceSnapshot(snap1)

	for i := 0; i < 11; i++ {
		id := fmt.Sprintf("run-%02d", i)
		if err := qm.Store().SaveRun(QualityRun{ID: id, Status: "succeeded"}, 30); err != nil {
			t.Fatal(err)
		}
		if !qm.RecordTrojanSidecar(id, snap1) {
			t.Fatalf("succeeded run %s should be recorded", id)
		}
	}
	if count := qm.TrojanSidecarCount(); count != maxTrojanSidecars {
		t.Fatalf("sidecar bound=%d, want %d", count, maxTrojanSidecars)
	}
	latest, ok := qm.LatestTrojanSidecar()
	if !ok || latest.RunID != "run-10" {
		t.Fatalf("latest sidecar=%+v ok=%v, want run-10", latest.RunID, ok)
	}
	if !qm.SetTrojanSidecarPayload("run-10", "SYNTH_SIDECAR_PAYLOAD_SECRET") {
		t.Fatal("expected to attach memory payload")
	}

	if err := qm.Store().SaveRun(QualityRun{ID: "run-failed", Status: "failed"}, 30); err != nil {
		t.Fatal(err)
	}
	if qm.RecordTrojanSidecar("run-failed", snap1) {
		t.Fatal("failed run must never record a sidecar")
	}
	if err := qm.Store().SaveRun(QualityRun{ID: "run-incomplete", Status: "succeeded"}, 30); err != nil {
		t.Fatal(err)
	}
	if qm.RecordTrojanSidecar("run-incomplete", syntheticSourceSnap(1, true, "SYNTH_CRED_SIDECAR")) {
		t.Fatal("incomplete source snapshot must never record a sidecar")
	}

	var prevSeen []TrojanSidecar
	var nextSeen subscriptions.Snapshot
	calls := 0
	qm.SetTrojanSidecarInvalidator(func(prev []TrojanSidecar, next subscriptions.Snapshot) {
		calls++
		prevSeen = append([]TrojanSidecar(nil), prev...)
		nextSeen = next
	})
	snap2 := syntheticSourceSnap(2, false, "SYNTH_CRED_SIDECAR_V2")
	stale := qm.ObserveSourceSnapshot(snap2)
	if len(stale) != maxTrojanSidecars || len(prevSeen) != maxTrojanSidecars || calls != 1 || nextSeen.Generation != 2 {
		t.Fatalf("generation invalidation: stale=%d prev=%d calls=%d nextGen=%d", len(stale), len(prevSeen), calls, nextSeen.Generation)
	}
	if qm.TrojanSidecarCount() != 0 {
		t.Fatal("old generation sidecars must be invalidated")
	}
	if _, ok := qm.LatestTrojanSidecar(); ok {
		t.Fatal("stale sidecar still visible")
	}

	// Same-generation incomplete snapshot must also fail closed.
	if err := qm.Store().SaveRun(QualityRun{ID: "run-20", Status: "succeeded"}, 30); err != nil {
		t.Fatal(err)
	}
	if !qm.RecordTrojanSidecar("run-20", snap2) {
		t.Fatal("expected run-20 sidecar at current generation")
	}
	if !qm.SetTrojanSidecarPayload("run-20", "SYNTH_SIDECAR_PAYLOAD_SECRET") {
		t.Fatal("expected payload")
	}
	qm.ObserveSourceSnapshot(syntheticSourceSnap(2, true, "SYNTH_CRED_SIDECAR_V2"))
	if qm.TrojanSidecarCount() != 0 || calls != 2 {
		t.Fatalf("incomplete snapshot must clear sidecars: count=%d calls=%d", qm.TrojanSidecarCount(), calls)
	}

	// Memory-only sidecar payload must never appear in any file on disk.
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr == nil && strings.Contains(string(raw), "SYNTH_SIDECAR_PAYLOAD_SECRET") {
			t.Errorf("sidecar payload persisted to disk: %s", path)
		}
		return nil
	})
}
