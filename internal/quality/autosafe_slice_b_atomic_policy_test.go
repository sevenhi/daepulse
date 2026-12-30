package quality

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

func sliceBSeedAtomicPolicy(t *testing.T, m *Manager) {
	t.Helper()
	p := m.Store().Policy()
	p.Enabled = true
	p.PublishMode = "auto_safe"
	p.ScheduleMode = "weekly"
	p.Timezone = "Asia/Shanghai"
	p.BlackoutWindows = []string{}
	p.EvidenceTier = EvidenceTierBuiltinReachability
	p.EvidenceTierConfirmed = true
	p.CoreType = "mihomo"
	p.CorePath = "/old/core"
	p.CoreSHA256 = "old-sha"
	if err := m.Store().SavePolicy(p); err != nil {
		t.Fatal(err)
	}
}

func sliceBRevokeMonitor(p *Policy) error {
	p.EvidenceTier = EvidenceTierMonitorStreaming
	p.EvidenceTierConfirmed = false
	p.PublishMode = "manual"
	return nil
}

func sliceBFakeCoreBinary(t *testing.T, dir, name, output string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	script := "#!/bin/sh\necho '" + output + "'\n"
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSliceBUpdatePolicyHoldLockAcrossReadModifyWrite(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sliceBSeedAtomicPolicy(t, m)
	st := m.Store()

	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, uerr := st.UpdatePolicy(func(p *Policy) error {
			p.ScheduleMode = "interval"
			p.ScheduleIntervalH = 12
			p.ScheduleAnchorHHMM = "04:00"
			close(firstEntered)
			<-releaseFirst
			return nil
		})
		if uerr != nil {
			t.Errorf("first update: %v", uerr)
		}
	}()
	<-firstEntered

	// The second read-modify-write must wait for the first to finish and must
	// observe its committed fields instead of a stale pre-update snapshot.
	secondDone := make(chan struct{})
	secondSawSchedule := false
	go func() {
		defer wg.Done()
		defer close(secondDone)
		_, uerr := st.UpdatePolicy(func(p *Policy) error {
			if p.ScheduleMode == "interval" && p.ScheduleIntervalH == 12 && p.ScheduleAnchorHHMM == "04:00" {
				secondSawSchedule = true
			}
			return sliceBRevokeMonitor(p)
		})
		if uerr != nil {
			t.Errorf("second update: %v", uerr)
		}
	}()
	select {
	case <-secondDone:
		t.Fatal("second UpdatePolicy interleaved before first released the write lock")
	case <-time.After(40 * time.Millisecond):
	}
	close(releaseFirst)
	wg.Wait()
	if !secondSawSchedule {
		t.Fatal("second UpdatePolicy observed stale policy instead of latest committed fields")
	}
	got := st.Policy()
	if got.EvidenceTier != EvidenceTierMonitorStreaming || got.EvidenceTierConfirmed || got.PublishMode != "manual" {
		t.Fatalf("revoked policy fields resurrected: %+v", got)
	}
	if got.ScheduleMode != "interval" || got.ScheduleIntervalH != 12 || got.ScheduleAnchorHHMM != "04:00" {
		t.Fatalf("schedule update lost: %+v", got)
	}
}

func TestSliceBConcurrentDisableVsRevokeNeverResurrectsPolicy(t *testing.T) {
	for round := 0; round < 8; round++ {
		dir := t.TempDir()
		m, err := NewManager(dir, config.QualityConfig{Enabled: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		sliceBSeedAtomicPolicy(t, m)
		start := make(chan struct{})
		errCh := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			errCh <- m.Disable()
		}()
		go func() {
			defer wg.Done()
			<-start
			_, uerr := m.Store().UpdatePolicy(sliceBRevokeMonitor)
			errCh <- uerr
		}()
		close(start)
		wg.Wait()
		close(errCh)
		for uerr := range errCh {
			if uerr != nil {
				t.Fatalf("round %d operation error: %v", round, uerr)
			}
		}
		got := m.Store().Policy()
		if got.Enabled {
			t.Fatalf("round %d disable lost: %+v", round, got)
		}
		if got.EvidenceTier != EvidenceTierMonitorStreaming || got.EvidenceTierConfirmed || got.PublishMode != "manual" {
			t.Fatalf("round %d disable resurrected revoked tier/confirmation/publish_mode: %+v", round, got)
		}
		reloaded, err := OpenStore(dir, config.QualityConfig{Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		persisted := reloaded.Policy()
		if persisted.Enabled || persisted.EvidenceTier != EvidenceTierMonitorStreaming || persisted.EvidenceTierConfirmed || persisted.PublishMode != "manual" {
			t.Fatalf("round %d persisted policy mismatch: %+v", round, persisted)
		}
	}
}

func TestSliceBConcurrentCoreSaveVsRevokeNeverResurrectsPolicy(t *testing.T) {
	cases := []struct {
		name string
		save func(m *Manager, corePath string) error
	}{
		{
			name: "switch_core",
			save: func(m *Manager, corePath string) error {
				return m.Installer().SwitchCore("sing-box", corePath)
			},
		},
		{
			name: "install_local",
			save: func(m *Manager, corePath string) error {
				return m.Installer().Install(context.Background(), InstallCoreRequest{
					Mode: "local", CoreType: "sing-box", LocalPath: corePath, EnableQuality: true,
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for round := 0; round < 6; round++ {
				dir := t.TempDir()
				m, err := NewManager(dir, config.QualityConfig{Enabled: true}, nil)
				if err != nil {
					t.Fatal(err)
				}
				sliceBSeedAtomicPolicy(t, m)
				corePath := sliceBFakeCoreBinary(t, dir, "sing-box", "sing-box version 1.14.11")
				start := make(chan struct{})
				errCh := make(chan error, 2)
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					errCh <- tc.save(m, corePath)
				}()
				go func() {
					defer wg.Done()
					<-start
					_, uerr := m.Store().UpdatePolicy(sliceBRevokeMonitor)
					errCh <- uerr
				}()
				close(start)
				wg.Wait()
				close(errCh)
				for uerr := range errCh {
					if uerr != nil {
						t.Fatalf("round %d operation error: %v", round, uerr)
					}
				}
				got := m.Store().Policy()
				if got.CoreType != "sing-box" || got.CorePath != corePath || got.CoreSHA256 == "" || !got.Enabled {
					t.Fatalf("round %d core save lost: %+v", round, got)
				}
				if got.EvidenceTier != EvidenceTierMonitorStreaming || got.EvidenceTierConfirmed || got.PublishMode != "manual" {
					t.Fatalf("round %d core save resurrected revoked tier/confirmation/publish_mode: %+v", round, got)
				}
				reloaded, err := OpenStore(dir, config.QualityConfig{Enabled: true})
				if err != nil {
					t.Fatal(err)
				}
				persisted := reloaded.Policy()
				if persisted.CoreType != "sing-box" || persisted.EvidenceTier != EvidenceTierMonitorStreaming || persisted.EvidenceTierConfirmed || persisted.PublishMode != "manual" {
					t.Fatalf("round %d persisted core/revoke mismatch: %+v", round, persisted)
				}
			}
		})
	}
}

func TestAuthRevisionMigrationAndHistoryIsolation(t *testing.T) {
	dir := t.TempDir()
	cfg := config.QualityConfig{Enabled: true}
	store, err := OpenStore(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if store.Policy().AuthRevision != 1 {
		t.Fatal("new policy revision")
	}
	if err := os.WriteFile(store.policyPath, []byte(`{"evidence_generation":4,"publish_mode":"manual","evidence_tier":"builtin_reachability","timezone":"Asia/Shanghai"}`), 0600); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := store.Policy()
	if p.AuthRevision != 1 {
		t.Fatal("legacy revision")
	}
	p.AuthRevision = 99
	p.EvidenceTierConfirmed = true
	if err := store.SavePolicy(p); err != nil {
		t.Fatal(err)
	}
	p = store.Policy()
	if p.AuthRevision != 2 || p.EvidenceGeneration != 4 {
		t.Fatal("confirmation affected history or trusted external counter")
	}
	now := time.Date(2026, 12, 25, 13, 30, 0, 0, time.UTC)
	var score *NodeScore
	for _, at := range []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now} {
		obs := sliceBBuiltinObs(p, at, sliceABinding(), store.HistoryBinding(), sliceBBuiltinReport(at, "", ""))
		n := ApplyObservation(score, obs, p)
		score = &n
	}
	if err := store.SaveScores(map[string]NodeScore{score.Name: *score}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"auto_safe", "manual"} {
		if _, err := store.UpdatePolicy(func(p *Policy) error { p.PublishMode = mode; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	p, err = store.UpdatePolicy(func(p *Policy) error { p.BatchSize = 7; return nil })
	if err != nil || p.AuthRevision != 4 || p.EvidenceGeneration != 4 {
		t.Fatal("unexpected revision after mode cycle and unrelated save", err)
	}
	got := store.ScoresMap()[score.Name]
	got.RefreshEvidenceWithPolicy(now, p)
	if a := got.Evidence["ai_service"]; a.Windows != 3 || !a.Ready {
		t.Fatalf("mode cycle lost history: %+v", a)
	}
	p, err = store.UpdatePolicy(func(p *Policy) error {
		p.EvidenceTier = EvidenceTierMonitorStreaming
		p.EvidenceTierConfirmed = false
		return nil
	})
	if err != nil || p.AuthRevision != 5 || p.EvidenceGeneration != 5 {
		t.Fatal("tier switch must advance both once", err)
	}
}
