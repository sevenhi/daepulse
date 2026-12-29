package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/studio"
	"github.com/sevenhi/daepulse/internal/subscriptions"
	"github.com/sevenhi/daepulse/internal/telemetry"
)

// ReviewNodes replays the panel's candidate calculation without starting
// listeners, schedulers, probes, publication hooks or subscription refresh.
func ReviewNodes(cfg *config.Config, w io.Writer) error {
	dir := cfg.ResolvedDataDir()
	if cfg.Studio.DeployMode != "local" || cfg.Studio.ManagerScript != "" {
		return errors.New("requires built-in local deployer")
	}
	var snap state.AppState
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || json.Unmarshal(raw, &snap) != nil {
		return errors.New("missing or invalid state")
	}
	if key, e := os.ReadFile(filepath.Join(dir, "quality/exit.key")); e != nil || len(key) != 32 {
		return errors.New("invalid quality store")
	}
	cli := runtimeClient(cfg, snap)
	subs, err := subscriptions.NewManager(dir)
	if err != nil {
		return err
	}
	qm, err := quality.NewManager(dir, cfg.Quality, cli)
	if err != nil {
		return err
	}
	svc := studio.NewService(cfg.Studio, subs, qm, cli, dir)
	svc.SetHousehold(telemetry.NewAdapter(cfg.Telemetry, telemetry.WithDataDir(dir), telemetry.WithDAEClient(cli)))
	report := svc.Rebuild(context.Background())
	if report.AIReview == nil {
		return errors.New("no existing local configuration to review")
	}
	return json.NewEncoder(w).Encode(map[string]any{"publish_mode": report.PublishMode, "ai_review": report.AIReview, "groups": report.GroupDiffs, "recommendations": len(report.Recommendations), "has_changes": report.HasChanges})
}
