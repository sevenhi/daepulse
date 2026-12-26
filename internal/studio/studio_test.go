package studio

import (
	"context"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

func TestStarterConfigRedactionAndLinter(t *testing.T) {
	nodes := []subscriptions.ParsedNode{
		{
			Name:        "SELF_SG_GCP_01",
			Proto:       "vless",
			Region:      "SG",
			Server:      "203.0.113.10",
			Port:        443,
			Pinned:      true,
			OriginalURI: "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality#SELF_SG_GCP_01",
		},
		{
			Name:        "US_Edge_01",
			Proto:       "anytls",
			Region:      "US",
			Server:      "198.51.100.20",
			Port:        443,
			OriginalURI: "anytls://secret-pass@198.51.100.20:443#US_Edge_01",
		},
		{
			Name:        "HK_HKBN_01",
			Proto:       "anytls",
			Region:      "HK",
			Server:      "198.51.100.30",
			Port:        443,
			OriginalURI: "anytls://secret-hk@198.51.100.30:443#HK_HKBN_01",
		},
	}

	full, preview, err := GenerateStarterConfig(nodes, []string{"SELF_SG_GCP_01"})
	if err != nil {
		t.Fatalf("GenerateStarterConfig: %v", err)
	}
	if !strings.Contains(full, "SELF_SG_GCP_01") || !strings.Contains(full, "203.0.113.10") {
		t.Fatalf("full config missing pinned node or anti-loop direct rule")
	}
	for _, secret := range []string{"11111111-2222", "secret-pass", "secret-hk", "203.0.113.10", "198.51.100.20", "vless://", "anytls://"} {
		if strings.Contains(preview, secret) {
			t.Fatalf("redacted preview leaked %q:\n%s", secret, preview)
		}
	}

	checks := RunInvariantLint(preview, preview, []string{"SELF_SG_GCP_01"}, true)
	if len(checks) != 8 {
		t.Fatalf("expected 8 checks, got %d", len(checks))
	}
	for _, c := range checks {
		if c.Status != "pass" {
			t.Fatalf("expected check %s to pass, got %s (%s)", c.ID, c.Status, c.Detail)
		}
	}

	// Negative lint test: missing google rule + secret leak
	bad := "node {\n  x: 'vless://11111111-2222-3333-4444-555555555555@198.51.100.99:443#X'\n}\n"
	badChecks := RunInvariantLint(bad, bad, []string{"SELF_SG_GCP_01"}, true)
	fails := 0
	for _, c := range badChecks {
		if c.Status == "fail" {
			fails++
		}
	}
	if fails < 5 {
		t.Fatalf("expected multiple lint failures on bad config, got %d", fails)
	}
}

func TestStarterConfigLANAndSecretExtraction(t *testing.T) {
	fullLAN, _, err := GenerateStarterConfigWithLAN(nil, nil, "br-lan")
	if err != nil {
		t.Fatalf("GenerateStarterConfigWithLAN(br-lan): %v", err)
	}
	if !strings.Contains(fullLAN, "lan_interface: br-lan") || !strings.Contains(fullLAN, "wan_interface: auto") {
		t.Fatalf("expected br-lan and wan_interface: auto, got:\n%s", fullLAN)
	}
	sec := ExtractAPISecret(fullLAN)
	if len(sec) != 32 {
		t.Fatalf("expected 32-hex extracted api.secret, got %q", sec)
	}

	fullHost, previewHost, err := GenerateStarterConfigWithLAN(nil, nil, "")
	if err != nil {
		t.Fatalf("GenerateStarterConfigWithLAN(empty): %v", err)
	}
	if strings.Contains(fullHost, "lan_interface:") || !strings.Contains(fullHost, "wan_interface: auto") {
		t.Fatalf("expected lan_interface omitted when empty, got:\n%s", fullHost)
	}
	if ExtractAPISecret(previewHost) != "" {
		t.Fatalf("expected redacted preview secret to extract as empty")
	}
}

type mockDeployer struct {
	state string
}

func (m mockDeployer) Inspect(context.Context) RollbackInfo {
	return RollbackInfo{Mode: "local", State: m.state, DeployEnabled: true}
}
func (m mockDeployer) ReadLiveConfig(context.Context) (string, string, error) {
	return "", "", nil
}
func (m mockDeployer) VerifyConnectivity(context.Context) ([]StepResult, bool) {
	return []StepResult{{Name: "mock", Status: "ok"}}, true
}
func (m mockDeployer) Publish(context.Context, DeployPayload) (PublishResult, error) {
	return PublishResult{OK: true}, nil
}
func (m mockDeployer) Rollback(context.Context) (PublishResult, error) {
	return PublishResult{OK: true}, nil
}

func TestPublishBlockedWhenReadonlyOrStale(t *testing.T) {
	// Blocked when no write target configured (deploy_mode: readonly)
	svc := NewService(config.StudioConfig{DeployMode: "readonly"}, nil, nil, nil, t.TempDir())
	if _, err := svc.Publish(context.Background()); err == nil {
		t.Fatalf("expected publish blocked when deploy_mode=readonly")
	}

	// Manual mode ALLOWS manual Publish (when target configured) and blocks MaybeAutoPublish
	dirManual := t.TempDir()
	qmManual, err := quality.NewManager(dirManual, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := qmManual.Store().Policy()
	pol.PublishMode = "manual"
	if err := qmManual.Store().SavePolicy(pol); err != nil {
		t.Fatal(err)
	}
	svcManual := NewService(config.StudioConfig{DeployMode: "local"}, nil, qmManual, nil, dirManual)
	svcManual.SetDeployer(mockDeployer{state: "SYNCED"})
	if res, err := svcManual.Publish(context.Background()); err != nil || !res.OK {
		t.Fatalf("expected manual publish allowed when publish_mode=manual, got res=%+v err=%v", res, err)
	}
	if ok, reason := svcManual.MaybeAutoPublish(context.Background(), quality.QualityRun{}); ok {
		t.Fatalf("expected MaybeAutoPublish blocked in manual mode, got ok=%v reason=%q", ok, reason)
	}

	// Allowed when rollback-status is STALE and publish_mode == manual
	dirStale := t.TempDir()
	qmStale, err := quality.NewManager(dirStale, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol2 := qmStale.Store().Policy()
	pol2.PublishMode = "manual"
	if err := qmStale.Store().SavePolicy(pol2); err != nil {
		t.Fatal(err)
	}
	svc2 := NewService(config.StudioConfig{DeployMode: "local"}, nil, qmStale, nil, dirStale)
	svc2.SetDeployer(mockDeployer{state: "STALE"})
	if res, err := svc2.Publish(context.Background()); err != nil || !res.OK {
		t.Fatalf("expected publish allowed when STALE in manual mode, got res=%+v err=%v", res, err)
	}
}
