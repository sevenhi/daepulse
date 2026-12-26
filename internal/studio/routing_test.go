package studio

import (
	"context"
	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/subscriptions"
	"strings"
	"testing"
)

func TestRouteBaseline(t *testing.T) {
	full, preview, _ := GenerateStarterConfig(nil, nil)
	for _, check := range RunInvariantLint(full, preview, nil, false) {
		if check.Required && check.Status != "pass" {
			t.Error(check.ID, check.Detail)
		}
	}
	for _, part := range []string{"category-ads-all) -> reject", "category-ads-all) -> block", "dport(443) && !dip", "geosite: spotify", "category-ai-cn", "apple@cn"} {
		if !strings.Contains(full, part) {
			t.Error(part)
		}
	}
	patched, _, _, _ := PatchCustomRules(full, []CustomRule{{Enabled: true, MatchType: "dport", Value: "443", Action: "proxy"}})
	if strings.Index(patched, customRulesStart) < strings.Index(patched, "category-ads-all) -> block") {
		t.Error("custom rule precedes protection")
	}
}

func TestRouteDraftValidation(t *testing.T) {
	for _, modify := range []func(*RouteDraft){
		func(d *RouteDraft) { d.Allow = "Test.Example."; d.Malware = "test.example" },
		func(d *RouteDraft) { d.Deny = "bad.org) -> direct" },
		func(d *RouteDraft) { d.QUIC = "selected" },
		func(d *RouteDraft) { d.Targets["google"] = "google" },
		func(d *RouteDraft) { d.Groups["social"] = "bad'\n}" },
		func(d *RouteDraft) { d.Targets["unknown"] = "proxy" },
	} {
		d := DefaultRouteDraft()
		modify(&d)
		if _, err := CompileRoutes(d); err == nil {
			t.Error("accepted invalid draft", d)
		}
	}
	d := DefaultRouteDraft()
	d.Allow = "VIP.Example."
	d.Deny = "deny.example"
	d.Groups["google"] = "SG1,SG2"
	d.Targets["google"] = "google"
	d.QUIC = "selected"
	d.Limited = []string{"youtube"}
	p, err := CompileRoutes(d)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(p.Traffic, "\n")
	if !strings.Contains(text, "suffix: google.com) -> google") || !strings.Contains(text, "dport(443) && domain(geosite: youtube") || strings.Contains(text, "!dip(geoip: cn)") || len(p.Groups) != 1 {
		t.Fatal(text)
	}
	if strings.Index(text, "domain(full: vip.example) -> proxy") > strings.Index(text, "category-ads-all") || !strings.Contains(text, "domain(full: deny.example) -> block") {
		t.Fatal(text)
	}
	d.DNSAds = false
	d.TrafficAds = false
	d.QUIC = "off"
	p, err = CompileRoutes(d)
	if err != nil || strings.Contains(strings.Join(p.DNS, "")+strings.Join(p.Traffic, ""), "category-ads-all") || strings.Contains(strings.Join(p.Traffic, ""), "dport(443)") {
		t.Fatal("disabled controls not applied")
	}
}
func TestExistingBaseCannotFallBack(t *testing.T) {
	dir := t.TempDir()
	subs, err := subscriptions.NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer subs.Stop()
	if err := subs.SetConfigMode(subscriptions.ConfigModeExistingLayered); err != nil {
		t.Fatal(err)
	}
	svc := NewService(config.StudioConfig{DeployMode: "local"}, subs, nil, nil, dir)
	svc.SetDeployer(mockDeployer{state: "SYNCED"})
	rep, payload := svc.build(context.Background())
	if rep.DeployReady || payload.FullConfig != "" || rep.StarterPreview != "" {
		t.Fatal("missing live config was replaced with template")
	}
	if _, err = svc.Publish(context.Background()); err == nil {
		t.Error("missing base published")
	}
	if err := subs.SetConfigMode(subscriptions.ConfigModeFreshManaged); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.PublishWithTrigger(context.Background(), "auto_safe"); err == nil {
		t.Error("automatic template replacement")
	}
}
func TestShadowedInvariants(t *testing.T) {
	full, preview, _ := GenerateStarterConfig(nil, nil)
	bad := strings.Replace(full, "dscp(4) -> must_direct", "dscp(4) -> proxy # dscp(4) -> must_direct", 1)
	bad = strings.Replace(bad, "domain(geosite: google,", "domain(geosite: google) -> direct\n    domain(geosite: google,", 1)
	bad = strings.Replace(bad, "category-ads-all) -> reject", "category-ads-all) -> cndns", 1)
	failed := map[string]bool{}
	for _, c := range RunInvariantLint(bad, preview, nil, false) {
		if c.Status == "fail" {
			failed[c.ID] = true
		}
	}
	for _, k := range []string{"dscp_bypass", "google_ai_fallback", "starter_ads"} {
		if !failed[k] {
			t.Error(k)
		}
	}
}
