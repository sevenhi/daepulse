package studio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
)

func TestValidateAndRenderRule(t *testing.T) {
	cases := []struct {
		rule    CustomRule
		want    string
		wantErr bool
	}{
		{CustomRule{MatchType: "domain_suffix", Value: "cursor.sh, x.ai", Action: "ai_service"}, "domain(suffix: cursor.sh, suffix: x.ai) -> ai_service", false},
		{CustomRule{MatchType: "domain_full", Value: "api.example.com", Action: "proxy"}, "domain(full: api.example.com) -> proxy", false},
		{CustomRule{MatchType: "domain_keyword", Value: "openai", Action: "ai_service"}, "domain(keyword: openai) -> ai_service", false},
		{CustomRule{MatchType: "geosite", Value: "openai, category-games@cn", Action: "direct"}, "domain(geosite: openai, geosite: category-games@cn) -> direct", false},
		{CustomRule{MatchType: "dip", Value: "203.0.113.0/24", Action: "jp_work"}, "dip(203.0.113.0/24) -> jp_work", false},
		{CustomRule{MatchType: "sip", Value: "192.0.2.10/32", Action: "download"}, "sip(192.0.2.10/32) -> download", false},
		{CustomRule{MatchType: "dport", Value: "443, 8000-8080", Action: "direct"}, "dport(443, 8000-8080) -> direct", false},
		{CustomRule{MatchType: "raw", Value: "l4proto(udp) && dport(50000-60000) -> direct"}, "l4proto(udp) && dport(50000-60000) -> direct", false},
		// Injection / invalid rejections
		{CustomRule{MatchType: "domain_suffix", Value: "evil.com\nfoo -> block", Action: "direct"}, "", true},
		{CustomRule{MatchType: "domain_suffix", Value: "evil.com}", Action: "direct"}, "", true},
		{CustomRule{MatchType: "domain_suffix", Value: "evil.com", Action: "bad action!"}, "", true},
		{CustomRule{MatchType: "dport", Value: "abc", Action: "direct"}, "", true},
		{CustomRule{MatchType: "raw", Value: "no arrow here"}, "", true},
	}
	for _, tc := range cases {
		got, err := ValidateAndRenderRule(tc.rule)
		if tc.wantErr {
			if err == nil {
				t.Errorf("expected error for %+v, got %q", tc.rule, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ValidateAndRenderRule(%+v) = (%q, %v), want %q", tc.rule, got, err, tc.want)
		}
	}
}

func TestPatchCustomRulesInsertUpdateRemove(t *testing.T) {
	base := `routing {
    dscp(4) -> must_direct
    dip(geoip: private) && !dport(53) -> must_direct
    domain(geosite: private) -> direct
    domain(geosite: google) -> ai_service
    fallback: proxy
}
`
	rules := []CustomRule{
		{ID: "r1", Enabled: true, MatchType: "domain_suffix", Value: "cursor.sh", Action: "ai_service", Comment: "AI editor"},
		{ID: "r2", Enabled: false, MatchType: "domain_full", Value: "disabled.example", Action: "block"},
	}
	patched, cnt, changed, err := PatchCustomRules(base, rules)
	if err != nil || !changed || cnt != 1 {
		t.Fatalf("PatchCustomRules insert failed: cnt=%d changed=%v err=%v", cnt, changed, err)
	}
	privIdx := strings.Index(patched, "domain(geosite: private)")
	startIdx := strings.Index(patched, customRulesStart)
	googleIdx := strings.Index(patched, "domain(geosite: google)")
	if !(privIdx < startIdx && startIdx < googleIdx) {
		t.Fatalf("custom rules not placed between private direct and default rules:\n%s", patched)
	}
	if strings.Contains(patched, "disabled.example") {
		t.Fatalf("disabled rule should not be rendered")
	}

	// Update in place
	rules[0].Value = "x.ai"
	updated, cnt, changed, err := PatchCustomRules(patched, rules)
	if err != nil || !changed || cnt != 1 {
		t.Fatalf("PatchCustomRules update failed: cnt=%d changed=%v err=%v", cnt, changed, err)
	}
	if strings.Contains(updated, "cursor.sh") || !strings.Contains(updated, "x.ai") {
		t.Fatalf("expected cursor.sh replaced with x.ai:\n%s", updated)
	}

	// Remove cleanly when empty
	removed, cnt, changed, err := PatchCustomRules(updated, nil)
	if err != nil || !changed || cnt != 0 {
		t.Fatalf("PatchCustomRules remove failed: cnt=%d changed=%v err=%v", cnt, changed, err)
	}
	if strings.Contains(removed, customRulesStart) || strings.Contains(removed, customRulesEnd) {
		t.Fatalf("expected markers removed cleanly:\n%s", removed)
	}
	if removed != base {
		t.Fatalf("expected restored base config, got:\n%s", removed)
	}
}

func TestPatchCustomGroupsAutoAndManual(t *testing.T) {
	live := `dns {
    upstream { cndns: 'udp://223.5.5.5:53' }
    routing { request { fallback: cndns } }
}
node {
    JP_01: 'ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.1:443#JP_01'
    SG_01: 'vless://11111111-2222-3333-4444-555555555555@198.51.100.2:443#SG_01'
    HK_01: 'ss://YWVzLTEyOC1nY206cGFzcw==@198.51.100.3:443#HK_01'
}
group {
    proxy {
        filter: name('JP_01', 'SG_01')
        policy: min_moving_avg
    }
    ai_service {
        filter: name('SG_01') [add_latency: -1000ms]
        policy: min_moving_avg
    }
}
routing {
    dscp(4) -> must_direct
    pname(tailscaled) && l4proto(udp) -> must_direct
    dip(geoip: private) && !dport(53) -> must_direct
    dip(geoip: cn) && !dport(53) -> must_direct
    domain(geosite: google) -> ai_service
    fallback: proxy
}
`
	scores := []quality.NodeScore{
		{Name: "JP_01", Alive: true, CountryCF: "JP", AIReady: true, BusinessReady: true, StreamReady: true, P50MS: 120, GroupScores: map[string]float64{"proxy": 90, "ai_service": 90}},
		{Name: "SG_01", Alive: true, CountryCF: "SG", AIReady: true, StreamReady: true, P50MS: 150, GroupScores: map[string]float64{"proxy": 85}},
		{Name: "HK_01", Alive: true, CountryCF: "HK", AIReady: false, StreamReady: true, P50MS: 80, GroupScores: map[string]float64{"proxy": 95}},
	}
	groups := []CustomGroup{
		{Name: "jp_work", Policy: "min_moving_avg", Mode: "auto", IncludeCountries: []string{"JP"}, ExcludeCountries: []string{"HK"}, RequireAI: true, MaxNodes: 3, MinNodes: 1},
		{Name: "manual_pick", Policy: "fixed(0)", Mode: "manual", ManualNodes: []string{"SG_01", "MISSING"}, MaxNodes: 5, MinNodes: 1},
	}

	patched, diffs, changed, err := PatchCustomGroups(live, groups, scores)
	if err != nil || !changed || len(diffs) != 2 {
		t.Fatalf("PatchCustomGroups failed: changed=%v len(diffs)=%d err=%v", changed, len(diffs), err)
	}
	if !strings.Contains(patched, "jp_work {") || !strings.Contains(patched, "manual_pick {") {
		t.Fatalf("missing custom group blocks:\n%s", patched)
	}
	if strings.Contains(diffs[0].Added[0], "HK") || diffs[0].Added[0] != "JP_01" {
		t.Fatalf("expected JP_01 selected for jp_work, got %+v", diffs[0])
	}
	if len(diffs[1].Skipped) != 1 || diffs[1].Skipped[0] != "MISSING" {
		t.Fatalf("expected MISSING skipped in manual_pick, got %+v", diffs[1])
	}

	// Verify redaction + 8/8 invariant lint
	preview := RedactConfigForPreview(patched)
	checks := RunInvariantLint(preview, preview, []string{"SG_01"}, true)
	for _, c := range checks {
		if c.Status != "pass" {
			t.Fatalf("lint check %s failed: %s (%s)", c.ID, c.Status, c.Detail)
		}
	}
}

func TestGeoDataSHA256AndLocalRollback(t *testing.T) {
	dir := t.TempDir()
	data := []byte("fake-geodata-content")
	sum := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sum[:])

	parsed, err := ParseSHA256SumFile(sumHex + "  geoip.dat\n")
	if err != nil || parsed != sumHex {
		t.Fatalf("ParseSHA256SumFile failed: %q %v", parsed, err)
	}

	srcIP := filepath.Join(dir, "new_geoip.dat")
	srcSite := filepath.Join(dir, "new_geosite.dat")
	dstIP := filepath.Join(dir, "geoip.dat")
	dstSite := filepath.Join(dir, "geosite.dat")
	cfgPath := filepath.Join(dir, "config.dae")
	_ = os.WriteFile(srcIP, data, 0o644)
	_ = os.WriteFile(srcSite, data, 0o644)
	_ = os.WriteFile(dstIP, []byte("old-ip"), 0o644)
	_ = os.WriteFile(dstSite, []byte("old-site"), 0o644)
	_ = os.WriteFile(cfgPath, []byte("global {}\n"), 0o600)

	if _, err := VerifyFileSHA256(srcIP, sumHex); err != nil {
		t.Fatalf("expected SHA256 verify pass: %v", err)
	}
	if _, err := VerifyFileSHA256(srcIP, strings.Repeat("0", 64)); err == nil {
		t.Fatalf("expected SHA256 mismatch error")
	}

	// Failing fake dae validate must restore old files
	fakeBin := t.TempDir()
	_ = os.WriteFile(filepath.Join(fakeBin, "dae"), []byte("#!/bin/sh\nexit 1\n"), 0o755)
	t.Setenv("PATH", fakeBin+":"+os.Getenv("PATH"))

	gm := NewGeoDataManager(config.StudioConfig{DeployMode: "local", ConfigPath: cfgPath}, OpenRulesStore(dir), nil, nil)
	err = gm.installLocalGeoData(context.Background(),
		map[string]string{"geoip.dat": srcIP, "geosite.dat": srcSite},
		map[string]string{"geoip.dat": dstIP, "geosite.dat": dstSite},
	)
	if err == nil {
		t.Fatalf("expected validation error")
	}
	gotOld, _ := os.ReadFile(dstIP)
	if string(gotOld) != "old-ip" {
		t.Fatalf("expected rollback to old-ip, got %q", string(gotOld))
	}
}
