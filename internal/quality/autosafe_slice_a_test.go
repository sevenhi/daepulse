package quality

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

func sliceAPolicy() Policy {
	p := DefaultPolicy(config.QualityConfig{Enabled: true})
	p.Timezone = "Asia/Shanghai"
	p.EvidenceTier = EvidenceTierMonitorStreaming
	return p
}

func sliceABinding() string { return strings.Repeat("a", 64) }

func sliceAObs(at time.Time, checks map[string]checkResult, exit, binding, token string, observed, alive bool) NodeObservation {
	obs := NodeObservation{
		Name: "candidate", Alive: alive, LatencyMS: 180, P95MS: 400,
		AIReady: true, StreamReady: true, ExitHash: exit,
		CountryCF: "US", CountryIPInfo: "US", ASN: "AS1",
		CheckedAt: at.Format(time.RFC3339), Binding: binding, HistoryBinding: token,
		BusinessObserved: observed,
	}
	if alive && observed {
		obs.Business = summarizeBusiness(checks, at)
	}
	return obs
}

func sliceATrojanRaw(overrides map[string]any) map[string]any {
	raw := map[string]any{
		"type":     "trojan",
		"password": "test-trojan-password",
		"sni":      "example.com",
	}
	for k, v := range overrides {
		if v == nil {
			delete(raw, k)
			continue
		}
		raw[k] = v
	}
	return raw
}

func TestSliceACertModeSamplerStampsInMemoryProvenance(t *testing.T) {
	cases := []struct {
		name       string
		node       FeedNode
		wantMode   string
		wantSource string
	}{
		{
			name:       "trojan_uri_default_strict",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: "trojan://p@example.com:443?sni=example.com#frag", Raw: sliceATrojanRaw(nil)},
			wantMode:   CertModeStrict,
			wantSource: certSourceURIDefault,
		},
		{
			name:       "trojan_uri_allow_insecure",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: "trojan://p@example.com:443?allowInsecure=1", Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			wantMode:   CertModeInsecure,
			wantSource: "uri_allowinsecure",
		},
		{
			name:       "trojan_uri_cert_mode_pin_unsupported",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: "trojan://p@example.com:443?cert_mode=pin&cert_pin=abc", Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "trojan_uri_cert_pin_unsupported",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: "trojan://p@example.com:443?cert_pin=abc", Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "trojan_uri_explicit_conflicts_with_skip",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: "trojan://p@example.com:443?cert_mode=strict&allowInsecure=1", Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "trojan_clash_skip_true",
			node:       FeedNode{Name: "n", Proto: "trojan", Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			wantMode:   CertModeInsecure,
			wantSource: certSourceClashSkip,
		},
		{
			name:       "trojan_clash_default_strict",
			node:       FeedNode{Name: "n", Proto: "trojan", Raw: sliceATrojanRaw(nil)},
			wantMode:   CertModeStrict,
			wantSource: certSourceClashDefault,
		},
		{
			name:       "non_trojan_not_applicable",
			node:       FeedNode{Name: "n", Proto: "anytls", URI: "anytls://p@example.com:443"},
			wantMode:   "",
			wantSource: certSourceNotApplicable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs := NewNodeObservation(tc.node, nil, "2026-12-26T00:00:00Z")
			if obs.CertMode != tc.wantMode || obs.CertModeSource != tc.wantSource {
				t.Fatalf("mode=%q source=%q want mode=%q source=%q", obs.CertMode, obs.CertModeSource, tc.wantMode, tc.wantSource)
			}
		})
	}
}

func TestSliceACertModePerCorePolicyMatchesGeneratedOutbound(t *testing.T) {
	strictURI := "trojan://p@example.com:443?sni=example.com#n"
	insecureURI := "trojan://p@example.com:443?allowInsecure=1"
	pinURI := "trojan://p@example.com:443?sni=example.com&cert_mode=pin&cert_pin=wrong-pin"
	pinOnlyURI := "trojan://p@example.com:443?cert_pin=wrong-pin"
	cases := []struct {
		name       string
		core       string
		node       FeedNode
		wantMode   string
		wantSource string
	}{
		{
			name:       "singbox_strict_match_control",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: strictURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   CertModeStrict,
			wantSource: certSourceURIDefault,
		},
		{
			name:       "mihomo_strict_match_control",
			core:       "mihomo",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: strictURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   CertModeStrict,
			wantSource: certSourceURIDefault,
		},
		{
			name:       "both_cores_strict_match_control",
			core:       "",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: strictURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   CertModeStrict,
			wantSource: certSourceURIDefault,
		},
		{
			name:       "singbox_insecure_match_control",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: insecureURI, Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			wantMode:   CertModeInsecure,
			wantSource: "uri_allowinsecure",
		},
		{
			name:       "mihomo_insecure_match_control",
			core:       "mihomo",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: insecureURI, Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			wantMode:   CertModeInsecure,
			wantSource: "uri_allowinsecure",
		},
		{
			name:       "both_cores_insecure_match_control",
			core:       "",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: insecureURI, Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			wantMode:   CertModeInsecure,
			wantSource: "uri_allowinsecure",
		},
		{
			name:       "declared_insecure_actual_strict_singbox",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: insecureURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "declared_insecure_actual_strict_mihomo",
			core:       "mihomo",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: insecureURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "declared_insecure_actual_strict_both",
			core:       "",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: insecureURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "declared_strict_actual_insecure_singbox",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: strictURI, Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "declared_strict_actual_insecure_mihomo",
			core:       "mihomo",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: strictURI, Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "declared_strict_actual_insecure_both",
			core:       "",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: strictURI, Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "pin_uri_unsupported_singbox",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: pinURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "pin_uri_unsupported_mihomo",
			core:       "mihomo",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: pinURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "pin_only_uri_unsupported_singbox",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: pinOnlyURI, Raw: sliceATrojanRaw(nil)},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "pin_raw_unsupported_singbox",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", Raw: sliceATrojanRaw(map[string]any{"cert_pin": "wrong-pin"})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "pin_raw_unsupported_mihomo",
			core:       "mihomo",
			node:       FeedNode{Name: "n", Proto: "trojan", Raw: sliceATrojanRaw(map[string]any{"cert_pin": "wrong-pin"})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "raw_cert_mode_pin_unsupported",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", Raw: sliceATrojanRaw(map[string]any{"cert_mode": CertModePin})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "raw_fingerprint_unsupported_mihomo",
			core:       "mihomo",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: strictURI, Raw: sliceATrojanRaw(map[string]any{"fingerprint": "sha256:abc"})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "raw_cert_mode_insecure_not_enforced_by_singbox",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: insecureURI, Raw: sliceATrojanRaw(map[string]any{"cert_mode": CertModeInsecure})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "singbox_missing_credential_unprovable",
			core:       "sing-box",
			node:       FeedNode{Name: "n", Proto: "trojan", URI: strictURI, Raw: sliceATrojanRaw(map[string]any{"password": nil})},
			wantMode:   "",
			wantSource: "",
		},
		{
			name:       "mihomo_missing_type_unprovable",
			core:       "mihomo",
			node:       FeedNode{Name: "n", Proto: "trojan", Raw: sliceATrojanRaw(map[string]any{"type": nil})},
			wantMode:   "",
			wantSource: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs := NewNodeObservationForCore(tc.node, nil, "2026-12-26T00:00:00Z", tc.core)
			if obs.CertMode != tc.wantMode || obs.CertModeSource != tc.wantSource {
				t.Fatalf("mode=%q source=%q want mode=%q source=%q", obs.CertMode, obs.CertModeSource, tc.wantMode, tc.wantSource)
			}
		})
	}
}

func TestSliceACertModeUnverifiableTrojanFailsClosedInScoring(t *testing.T) {
	pol := sliceAPolicy()
	binding := sliceABinding()
	token := "cert-policy-token"
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) // 20:00 Asia/Shanghai
	roundTimes := []time.Time{base, base.Add(time.Hour), base.Add(2 * time.Hour)}
	strictNode := FeedNode{Name: "candidate", Proto: "trojan", URI: "trojan://p@example.com:443?sni=example.com", Raw: sliceATrojanRaw(nil)}
	insecureNode := FeedNode{Name: "candidate", Proto: "trojan", URI: "trojan://p@example.com:443?allowInsecure=1", Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})}
	certObs := func(node FeedNode, core string, at time.Time) NodeObservation {
		obs := NewNodeObservationForCore(node, nil, at.Format(time.RFC3339), core)
		obs.Binding = binding
		obs.HistoryBinding = token
		obs.Alive = true
		obs.LatencyMS, obs.P95MS = 180, 400
		obs.AIReady, obs.StreamReady = true, true
		obs.ExitHash, obs.CountryCF, obs.CountryIPInfo, obs.ASN = "A", "US", "US", "AS1"
		obs.BusinessObserved = true
		obs.Business = summarizeBusiness(healthyChecks(), at)
		return obs
	}
	validScore := func(node FeedNode, core string) NodeScore {
		t.Helper()
		var sc NodeScore
		for i, at := range roundTimes {
			obs := certObs(node, core, at)
			if i == 0 {
				sc = ApplyObservation(nil, obs, pol)
			} else {
				sc = ApplyObservation(&sc, obs, pol)
			}
		}
		sc.RefreshEvidenceWithPolicy(roundTimes[2], pol)
		return sc
	}

	for _, tc := range []struct {
		name       string
		node       FeedNode
		core       string
		wantMode   string
		wantSource string
	}{
		{name: "strict_match_mihomo", node: strictNode, core: "mihomo", wantMode: CertModeStrict, wantSource: certSourceURIDefault},
		{name: "strict_match_singbox", node: strictNode, core: "sing-box", wantMode: CertModeStrict, wantSource: certSourceURIDefault},
		{name: "insecure_match_mihomo", node: insecureNode, core: "mihomo", wantMode: CertModeInsecure, wantSource: "uri_allowinsecure"},
		{name: "insecure_match_singbox", node: insecureNode, core: "sing-box", wantMode: CertModeInsecure, wantSource: "uri_allowinsecure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := validScore(tc.node, tc.core)
			if sc.CertMode != tc.wantMode || sc.CertModeSource != tc.wantSource {
				t.Fatalf("mode=%q source=%q want mode=%q source=%q", sc.CertMode, sc.CertModeSource, tc.wantMode, tc.wantSource)
			}
			if sc.InsecureTLS != (tc.wantMode == CertModeInsecure) {
				t.Fatalf("InsecureTLS=%v mode=%q", sc.InsecureTLS, sc.CertMode)
			}
			if len(sc.Business["ai_service"]) != 3 || !sc.BusinessReady || !sc.Evidence["ai_service"].Ready {
				t.Fatalf("matched policy must count 3 ready windows: windows=%d ready=%v evidence=%+v", len(sc.Business["ai_service"]), sc.BusinessReady, sc.Evidence["ai_service"])
			}
		})
	}

	badCases := []struct {
		name string
		node FeedNode
		core string
	}{
		{
			name: "unsupported_pin_uri_wrong_pin_mihomo",
			node: FeedNode{Name: "candidate", Proto: "trojan", URI: "trojan://p@example.com:443?sni=example.com&cert_mode=pin&cert_pin=wrong-pin", Raw: sliceATrojanRaw(nil)},
			core: "mihomo",
		},
		{
			name: "unsupported_pin_uri_wrong_pin_singbox",
			node: FeedNode{Name: "candidate", Proto: "trojan", URI: "trojan://p@example.com:443?sni=example.com&cert_mode=pin&cert_pin=wrong-pin", Raw: sliceATrojanRaw(nil)},
			core: "sing-box",
		},
		{
			name: "unsupported_pin_raw_mihomo",
			node: FeedNode{Name: "candidate", Proto: "trojan", Raw: sliceATrojanRaw(map[string]any{"cert_pin": "wrong-pin"})},
			core: "mihomo",
		},
		{
			name: "declared_insecure_actual_strict_mihomo",
			node: FeedNode{Name: "candidate", Proto: "trojan", URI: "trojan://p@example.com:443?allowInsecure=1", Raw: sliceATrojanRaw(nil)},
			core: "mihomo",
		},
		{
			name: "declared_insecure_actual_strict_singbox",
			node: FeedNode{Name: "candidate", Proto: "trojan", URI: "trojan://p@example.com:443?allowInsecure=1", Raw: sliceATrojanRaw(nil)},
			core: "sing-box",
		},
		{
			name: "declared_strict_actual_insecure_mihomo",
			node: FeedNode{Name: "candidate", Proto: "trojan", URI: "trojan://p@example.com:443?sni=example.com", Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			core: "mihomo",
		},
		{
			name: "declared_strict_actual_insecure_singbox",
			node: FeedNode{Name: "candidate", Proto: "trojan", URI: "trojan://p@example.com:443?sni=example.com", Raw: sliceATrojanRaw(map[string]any{"skip-cert-verify": true})},
			core: "sing-box",
		},
		{
			name: "raw_fingerprint_unsupported_singbox",
			node: FeedNode{Name: "candidate", Proto: "trojan", Raw: sliceATrojanRaw(map[string]any{"fingerprint": "sha256:abc"})},
			core: "sing-box",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			var sc NodeScore
			for i, at := range roundTimes {
				obs := certObs(tc.node, tc.core, at)
				if obs.CertMode != "" || obs.CertModeSource != "" {
					t.Fatalf("round %d must not stamp unprovable policy: mode=%q source=%q", i, obs.CertMode, obs.CertModeSource)
				}
				if i == 0 {
					sc = ApplyObservation(nil, obs, pol)
				} else {
					sc = ApplyObservation(&sc, obs, pol)
				}
			}
			sc.RefreshEvidenceWithPolicy(roundTimes[2], pol)
			if len(sc.Business["ai_service"]) != 0 {
				t.Fatalf("unprovable policy must not count business windows: %d", len(sc.Business["ai_service"]))
			}
			if sc.CertMode != "" || sc.CertModeSource != "" || sc.InsecureTLS || sc.CurrentBusinessObserved || sc.BusinessReady || sc.Evidence["ai_service"].Ready {
				t.Fatalf("unprovable policy must remain unproven and not publishable: mode=%q source=%q insecure=%v observed=%v ready=%v evidence=%+v", sc.CertMode, sc.CertModeSource, sc.InsecureTLS, sc.CurrentBusinessObserved, sc.BusinessReady, sc.Evidence["ai_service"])
			}

			valid := validScore(strictNode, tc.core)
			if !valid.BusinessReady || len(valid.Business["ai_service"]) != 3 {
				t.Fatalf("strict baseline must be ready before inheritance check: %+v", valid)
			}
			badAt := roundTimes[2].Add(time.Hour)
			next := ApplyObservation(&valid, certObs(tc.node, tc.core, badAt), pol)
			next.RefreshEvidenceWithPolicy(badAt, pol)
			if len(next.Business["ai_service"]) != 0 {
				t.Fatalf("unprovable policy must not inherit prior windows: %d", len(next.Business["ai_service"]))
			}
			if next.CertMode != "" || next.CertModeSource != "" || next.InsecureTLS || next.CurrentBusinessObserved || next.BusinessReady || next.Evidence["ai_service"].Ready {
				t.Fatalf("unprovable policy must clear provenance and history: mode=%q source=%q insecure=%v observed=%v ready=%v evidence=%+v", next.CertMode, next.CertModeSource, next.InsecureTLS, next.CurrentBusinessObserved, next.BusinessReady, next.Evidence["ai_service"])
			}
		})
	}
}

func TestSliceAAssessRejectsCountryInfoConflictAndOutOfOrderWindows(t *testing.T) {
	pol := sliceAPolicy()
	binding := sliceABinding()
	token := "history-token"
	at := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC) // 20:30 Asia/Shanghai
	tier, definition, tag := BusinessProvenance(pol, binding)
	windows := []BusinessWindow{
		{At: at.Add(-2 * time.Hour).Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900, Schema: BusinessWindowSchema, EvidenceTier: tier, ProbeRules: BusinessProbeRules, WindowDefinition: definition, BindingTag: tag},
		{At: at.Add(-time.Hour).Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900, Schema: BusinessWindowSchema, EvidenceTier: tier, ProbeRules: BusinessProbeRules, WindowDefinition: definition, BindingTag: tag},
		{At: at.Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900, Schema: BusinessWindowSchema, EvidenceTier: tier, ProbeRules: BusinessProbeRules, WindowDefinition: definition, BindingTag: tag},
	}
	base := func() NodeScore {
		return NodeScore{
			Name: "candidate", Binding: binding, HistoryBinding: token, EvidenceTier: EvidenceTierMonitorStreaming,
			CurrentBusinessObserved: true, LastCheckedAt: at.Format(time.RFC3339), Alive: true,
			CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", ExitHash: "exit",
			AIReady: true, AIStreak: 3, StreamReady: true,
			Business: BusinessHistory{"ai_service": append([]BusinessWindow(nil), windows...)},
		}
	}
	good := base()
	good.RefreshEvidenceWithPolicy(at, pol)
	if !good.BusinessReady {
		t.Fatalf("good fixture must be ready: %+v", good.Evidence["ai_service"])
	}
	for _, tc := range []struct {
		name   string
		mutate func(*NodeScore)
	}{
		{name: "country_ipinfo_conflict", mutate: func(s *NodeScore) { s.CountryIPInfo = "DE" }},
		{name: "country_ipinfo_missing", mutate: func(s *NodeScore) { s.CountryIPInfo = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			tc.mutate(&s)
			s.RefreshEvidenceWithPolicy(at, pol)
			if s.BusinessReady || s.Evidence["ai_service"].Ready {
				t.Fatalf("country/ipinfo mismatch must not be ready: %+v", s.Evidence["ai_service"])
			}
			if s.Evidence["ai_service"].Reason != "出口信息不完整或不一致" {
				t.Fatalf("unexpected reason: %+v", s.Evidence["ai_service"])
			}
		})
	}
	t.Run("out_of_order_windows", func(t *testing.T) {
		s := base()
		last := at.Add(-time.Hour)
		s.Business["ai_service"] = []BusinessWindow{windows[0], windows[2], windows[1]}
		s.LastCheckedAt = last.Format(time.RFC3339)
		s.RefreshEvidenceWithPolicy(last.Add(15*time.Minute), pol)
		if s.BusinessReady || s.Evidence["ai_service"].Ready {
			t.Fatalf("out-of-order windows must not be ready: %+v", s.Evidence["ai_service"])
		}
		if s.Evidence["ai_service"].Reason != "业务窗口时间异常" {
			t.Fatalf("unexpected reason: %+v", s.Evidence["ai_service"])
		}
	})
}

func sliceAApply(prev *NodeScore, at time.Time, checks map[string]checkResult, exit, binding, token string, policy Policy) NodeScore {
	obs := sliceAObs(at, checks, exit, binding, token, true, true)
	n := ApplyObservation(prev, obs, policy)
	n.RefreshEvidenceWithPolicy(at, policy)
	return n
}

func sliceAWindowsFor(policy Policy, binding string, times []time.Time) []BusinessWindow {
	tier, definition, tag := BusinessProvenance(policy, binding)
	var out []BusinessWindow
	for _, t := range times {
		out = append(out, BusinessWindow{
			At: t.Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900,
			Schema: BusinessWindowSchema, EvidenceTier: tier, ProbeRules: BusinessProbeRules,
			WindowDefinition: definition, BindingTag: tag,
		})
	}
	return out
}

func sliceAScoreAt(policy Policy, binding, token string, windows []BusinessWindow, now time.Time) NodeScore {
	tier, _, _ := BusinessProvenance(policy, binding)
	n := NodeScore{
		Name: "candidate", Alive: true, CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", ExitHash: "A",
		AIReady: true, StreamReady: true, AIStreak: 3, AIRepeat: "passed",
		Binding: binding, HistoryBinding: token, EvidenceTier: tier, CurrentBusinessObserved: true,
		LastCheckedAt: now.Format(time.RFC3339),
		Business:      BusinessHistory{"ai_service": windows},
		GroupScores:   map[string]float64{},
	}
	n.RefreshEvidenceWithPolicy(now, policy)
	return n
}

func TestSliceANoMonitorRetainsValidHistoryButBlocksCurrentEvidence(t *testing.T) {
	pol := sliceAPolicy()
	binding := sliceABinding()
	token := "session-nomon"
	at := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC) // 22:00 Asia/Shanghai
	checks := healthyChecks()
	n := sliceAApply(nil, at, checks, "A", binding, token, pol)
	n = sliceAApply(&n, at.Add(time.Hour), checks, "A", binding, token, pol)
	n = sliceAApply(&n, at.Add(2*time.Hour), checks, "A", binding, token, pol)
	if !n.BusinessReady || len(n.Business["ai_service"]) != 3 {
		t.Fatalf("setup should be ready with 3 windows: ready=%v windows=%d evidence=%+v", n.BusinessReady, len(n.Business["ai_service"]), n.Evidence["ai_service"])
	}

	now := at.Add(2*time.Hour + 10*time.Minute)
	obs := sliceAObs(now, nil, "A", binding, token, false, true)
	missing := ApplyObservation(&n, obs, pol)
	missing.RefreshEvidenceWithPolicy(now, pol)
	if len(missing.Business["ai_service"]) != 3 {
		t.Fatalf("monitor-absent round wiped still-valid <=72h history: %d", len(missing.Business["ai_service"]))
	}
	if missing.BusinessReady || len(missing.Evidence) == 0 {
		t.Fatalf("monitor-absent round must not be ready: ready=%v evidence=%+v", missing.BusinessReady, missing.Evidence)
	}
	for group, a := range missing.Evidence {
		if a.Ready {
			t.Fatalf("group %s must be blocked when current-round monitor evidence is missing", group)
		}
	}
}

func TestSliceAExpiryBoundaryAndEviction(t *testing.T) {
	pol := sliceAPolicy()
	binding := sliceABinding()
	token := "session-exp"
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC) // 22:00 Asia/Shanghai

	exact := sliceAScoreAt(pol, binding, token, sliceAWindowsFor(pol, binding, []time.Time{
		now.Add(-72 * time.Hour), now.Add(-time.Hour), now,
	}), now)
	if !exact.Evidence["ai_service"].Ready {
		t.Fatalf("window exactly 72h old must remain valid: %+v", exact.Evidence["ai_service"])
	}
	expired := sliceAScoreAt(pol, binding, token, sliceAWindowsFor(pol, binding, []time.Time{
		now.Add(-72*time.Hour - time.Second), now.Add(-time.Hour), now,
	}), now)
	if expired.Evidence["ai_service"].Ready || expired.Evidence["ai_service"].Windows != 2 {
		t.Fatalf("window older than 72h must be evicted: %+v", expired.Evidence["ai_service"])
	}

	checks := healthyChecks()
	n := sliceAApply(nil, now.Add(-73*time.Hour), checks, "A", binding, token, pol)
	n = sliceAApply(&n, now.Add(-2*time.Hour), checks, "A", binding, token, pol)
	n = sliceAApply(&n, now.Add(-time.Hour), checks, "A", binding, token, pol)
	if !n.BusinessReady || len(n.Business["ai_service"]) != 3 {
		t.Fatalf("before eviction should have 3 valid windows: ready=%v n=%d", n.BusinessReady, len(n.Business["ai_service"]))
	}
	n = sliceAApply(&n, now, checks, "A", binding, token, pol)
	if len(n.Business["ai_service"]) != 3 {
		t.Fatalf("expected expired >72h window evicted, got %d windows", len(n.Business["ai_service"]))
	}
	if n.Business["ai_service"][0].At != now.Add(-2*time.Hour).Unix() {
		t.Fatalf("oldest remaining window = %d, want %d", n.Business["ai_service"][0].At, now.Add(-2*time.Hour).Unix())
	}
	if !n.BusinessReady {
		t.Fatalf("three contiguous fresh windows should be ready after eviction: %+v", n.Evidence["ai_service"])
	}
}

func TestSliceAOldSuccessNeverOverwritesNewFailure(t *testing.T) {
	pol := sliceAPolicy()
	binding := sliceABinding()
	token := "session-fail"
	at := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	healthy := healthyChecks()
	n := sliceAApply(nil, at, healthy, "A", binding, token, pol)
	n = sliceAApply(&n, at.Add(time.Hour), healthy, "A", binding, token, pol)
	n = sliceAApply(&n, at.Add(2*time.Hour), healthy, "A", binding, token, pol)
	if !n.BusinessReady {
		t.Fatalf("setup not ready: %+v", n.Evidence["ai_service"])
	}
	bad := healthyChecks()
	bad["ChatGPT"] = checkResult{Outcome: "timeout"}
	failed := sliceAApply(&n, at.Add(3*time.Hour), bad, "A", binding, token, pol)
	if failed.BusinessReady || failed.Evidence["ai_service"].Ready {
		t.Fatalf("new failure must not be overridden by old success: %+v", failed.Evidence["ai_service"])
	}
	last := failed.Business["ai_service"][len(failed.Business["ai_service"])-1]
	if last.Status != "timeout" {
		t.Fatalf("expected trailing timeout failure, got %+v", last)
	}

	// Within the same 30m coalescing window, a later success must not erase the failure.
	rapid := sliceAApply(nil, at, healthy, "A", binding, token, pol)
	rapid = sliceAApply(&rapid, at.Add(10*time.Minute), bad, "A", binding, token, pol)
	rapid = sliceAApply(&rapid, at.Add(11*time.Minute), healthy, "A", binding, token, pol)
	if len(rapid.Business["ai_service"]) != 1 || rapid.Business["ai_service"][0].Status != "timeout" {
		t.Fatalf("failure must win coalescing: %+v", rapid.Business["ai_service"])
	}
	if rapid.BusinessReady {
		t.Fatal("rapid failure must not become ready")
	}

	// Explicit node failure clears prior business successes.
	dead := sliceAObs(at.Add(4*time.Hour), nil, "A", binding, token, false, false)
	deadNode := ApplyObservation(&n, dead, pol)
	deadNode.RefreshEvidenceWithPolicy(at.Add(4*time.Hour), pol)
	if len(deadNode.Business["ai_service"]) != 0 || deadNode.BusinessReady {
		t.Fatalf("node failure must invalidate prior history: len=%d ready=%v", len(deadNode.Business["ai_service"]), deadNode.BusinessReady)
	}
}

func TestSliceAIdentityCertTierChangesInvalidateHistory(t *testing.T) {
	pol := sliceAPolicy()
	binding := sliceABinding()
	token := "session-id"
	at := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	healthy := healthyChecks()
	n := sliceAApply(nil, at, healthy, "A", binding, token, pol)
	n = sliceAApply(&n, at.Add(time.Hour), healthy, "A", binding, token, pol)
	n = sliceAApply(&n, at.Add(2*time.Hour), healthy, "A", binding, token, pol)
	if !n.BusinessReady {
		t.Fatalf("setup not ready: %+v", n.Evidence["ai_service"])
	}

	otherBinding := strings.Repeat("b", 64)
	identity := sliceAApply(&n, at.Add(3*time.Hour), healthy, "A", otherBinding, token, pol)
	if len(identity.Business["ai_service"]) != 1 || identity.BusinessReady {
		t.Fatalf("identity change must invalidate history: %+v", identity.Business["ai_service"])
	}

	badTierPol := pol
	badTierPol.EvidenceTier = EvidenceTierBuiltinReachability
	tierChanged := sliceAApply(&n, at.Add(3*time.Hour), healthy, "A", binding, token, badTierPol)
	if len(tierChanged.Business["ai_service"]) != 0 || tierChanged.BusinessReady {
		t.Fatalf("tier change must exclude prior history: %+v", tierChanged.Business)
	}
	oldRes := n
	oldRes.RefreshEvidenceWithPolicy(at.Add(3*time.Hour), badTierPol)
	if oldRes.Evidence["ai_service"].Ready {
		t.Fatal("old monitor windows must not be ready under builtin_reachability tier")
	}

	certPrev := n
	certPrev.Proto = "trojan"
	certPrev.CertMode = CertModeStrict
	certPrev.CertModeSource = certSourceURIDefault
	certObs := sliceAObs(at.Add(3*time.Hour), healthy, "A", binding, token, true, true)
	certObs.Proto = "trojan"
	certObs.CertMode = CertModeInsecure
	certObs.CertModeSource = "uri_allowinsecure"
	certChanged := ApplyObservation(&certPrev, certObs, pol)
	certChanged.RefreshEvidenceWithPolicy(at.Add(3*time.Hour), pol)
	if certChanged.CertMode != CertModeInsecure || certChanged.CertModeSource != "uri_allowinsecure" || len(certChanged.Business["ai_service"]) != 1 || certChanged.BusinessReady {
		t.Fatalf("cert mode change must invalidate history: mode=%q source=%q windows=%d ready=%v", certChanged.CertMode, certChanged.CertModeSource, len(certChanged.Business["ai_service"]), certChanged.BusinessReady)
	}
	raw, err := json.Marshal(certChanged)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "insecure") || strings.Contains(string(raw), "cert_mode") {
		t.Fatalf("certificate fields must not serialize into public JSON: %s", raw)
	}
}

func TestSliceARestartLosesInMemoryBindingAndCertFieldsNotPersisted(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir, config.QualityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	pol := st.Policy()
	binding := strings.Repeat("c", 64)
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	score := sliceAScoreAt(pol, binding, "old-session", sliceAWindowsFor(pol, binding, []time.Time{
		now.Add(-2 * time.Hour), now.Add(-time.Hour), now,
	}), now)
	score.CertMode = "insecure"
	score.CertModeSource = "uri_allowinsecure"
	score.InsecureTLS = true
	score.RunID = "run-1"
	if err := st.SaveScores(map[string]NodeScore{"candidate": score}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(st.Dir(), "scores.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "insecure") || strings.Contains(string(raw), "cert_mode") || strings.Contains(string(raw), "uri_allow") || strings.Contains(string(raw), "cert_mode_source") {
		t.Fatalf("sensitive certificate fields persisted: %s", raw)
	}

	restarted, err := OpenStore(dir, config.QualityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if restarted.HistoryBinding() == st.HistoryBinding() {
		t.Fatal("restart must generate a new process-local history binding")
	}
	loaded := restarted.ScoresMap()["candidate"]
	if loaded.CertMode != "" || loaded.CertModeSource != "" || loaded.InsecureTLS {
		t.Fatalf("restart must not restore in-memory certificate fields: mode=%q source=%q insecure=%v", loaded.CertMode, loaded.CertModeSource, loaded.InsecureTLS)
	}
	if loaded.HistoryBinding != "" || len(loaded.Business["ai_service"]) != 3 {
		t.Fatalf("restart should lose in-memory binding while keeping history for audit: token=%q windows=%d", loaded.HistoryBinding, len(loaded.Business["ai_service"]))
	}
	loaded.RefreshEvidenceWithPolicy(now, restarted.Policy())
	if loaded.BusinessReady || loaded.Evidence["ai_service"].Ready {
		t.Fatalf("restarted history without in-memory binding must not be ready: %+v", loaded.Evidence["ai_service"])
	}
}

func TestSliceAPeakAndBlackoutBoundaries(t *testing.T) {
	pol := sliceAPolicy()
	res := ResolvePolicyLocation(pol)
	if !res.Valid || res.Location == nil {
		t.Fatalf("expected valid timezone: %+v", res)
	}
	loc := res.Location
	peakIn := time.Date(2026, 12, 26, 19, 30, 0, 0, loc)
	peakOut := time.Date(2026, 12, 26, 23, 30, 0, 0, loc)
	if !isPeakTime(peakIn, loc) || isPeakTime(peakOut, loc) || !isPeakTime(peakOut.Add(-time.Minute), loc) || isPeakTime(peakIn.Add(-time.Minute), loc) {
		t.Fatal("peak window boundary must be 19:30 inclusive, 23:30 exclusive")
	}
	if !InBlackoutWindow(peakIn, pol.BlackoutWindows) || InBlackoutWindow(peakOut, pol.BlackoutWindows) {
		t.Fatal("blackout boundary must be 19:30 inclusive, 23:30 exclusive")
	}
	if InBlackoutWindow(peakIn.Add(-time.Minute), pol.BlackoutWindows) || !InBlackoutWindow(peakOut.Add(-time.Minute), pol.BlackoutWindows) {
		t.Fatal("adjacent blackout boundary minutes wrong")
	}
	// 11:30 UTC is 19:30 in Asia/Shanghai: resolver converts before checking.
	if !InBlackoutWindow(time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC).In(loc), pol.BlackoutWindows) {
		t.Fatal("UTC time corresponding to 19:30 Asia/Shanghai must be in blackout")
	}

	binding := sliceABinding()
	ready := sliceAScoreAt(pol, binding, "tok", sliceAWindowsFor(pol, binding, []time.Time{
		peakIn.Add(-2 * time.Hour), peakIn.Add(-time.Hour), peakIn,
	}), peakIn)
	if !ready.Evidence["ai_service"].Ready || !ready.Evidence["ai_service"].Peak {
		t.Fatalf("19:30 peak sample must be accepted: %+v", ready.Evidence["ai_service"])
	}
	exclusive := sliceAScoreAt(pol, binding, "tok", sliceAWindowsFor(pol, binding, []time.Time{
		peakOut.Add(-23*time.Hour - 30*time.Minute), peakOut.Add(-22*time.Hour - 30*time.Minute), peakOut,
	}), peakOut)
	if exclusive.Evidence["ai_service"].Peak || exclusive.Evidence["ai_service"].Ready {
		t.Fatalf("23:30 sample must be outside peak and not ready: %+v", exclusive.Evidence["ai_service"])
	}
}

func TestSliceAScheduleReachabilityAndDefaultPhase(t *testing.T) {
	now := time.Date(2026, 12, 23, 16, 0, 0, 0, time.UTC) // 00:00 Asia/Shanghai Dec 24
	def := DefaultPolicy(config.QualityConfig{Enabled: true})
	if def.Timezone != "Asia/Shanghai" || def.EvidenceTier != EvidenceTierMonitorStreaming || def.ScheduleMode != "interval" || def.ScheduleIntervalH != 6 || def.ScheduleAnchorHHMM != "02:30" {
		t.Fatalf("unexpected new default policy: %+v", def)
	}
	if w := PolicyWarnings(def, now); len(w) != 0 {
		t.Fatalf("default peak-covering schedule should be reachable without warnings: %v", w)
	}
	res := ResolvePolicyLocation(def)
	first, ok := NextScheduledRun(def, now)
	if !ok || first.In(res.Location).Format("15:04") != "02:30" {
		t.Fatalf("expected next anchored run at 02:30, got %v ok=%v", first, ok)
	}
	second, _ := NextScheduledRun(def, first)
	third, _ := NextScheduledRun(def, second)
	fourth, _ := NextScheduledRun(def, third)
	got := []string{first.In(res.Location).Format("15:04"), second.In(res.Location).Format("15:04"), third.In(res.Location).Format("15:04"), fourth.In(res.Location).Format("15:04")}
	if strings.Join(got, ",") != "02:30,08:30,14:30,20:30" {
		t.Fatalf("anchored phase mismatch: %v", got)
	}

	bad := def
	bad.ScheduleAnchorHHMM = "00:00"
	badWarn := PolicyWarnings(bad, now)
	if len(badWarn) == 0 || !strings.Contains(strings.Join(badWarn, " "), "peak") {
		t.Fatalf("00/06/12/18 phase must warn about missing peak: %v", badWarn)
	}
	weekly := def
	weekly.ScheduleMode = "weekly"
	weekly.ScheduleWeekdays = []int{6}
	weekly.ScheduleTimeHHMM = "03:00"
	weekly.ScheduleAnchorHHMM = ""
	weekWarn := PolicyWarnings(weekly, now)
	if len(weekWarn) == 0 || !strings.Contains(strings.Join(weekWarn, " "), "72h") {
		t.Fatalf("weekly schedule must warn about 72h reachability: %v", weekWarn)
	}
	slow := def
	slow.ScheduleIntervalH = 48
	if w := PolicyWarnings(slow, now); len(w) == 0 {
		t.Fatal("48h interval must warn about 72h reachability")
	}
	ok24 := def
	ok24.ScheduleIntervalH = 24
	ok24.ScheduleAnchorHHMM = "20:30"
	if w := PolicyWarnings(ok24, now); len(w) != 0 {
		t.Fatalf("24h peak-anchored schedule should reach 3 windows within 72h: %v", w)
	}
	relative := def
	relative.ScheduleAnchorHHMM = ""
	next, ok := NextScheduledRun(relative, now)
	if !ok || !next.Equal(now.Add(6*time.Hour)) {
		t.Fatalf("legacy relative interval phase must be preserved: %v ok=%v", next, ok)
	}
	disabled := def
	disabled.Enabled = false
	if _, ok := NextScheduledRun(disabled, now); ok {
		t.Fatal("disabled policy must not schedule runs")
	}
}

func TestSliceATimezoneInvalidMissingTZDataAndLegacyFailClosed(t *testing.T) {
	pol := sliceAPolicy()
	pol.Timezone = "Invalid/Zone"
	res := ResolvePolicyLocation(pol)
	if res.Valid || !res.AutoPublishBlocked || res.Warning == "" || res.Location != nil || res.PeakLocation != nil {
		t.Fatalf("invalid timezone must fail closed without local fallback: %+v", res)
	}
	if w := PolicyWarnings(pol, time.Now()); len(w) == 0 || !strings.Contains(strings.Join(w, " "), "Invalid/Zone") {
		t.Fatalf("invalid timezone warning not visible: %v", w)
	}
	if _, ok := NextScheduledRun(pol, time.Now()); ok {
		t.Fatal("invalid timezone must not schedule collection")
	}
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	badScore := sliceAScoreAt(pol, sliceABinding(), "tok", nil, now)
	if badScore.Evidence["ai_service"].Ready {
		t.Fatal("invalid timezone must block readiness")
	}

	oldLoader := loadPolicyLocation
	loadPolicyLocation = func(string) (*time.Location, error) { return nil, errors.New("tzdata unavailable") }
	defer func() { loadPolicyLocation = oldLoader }()
	slimPol := sliceAPolicy()
	res = ResolvePolicyLocation(slimPol)
	if res.Valid || !res.AutoPublishBlocked || !strings.Contains(res.Warning, "tzdata") {
		t.Fatalf("missing tzdata must fail closed with warning: %+v", res)
	}
	if w := PolicyWarnings(slimPol, now); len(w) == 0 || !strings.Contains(strings.Join(w, " "), "tzdata") {
		t.Fatalf("missing tzdata warning not visible: %v", w)
	}
	if _, ok := NextScheduledRun(slimPol, now); ok {
		t.Fatal("missing tzdata must block scheduling")
	}
	loadPolicyLocation = oldLoader

	legacy := Policy{Enabled: true, ScheduleMode: "weekly", ScheduleWeekdays: []int{6}, ScheduleTimeHHMM: "03:00", BlackoutWindows: []string{"19:30-23:30"}}
	lres := ResolvePolicyLocation(legacy)
	if !lres.Legacy || lres.Valid || !lres.AutoPublishBlocked || lres.Location == nil || lres.PeakLocation == nil || lres.Warning == "" {
		t.Fatalf("legacy missing timezone must preserve old semantics but block auto-publish: %+v", lres)
	}
	if tier, warn := ResolveEvidenceTier(legacy); tier != EvidenceTierMonitorStreaming || warn == "" {
		t.Fatalf("legacy missing evidence_tier must fail closed to strict monitor_streaming: tier=%q warn=%q", tier, warn)
	}
	if gotTier, w := ResolveEvidenceTier(Policy{EvidenceTier: "weird"}); gotTier != EvidenceTierMonitorStreaming || w == "" {
		t.Fatalf("unknown evidence_tier must fail closed to monitor_streaming: tier=%q warn=%q", gotTier, w)
	}
	if gotTier, w := ResolveEvidenceTier(Policy{EvidenceTier: EvidenceTierBuiltinReachability}); gotTier != EvidenceTierBuiltinReachability || w == "" {
		t.Fatal("builtin_reachability should be recognized with a visible warning")
	}
	if w := PolicyWarnings(legacy, now); len(w) < 2 || !strings.Contains(strings.Join(w, " "), "timezone") || !strings.Contains(strings.Join(w, " "), "evidence_tier") {
		t.Fatalf("legacy policy warnings not visible: %v", w)
	}
	legacyNow := time.Date(2026, 12, 24, 10, 0, 0, 0, time.Local)
	next, ok := NextScheduledRun(legacy, legacyNow)
	if !ok || next.Weekday() != time.Saturday || next.Hour() != 3 || next.Minute() != 0 {
		t.Fatalf("legacy weekly schedule must keep local semantics: %v ok=%v", next, ok)
	}

	// Legacy windows without provenance are invalid, and must not mix with new-format windows.
	legacyWindows := []BusinessWindow{
		{At: now.Add(-2 * time.Hour).Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900},
		{At: now.Add(-time.Hour).Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900},
		{At: now.Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900},
	}
	explicit := sliceAPolicy()
	binding := sliceABinding()
	old := sliceAScoreAt(explicit, binding, "tok", legacyWindows, now)
	if old.Evidence["ai_service"].Ready {
		t.Fatalf("legacy windows must be excluded from readiness: %+v", old.Evidence["ai_service"])
	}
	obs := sliceAObs(now.Add(time.Hour), healthyChecks(), "A", binding, "tok", true, true)
	migrated := ApplyObservation(&old, obs, explicit)
	migrated.RefreshEvidenceWithPolicy(now.Add(time.Hour), explicit)
	if len(migrated.Business["ai_service"]) != 1 || migrated.BusinessReady {
		t.Fatalf("legacy windows must not be mixed with new windows: %+v", migrated.Business["ai_service"])
	}
}

func TestSliceACrossExitMonitorAbsentRejectsHistoryInheritance(t *testing.T) {
	pol := sliceAPolicy()
	binding := sliceABinding()
	token := "session-cross-exit"
	at := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC) // 22:00 Asia/Shanghai
	checks := healthyChecks()

	n := sliceAApply(nil, at, checks, "A", binding, token, pol)
	n = sliceAApply(&n, at.Add(time.Hour), checks, "A", binding, token, pol)
	if len(n.Business["ai_service"]) != 2 {
		t.Fatalf("setup expected 2 A windows, got %d", len(n.Business["ai_service"]))
	}

	// A monitor-absent round switching to a new exit while carrying the old
	// score identity must not inherit A's history.
	obs := sliceAObs(at.Add(2*time.Hour), nil, "B", binding, token, false, true)
	absent := ApplyObservation(&n, obs, pol)
	absent.RefreshEvidenceWithPolicy(at.Add(2*time.Hour), pol)
	if len(absent.Business["ai_service"]) != 0 {
		t.Fatalf("monitor-absent exit switch must clear inherited windows, got %d", len(absent.Business["ai_service"]))
	}

	// Completing one fresh B pass must not reach 3 windows from A history.
	bPass := sliceAApply(&absent, at.Add(3*time.Hour), checks, "B", binding, token, pol)
	if bPass.BusinessReady || len(bPass.Business["ai_service"]) != 1 || bPass.Evidence["ai_service"].Windows == 3 {
		t.Fatalf("cross-exit history leaked into B readiness: ready=%v windows=%d evidence=%+v", bPass.BusinessReady, len(bPass.Business["ai_service"]), bPass.Evidence["ai_service"])
	}

	// Any missing/empty exit identity is also unprovable and must fail closed.
	for name, mutate := range map[string]func(*NodeObservation){
		"exit_changed": func(o *NodeObservation) { o.ExitHash = "B" },
		"country":      func(o *NodeObservation) { o.CountryCF = "DE" },
		"asn":          func(o *NodeObservation) { o.ASN = "AS2" },
		"empty_exit":   func(o *NodeObservation) { o.ExitHash = "" },
		"empty_cc":     func(o *NodeObservation) { o.CountryCF = "" },
		"empty_asn":    func(o *NodeObservation) { o.ASN = "" },
	} {
		o := sliceAObs(at.Add(2*time.Hour), nil, "A", binding, token, false, true)
		mutate(&o)
		got := ApplyObservation(&n, o, pol)
		if len(got.Business["ai_service"]) != 0 {
			t.Fatalf("%s: monitor-absent round retained prior history: %d", name, len(got.Business["ai_service"]))
		}
	}

	// Control: same exit identity across the monitor-absent round preserves
	// still-valid A history and reaches 3 windows when A passes again.
	control := ApplyObservation(&n, sliceAObs(at.Add(2*time.Hour), nil, "A", binding, token, false, true), pol)
	control.RefreshEvidenceWithPolicy(at.Add(2*time.Hour), pol)
	if len(control.Business["ai_service"]) != 2 || control.BusinessReady {
		t.Fatalf("same-exit monitor-absent round should preserve history without becoming ready: len=%d ready=%v", len(control.Business["ai_service"]), control.BusinessReady)
	}
	third := sliceAApply(&control, at.Add(3*time.Hour), checks, "A", binding, token, pol)
	if !third.BusinessReady || third.Evidence["ai_service"].Windows != 3 {
		t.Fatalf("same-exit control should reach 3 valid windows: ready=%v evidence=%+v", third.BusinessReady, third.Evidence["ai_service"])
	}
}

func TestSliceA72hValidityAnchoredToReviewClock(t *testing.T) {
	pol := sliceAPolicy()
	binding := sliceABinding()
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	score := sliceAScoreAt(pol, binding, "session-review-clock", sliceAWindowsFor(pol, binding, []time.Time{
		now.Add(-72 * time.Hour), now.Add(-time.Hour), now,
	}), now)
	if a := score.Assess("ai_service", now); !a.Ready || a.Windows != 3 {
		t.Fatalf("exact 72h boundary at review clock must be valid: %+v", a)
	}
	if a := score.Assess("ai_service", now.Add(time.Minute)); a.Ready || a.Windows != 2 {
		t.Fatalf("review one minute after 72h boundary must evict expired window: %+v", a)
	}
}

func TestSliceAPeakReasonUsesResolvedTimezone(t *testing.T) {
	binding := sliceABinding()
	for _, tc := range []struct {
		tz      string
		wantSub string
	}{
		{"Asia/Shanghai", "Asia/Shanghai"},
		{"America/Los_Angeles", "America/Los_Angeles"},
		{"Europe/Berlin", "Europe/Berlin"},
	} {
		pol := sliceAPolicy()
		pol.Timezone = tc.tz
		res := ResolvePolicyLocation(pol)
		if !res.Valid {
			t.Fatalf("timezone %s unresolved: %s", tc.tz, res.Warning)
		}
		// Pick a local 10:00 review clock and morning windows: non-peak in
		// every test timezone regardless of UTC offset.
		localNow := time.Date(2026, 12, 26, 10, 0, 0, 0, res.Location)
		now := localNow.UTC()
		nonPeak := []time.Time{localNow.Add(-2 * time.Hour), localNow.Add(-time.Hour), localNow}
		score := sliceAScoreAt(pol, binding, "session-tz-reason", sliceAWindowsFor(pol, binding, nonPeak), now)
		a := score.Assess("ai_service", now)
		if a.Ready || !strings.Contains(a.Reason, tc.wantSub) || strings.Contains(a.Reason, "北京时间") {
			t.Fatalf("timezone %s: expected dynamic peak reason containing %q, got %+v", tc.tz, tc.wantSub, a)
		}
	}
}
