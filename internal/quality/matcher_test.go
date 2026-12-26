package quality

import "testing"

func TestCanonicalNodeKeyAndMatchLiveGroups(t *testing.T) {
	scores := []NodeScore{
		{Name: "🇭🇰 香港 Edge 1", Proto: "anytls", Alive: true, CountryCF: "HK", GroupScores: map[string]float64{"proxy": 95, "ai_service": 0}},
		{Name: "🇺🇸 美国 Edge 1", Proto: "anytls", Alive: true, CountryCF: "US", GroupScores: map[string]float64{"proxy": 80, "ai_service": 90}},
		{Name: "🇺🇸 美国 Edge 4", Proto: "anytls", Alive: true, CountryCF: "US", GroupScores: map[string]float64{"proxy": 85, "ai_service": 95}},
		{Name: "🇭🇰 香港 HKBN 2", Proto: "anytls", Alive: true, CountryCF: "HK", GroupScores: map[string]float64{"proxy": 100, "download": 100}},
		{Name: "🇨🇳 台湾 CHT 2", Proto: "anytls", Alive: true, CountryCF: "TW", GroupScores: map[string]float64{"proxy": 96, "ai_service": 100}},
		{Name: "SELF_SG_GCP_01", Proto: "vless", Alive: false, ErrorKind: "ERR", GroupScores: map[string]float64{"ai_service": 0}},
		{Name: "🇨🇳 台湾 HINET 1", Proto: "anytls", Alive: true, CountryCF: "TW", GroupScores: map[string]float64{"proxy": 95, "ai_service": 100}},
	}
	live := map[string][]LiveMemberInfo{
		"ai_service": {
			{Name: "Edge1_5", Protocol: "anytls", Healthy: true, LatencyMS: 960},
			{Name: "Edge4_4", Protocol: "anytls", Healthy: true, LatencyMS: 1200},
			{Name: "SELF_SG_GCP_01", Protocol: "vless", Healthy: true, LatencyMS: 800},
		},
		"proxy": {
			{Name: "HKBN2", Protocol: "anytls", Healthy: true, LatencyMS: 144},
		},
		"download": {
			{Name: "HKBN2", Protocol: "anytls", Healthy: true, LatencyMS: 144},
			{Name: "CHT2", Protocol: "anytls", Healthy: true, LatencyMS: 313},
		},
	}

	sGroups, resolved, healthy := MatchLiveGroups(scores, live)
	if len(sGroups["🇺🇸 美国 Edge 1"]) != 1 || sGroups["🇺🇸 美国 Edge 1"][0] != "ai_service" {
		t.Fatalf("expected Edge1_5 to match US Edge 1 in ai_service, got %#v", sGroups)
	}
	if len(sGroups["🇭🇰 香港 Edge 1"]) != 0 {
		t.Fatalf("HK Edge 1 should NOT be matched for ai_service Edge1_5: %#v", sGroups["🇭🇰 香港 Edge 1"])
	}
	if len(sGroups["🇺🇸 美国 Edge 4"]) != 1 || sGroups["🇺🇸 美国 Edge 4"][0] != "ai_service" {
		t.Fatalf("expected Edge4_4 -> US Edge 4, got %#v", sGroups["🇺🇸 美国 Edge 4"])
	}
	if len(sGroups["🇭🇰 香港 HKBN 2"]) != 2 {
		t.Fatalf("expected HKBN2 in proxy & download, got %#v", sGroups["🇭🇰 香港 HKBN 2"])
	}
	if len(sGroups["🇨🇳 台湾 CHT 2"]) != 1 || sGroups["🇨🇳 台湾 CHT 2"][0] != "download" {
		t.Fatalf("expected CHT2 in download, got %#v", sGroups["🇨🇳 台湾 CHT 2"])
	}
	if !healthy["SELF_SG_GCP_01"].Healthy {
		t.Fatalf("expected SELF_SG_GCP_01 marked healthy in dae map")
	}

	recs := ComputeRecommendations(scores, resolved, Policy{PinnedAINodes: []string{"SELF_SG_GCP_01"}, MinScoreDelta: 1, ReplaceAfterFails: 2})
	if len(recs) == 0 {
		t.Fatalf("expected at least one recommendation once matched (TW nodes outscore US Edge1)")
	}
}
