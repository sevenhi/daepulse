package quality

import "testing"

func TestOnlyExactAliasesMatchLiveGroups(t *testing.T) {
	scores := []NodeScore{
		{Name: "SYNTH_NODE_01", Proto: "anytls", Alive: true, CountryCF: "HK", GroupScores: map[string]float64{"proxy": 95, "ai_service": 0}},
		{Name: "SYNTH_NODE_02", Proto: "anytls", Alive: true, CountryCF: "US", GroupScores: map[string]float64{"proxy": 80, "ai_service": 90}},
		{Name: "SYNTH_NODE_03", Proto: "anytls", Alive: true, CountryCF: "US", GroupScores: map[string]float64{"proxy": 85, "ai_service": 95}},
		{Name: "SYNTH_NODE_04", Proto: "anytls", Alive: true, CountryCF: "HK", GroupScores: map[string]float64{"proxy": 100, "download": 100}},
		{Name: "SYNTH_NODE_05", Proto: "anytls", Alive: true, CountryCF: "TW", GroupScores: map[string]float64{"proxy": 96, "ai_service": 100}},
		{Name: "SYNTH_NODE_06", Proto: "vless", Alive: false, ErrorKind: "ERR", GroupScores: map[string]float64{"ai_service": 0}},
		{Name: "SYNTH_NODE_07", Proto: "anytls", Alive: true, CountryCF: "TW", GroupScores: map[string]float64{"proxy": 95, "ai_service": 100}},
	}
	live := map[string][]LiveMemberInfo{
		"ai_service": {
			{Name: "SYNTH_ALIAS_1", Protocol: "anytls", Healthy: true, LatencyMS: 960},
			{Name: "SYNTH_ALIAS_2", Protocol: "anytls", Healthy: true, LatencyMS: 1200},
			{Name: "SYNTH_NODE_06", Protocol: "vless", Healthy: true, LatencyMS: 800},
		},
		"proxy": {
			{Name: "SYNTH_ALIAS_3", Protocol: "anytls", Healthy: true, LatencyMS: 144},
		},
		"download": {
			{Name: "SYNTH_ALIAS_3", Protocol: "anytls", Healthy: true, LatencyMS: 144},
			{Name: "SYNTH_ALIAS_4", Protocol: "anytls", Healthy: true, LatencyMS: 313},
		},
	}

	sGroups, resolved, healthy := MatchLiveGroups(scores, live)
	if len(sGroups["SYNTH_NODE_02"]) != 0 {
		t.Fatal("ambiguous synthetic node must not match")
	}
	if len(sGroups["SYNTH_NODE_01"]) != 0 {
		t.Fatalf("SYNTH_NODE_01 should NOT be matched for ai_service SYNTH_ALIAS_1: %#v", sGroups["SYNTH_NODE_01"])
	}
	if len(sGroups) != 1 {
		t.Fatal("raw display names must not match short aliases", sGroups)
	}
	if !healthy["SYNTH_NODE_06"].Healthy {
		t.Fatalf("expected SYNTH_NODE_06 marked healthy in dae map")
	}

	recs := ComputeRecommendations(scores, resolved, Policy{PinnedAINodes: []string{"SYNTH_NODE_06"}, MinScoreDelta: 1, ReplaceAfterFails: 2})
	if len(recs) != 0 {
		t.Fatalf("no change allowed for an unresolved member")
	}
}
