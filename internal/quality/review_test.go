package quality

import (
	"testing"
	"time"
)

func TestPairPolicy(t *testing.T) {
	p := Policy{MinScoreDelta: 15, ReplaceAfterFails: 2}
	scores := []NodeScore{}
	for i, name := range []string{"old", "keep", "best", "second"} {
		score := []float64{81, 89.8, 100, 92}[i]
		scores = append(scores, NodeScore{Name: name, Alive: true, Evidence: map[string]Assessment{"proxy": {Ready: true}, "streaming": {Ready: true}}, GroupScores: map[string]float64{"proxy": score, "streaming": score}})
	}
	groups := map[string][]string{"proxy": {"old", "keep"}, "streaming": {"old", "keep"}}
	r := ComputeRecommendations(scores, groups, p)
	if len(r) != 1 || len(r[0].Added) != 1 || r[0].Added[0] != "best" || r[0].Removed[0] != "old" || r[0].Group != "proxy" {
		t.Fatal(r)
	}
	scores[0].Alive = false
	scores[0].ConsecFails = 1
	if r = ComputeRecommendations(scores, groups, p); len(r) != 0 {
		t.Fatal("single failure", r)
	}
	scores[0].ConsecFails = 2
	if r = ComputeRecommendations(scores, groups, p); len(r) != 1 {
		t.Fatal("failure threshold", r)
	}
	groups["proxy"] = append(groups["proxy"], "unknown")
	if r = ComputeRecommendations(scores, groups, p); len(r) != 0 {
		t.Fatal("missing incumbent", r)
	}
}
func TestEvidenceWindows(t *testing.T) {
	obs := NodeObservation{Name: "n", Alive: true, AIReady: true, ExitHash: "same", CountryCF: "SG", CountryIPInfo: "SG"}
	var previous *NodeScore
	now := time.Now()
	for i, mins := range []int{0, 1, 31, 62, 63} {
		if i == 4 {
			obs.ExitHash = "changed"
		}
		obs.CheckedAt = now.Add(time.Duration(mins) * time.Minute).Format(time.RFC3339)
		n := ApplyObservation(previous, obs, Policy{})
		if n.AIStreak != []int{1, 1, 2, 3, 1}[i] {
			t.Fatalf("window %d got %d", i, n.AIStreak)
		}
		previous = &n
	}
}

func TestAIVerifiedPair(t *testing.T) {
	p := Policy{PinnedAINodes: []string{"protected"}, MinScoreDelta: 15, ReplaceAfterFails: 2}
	live := map[string][]string{"ai_service": {"protected", "old"}}
	node := func(name string, score float64, verified bool) NodeScore {
		return NodeScore{Name: name, Alive: true, AIReady: true, CountryCF: "US", CountryIPInfo: "US", ASN: name, BusinessReady: verified, Evidence: map[string]Assessment{"ai_service": {Ready: verified}}, GroupScores: map[string]float64{"ai_service": score}}
	}
	scores := []NodeScore{node("old", 65, true), node("unverified", 100, false), node("verified", 90, true)}
	for i := 0; i < 2; i++ {
		r := ComputeRecommendations(scores, live, p)
		if len(r) != 1 || r[0].Added[0] != "verified" || r[0].Removed[0] != "old" {
			t.Fatal(r)
		}
		scores[1], scores[2] = scores[2], scores[1]
	}
	scores[0].GroupScores["ai_service"] = 0
	scores[0].AIReady = false
	scores[0].Evidence["ai_service"] = Assessment{Failures: 1}
	if len(ComputeRecommendations(scores, live, p)) != 0 {
		t.Fatal("single AI failure")
	}
	scores[0].Evidence["ai_service"] = Assessment{Failures: 2}
	if len(ComputeRecommendations(scores, live, p)) != 1 {
		t.Fatal("missed repeated failure")
	}
}
