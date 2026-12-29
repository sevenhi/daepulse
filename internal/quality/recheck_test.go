package quality

import "testing"

func TestIndependentRepeat(t *testing.T) {
	n := NodeScore{Name: "n", Binding: "bound", AIReady: true, Alive: true, AIStreak: 1, CountryCF: "JP", CountryIPInfo: "JP", ASN: "AS1", ExitHash: "x", P95MS: 550, GroupScores: map[string]float64{"ai_service": 100}}
	o := NodeObservation{Name: "n", Alive: true, AIReady: true, ExitHash: "x", CountryCF: "JP", CountryIPInfo: "JP", ASN: "AS1", P95MS: 1200}
	if repeatStatus(n, o) != "passed" {
		t.Fatal("valid repeat")
	}
	o.ExitHash = "y"
	if repeatStatus(n, o) != "unconfirmed" {
		t.Fatal("exit changed")
	}
	o.Alive = false
	if repeatStatus(n, o) != "failed" {
		t.Fatal("ignored offline")
	}
	shortlist := aiShortlist(map[string]NodeScore{"n": n, "m": n}, []FeedNode{{Name: "n", SourceID: "private"}, {Name: "m", SourceID: "private"}})
	if len(shortlist) != 1 || shortlist[0].SourceID != "" {
		t.Fatal("duplicate ASN or business request")
	}
}
