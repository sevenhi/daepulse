package studio

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

func TestEdgeIdentityAndDrift(t *testing.T) {
	dir := t.TempDir()
	st, err := quality.OpenStore(dir, config.QualityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	feed := quality.FeedNode{SourceID: "s", Proto: "anytls", URI: "anytls://test@192.0.2.1:443#US", Raw: map[string]any{"type": "anytls"}}
	node := subscriptions.ParsedNode{Name: "SYNTH_DISPLAY_3", SourceID: feed.SourceID, OriginalURI: feed.URI, Proto: feed.Proto, ClashMap: feed.Raw}
	score := quality.NodeScore{Name: node.Name, Binding: st.Binding(feed), RunID: "run", LastCheckedAt: now.Format(time.RFC3339)}
	if err = st.SaveScores(map[string]quality.NodeScore{node.Name: score}); err != nil {
		t.Fatal(err)
	}
	if err = st.SaveRun(quality.QualityRun{ID: "run", Status: "succeeded"}, 5); err != nil {
		t.Fatal(err)
	}
	st, err = quality.OpenStore(dir, config.QualityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(st.Scores())
	if strings.Contains(string(raw), score.Binding) {
		t.Fatal("binding leaked")
	}
	live := "node {\n SYNTH_NODE_3: 'anytls://other@192.0.2.1:443'\n SYNTH_NODE_3_5: 'anytls://test@192.0.2.1:443#local'\n}\n"
	check := func(text string, at time.Time, want int) {
		got := verifiedScores(st, text, []subscriptions.ParsedNode{node}, at)
		if len(got) != want || want > 0 && got[0].Name != "SYNTH_NODE_3_5" {
			t.Fatalf("unsafe selection: %v", got)
		}
	}
	check(live, now, 1)
	check(strings.Replace(live, "other", "test", 1), now, 0)
	check(live, now.Add(25*time.Hour), 0)
	node.SourceID = "different"
	check(live, now, 0)
	node.SourceID = "s"
	node.ClashMap["network"] = "tcp"
	check(live, now, 0)
}
func TestCustomScope(t *testing.T) {
	s := NewService(config.StudioConfig{}, nil, nil, nil, t.TempDir())
	live, _, _ := GenerateStarterConfig([]subscriptions.ParsedNode{{Name: "NodeA", OriginalURI: "trojan://fake@192.0.2.1:443"}}, nil)
	if err := s.rules.SaveGroups([]CustomGroup{{Name: "work", Policy: "min_moving_avg", Mode: "manual", ManualNodes: []string{"NodeA"}, MinNodes: 1, MaxNodes: 3}}); err != nil {
		t.Fatal(err)
	}
	if err := s.rules.SaveRules([]CustomRule{{Enabled: true, MatchType: "domain_suffix", Value: "demo.example.com", Action: "proxy"}}); err != nil {
		t.Fatal(err)
	}
	out, diff, err := s.customPatch(context.Background(), live, []string{"customRules"})
	if err != nil || len(diff) != 1 || strings.Contains(out, "work {") || strings.Split(out, "\nrouting {")[0] != strings.Split(live, "\nrouting {")[0] {
		t.Fatal("unexpected unrelated change", err, diff)
	}
	out, diff, err = s.customPatch(context.Background(), live, []string{"customGroups"})
	if err != nil || len(diff) == 0 || strings.Contains(out, "demo.example.com") {
		t.Fatal(err, diff)
	}
	if err = s.rules.SaveRules([]CustomRule{{Enabled: true, MatchType: "domain_suffix", Value: "demo.example.com", Action: "work"}}); err != nil {
		t.Fatal(err)
	}
	if s.rules.SaveGroups(nil) == nil {
		t.Fatal("removed referenced group")
	}
	if _, _, err = s.customPatch(context.Background(), live, []string{"customRules"}); err == nil {
		t.Fatal("dangling reference")
	}
}

func TestReviewedRevisionAndAutoDraftIsolation(t *testing.T) {
	s := NewService(config.StudioConfig{DeployMode: "local"}, nil, nil, nil, t.TempDir())
	s.SetDeployer(mockDeployer{state: "SYNCED"})
	rep := s.Rebuild(context.Background())
	if _, err := s.PublishReviewed(context.Background(), ""); err == nil {
		t.Fatal("missing revision")
	}
	if _, err := s.PublishReviewed(context.Background(), "stale"); err == nil {
		t.Fatal("stale revision")
	}
	if err := s.rules.SaveRules([]CustomRule{{Enabled: true, MatchType: "domain_suffix", Value: "separate.example.org", Action: "direct"}}); err != nil {
		t.Fatal(err)
	}
	second, payload := s.build(context.Background())
	if rep.Revision == "" || rep.Revision != second.Revision || strings.Contains(payload.FullConfig, "separate.example.org") {
		t.Fatal("unstable revision or draft leaked")
	}
	if _, err := s.PublishReviewed(context.Background(), rep.Revision); err != nil {
		t.Fatal(err)
	}
}

func TestDisplayAliasIsNotEligible(t *testing.T) {
	live := "anytls://test@192.0.2.1:443?sni=example.org"
	sub := live + "&security=tls&type=tcp&packetEncoding=xudp&packet_encoding=xudp&udp=1&allowInsecure=0"
	if displayURIKey(live) == "" || displayURIKey(live) != displayURIKey(sub) || uriKey(live) == uriKey(sub) {
		t.Fatal("display vs approval identity")
	}
	for _, other := range []string{strings.Replace(sub, "test@", "other@", 1), strings.Replace(sub, "org", "net", 1), strings.Replace(sub, "Insecure=0", "Insecure=1", 1), sub + "&sni=other"} {
		if displayURIKey(other) == displayURIKey(live) {
			t.Fatal("unsafe observation mapping")
		}
	}
}

func TestTCPProfiles(t *testing.T) {
	for _, pair := range [][2]string{
		{"anytls://test@192.0.2.1:443?sni=test.org", "&type=tcp&security=tls&allowInsecure=0&udp=1&packetEncoding=xudp&packet_encoding=xudp"},
		{"vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=reality&sid=abcd&fp=chrome", "&type=tcp&packetEncoding=none"},
		{"ss://YWVzLTEyOC1nY206eA@192.0.2.1:443?plugin=obfs-local%3Bobfs%3Dhttp", "&udp=1"},
	} {
		live := pair[0]
		sub := strings.Replace(live+pair[1], "eA@", "eA==@", 1)
		_, nodes, e := subscriptions.ParseContent([]byte(sub + "#test"))
		if e != nil || len(nodes) != 1 || !sameTestedTCP(live, nodes[0]) {
			t.Fatalf("no match %s", strings.Split(live, ":")[0])
		}
		for _, bad := range []string{live + "&ech=x", live + "&allowInsecure=1", live + "&packetEncoding=bad", live + "&sid=other", live + "&plugin=other", strings.Replace(live, "443", "444", 1)} {
			if sameTestedTCP(bad, nodes[0]) {
				t.Fatal("accepted parameter drift")
			}
		}
		nodes[0].ClashMap["hidden"] = "drift"
		if sameTestedTCP(live, nodes[0]) {
			t.Fatal("accepted changed probe")
		}
	}
}

type usageFixture struct{}

func (usageFixture) HouseholdWindows() map[string]int { return map[string]int{"old": 25} }
func (usageFixture) RecentActivity() map[string]int   { return map[string]int{"v1/node": 2} }

func TestAdvice(t *testing.T) {
	var scores []quality.NodeScore
	for i, name := range []string{"old", "sameAS", "sameExit", "best", "other", "drift", "blocked"} {
		n := quality.NodeScore{Name: name, Alive: true, AIReady: true, AIRepeat: "passed", AIStreak: 1, ASN: name, ExitHash: name, CountryCF: "SG", CountryIPInfo: "SG", P95MS: 500, GroupScores: map[string]float64{"ai_service": float64(100 - i)}, Checks: map[string]bool{"ChatGPT": true, "OpenAI": true, "Gemini": true, "Cloud Code": true}}
		switch name {
		case "sameAS":
			n.ASN = "old"
		case "sameExit":
			n.ExitHash = "old"
		case "other":
			n.CountryCF = "JP"
			n.CountryIPInfo = "JP"
			n.AIStreak = 3
		case "drift":
			n.CountryCF = "TW"
		case "blocked":
			n.Checks["ChatGPT"] = false
		}
		scores = append(scores, n)
	}
	members := []quality.LiveMemberInfo{{Name: "old", ID: "node", Revision: "v1"}}
	r := reviewAI(scores, members, quality.Policy{}, usageFixture{})
	if len(r.Candidates) != 2 || r.Candidates[0].Name != "other" || r.Candidates[1].Name != "best" || r.Members[0].Moving != 2 {
		t.Fatal(r)
	}
	members[0].Revision = "v2"
	if reviewAI(scores, members, quality.Policy{}, usageFixture{}).Members[0].Moving != 0 {
		t.Fatal("reused prior revision")
	}
}
