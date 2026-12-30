package quality

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

func healthyChecks() map[string]checkResult {
	checks := map[string]checkResult{}
	for _, targets := range profiles {
		for _, target := range targets {
			checks[target] = checkResult{"ok", 800, 1600, true}
		}
	}
	return checks
}

func businessSample(previous *NodeScore, at time.Time, checks map[string]checkResult, exit string) NodeScore {
	obs := NodeObservation{Name: "candidate", Alive: true, LatencyMS: 180, P95MS: 400, AIReady: true, StreamReady: true, ExitHash: exit, CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", CheckedAt: at.Format(time.RFC3339), Business: summarizeBusiness(checks, at), BusinessObserved: true, Binding: strings.Repeat("a", 64), HistoryBinding: "test-session"}
	n := ApplyObservation(previous, obs, Policy{})
	n.RefreshEvidence(at)
	return n
}

func TestBusinessWindowsAndDecisions(t *testing.T) {
	at := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	checks := healthyChecks()
	n := businessSample(nil, at, checks, "A")
	n = businessSample(&n, at.Add(10*time.Minute), checks, "A")
	if n.BusinessReady || n.Evidence["ai_service"].Windows != 1 {
		t.Fatal("rapid repeats counted")
	}
	n = businessSample(&n, at.Add(time.Hour), checks, "A")
	if n.BusinessReady {
		t.Fatal("premature recommendation")
	}
	now := at.Add(2 * time.Hour)
	n = businessSample(&n, now, checks, "A")
	if !n.BusinessReady {
		t.Fatal(n.Evidence)
	}
	for _, group := range []string{"ai_service", "proxy", "streaming", "download"} {
		live := map[string][]string{group: {"pinned", "old"}}
		policy := Policy{MinScoreDelta: 15, PinnedAINodes: []string{"pinned"}}
		old := NodeScore{Name: "old", Alive: true, ASN: "AS2", Evidence: map[string]Assessment{group: {Ready: true, P95: 1000}}, GroupScores: map[string]float64{group: 65}}
		pinned := NodeScore{Name: "pinned", Alive: true}
		rec := func(s NodeScore) []GroupRecommendation {
			return ComputeRecommendations([]NodeScore{pinned, old, s}, live, policy)
		}
		if r := rec(n); len(r) != 1 || r[0].Removed[0] != "old" || r[0].Added[0] != "candidate" {
			t.Fatal(group, r)
		}
		for _, tc := range []struct {
			kind  string
			first int
			done  bool
		}{{"timeout", 0, false}, {"tls", 0, false}, {"region", 0, false}, {"interrupted", 0, false}, {"quota", 0, false}, {"ok", 5000, true}, {"ok", 0, true}} {
			bad := healthyChecks()
			bad[profiles[group][0]] = checkResult{tc.kind, tc.first, 6000, tc.done}
			m := businessSample(&n, now.Add(time.Hour), bad, "A")
			if len(rec(m)) != 0 {
				t.Fatalf("accepted %s %+v", group, tc)
			}
		}
		old.GroupScores[group] = n.GroupScores[group] - 10
		if len(rec(n)) > 0 {
			t.Fatal("small delta")
		}
		old.GroupScores[group] = 65
		old.Evidence = nil
		if len(rec(n)) > 0 {
			t.Fatal("unknown incumbent")
		}
		old.Alive = false
		old.ConsecFails = 2
		if len(rec(n)) != 1 {
			t.Fatal("failed incumbent")
		}
		if group == "ai_service" {
			old.Alive = true
			old.Evidence = map[string]Assessment{group: {Ready: true, P95: 1000}}
			pinned.ASN = n.ASN
			if len(rec(n)) > 0 {
				t.Fatal("shared ASN")
			}
		}
	}
	for _, kind := range []string{"quota", "timeout", "ok"} {
		c := healthyChecks()
		c["Claude"] = checkResult{kind, 500, 1000, false}
		m := businessSample(&n, now.Add(time.Hour), c, "A")
		if m.BusinessReady || !m.Evidence["proxy"].Ready {
			t.Fatalf("service isolation %s", kind)
		}
		m = businessSample(&m, now.Add(2*time.Hour), c, "A")
		if (m.Evidence["ai_service"].Failures == 2) != (kind == "timeout") {
			t.Fatal("misclassified failure", kind)
		}
	}
	m := businessSample(&n, now.Add(time.Hour), checks, "other")
	if m.BusinessReady || m.AIStreak != 1 {
		t.Fatal("changed exit")
	}
	if n.Assess("ai_service", now.Add(31*time.Minute)).Ready || n.Assess("ai_service", now.Add(-time.Second)).Ready {
		t.Fatal("time skew")
	}
	var prev *NodeScore
	for i := 0; i < 3; i++ {
		m := businessSample(prev, at.Add(time.Duration(i+5)*time.Hour), checks, "A")
		prev = &m
	}
	if prev.BusinessReady || prev.Evidence["proxy"].Ready {
		t.Fatal("no peak")
	}
}

func TestMonitorProtocol(t *testing.T) {
	dir, err := os.MkdirTemp("", "dpq-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	st, err := OpenStore(dir, config.QualityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	feed := FeedNode{Name: "private", SourceID: "source", URI: "example://secret", Raw: map[string]any{"protocol": "example"}}
	key := st.Binding(feed)
	path := filepath.Join(st.Dir(), "monitor-"+key[:16]+".sock")
	exit := st.HashExitIP("192.0.2.5")
	probe := func(port int) BusinessHistory { return st.observeBusiness(context.Background(), feed, port, exit) }
	if probe(8000) != nil {
		t.Fatal("unenrolled node")
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var c challenge
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil || c.Binding != key || len(c.Nonce) != 32 || r.URL.Path != "/v1/measure" {
			t.Error("bad challenge")
			w.WriteHeader(400)
			return
		}
		a := answer{Nonce: c.Nonce, ControlOK: true, ExitIP: "192.0.2.5", Checks: healthyChecks()}
		switch c.Port {
		case 8001:
			a.Nonce = "stale"
		case 8002:
			a.ControlOK = false
		case 8003:
			a.ExitIP = "192.0.2.6"
		case 8004:
			w.WriteHeader(503)
			return
		case 8005:
			w.Write([]byte(strings.Repeat("x", 16385)))
			return
		}
		json.NewEncoder(w).Encode(a)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	h := probe(8000)
	if len(h) != 4 || h["ai_service"][0].Status != "ok" {
		t.Fatal(h)
	}
	for i := 8001; i <= 8005; i++ {
		if probe(i) != nil {
			t.Fatal(i)
		}
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if probe(8000) != nil {
		t.Fatal("unsafe permissions")
	}
	if err := st.SaveScores(map[string]NodeScore{"n": {Name: "n", Business: h, Binding: key}}); err != nil {
		t.Fatal(err)
	}
	st, err = OpenStore(dir, config.QualityConfig{})
	if err != nil || len(st.Scores()[0].Business) != 4 {
		t.Fatal("lost history")
	}
	raw, _ := json.Marshal(st.Scores())
	if strings.Contains(string(raw), key) || strings.Contains(string(raw), "business_windows") {
		t.Fatal("private fields leaked")
	}
}

func TestWatchAndFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watch.json")
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	if watchDue(path, at) {
		t.Fatal("implicit opt-in")
	}
	if err := os.WriteFile(path, []byte(`["20:00","22:00"]`), 0600); err != nil {
		t.Fatal(err)
	}
	if !watchDue(path, at) || watchDue(path, at.Add(time.Minute)) {
		t.Fatal("watch slot")
	}
	var prev *NodeScore
	for i, kind := range []string{"UNSUPPORTED", "TLS", "TLS", "TLS", "PORT", "RELAY", "ERR"} {
		obs := NodeObservation{CheckedAt: at.Add(time.Duration(i) * 20 * time.Minute).Format(time.RFC3339), ErrorKind: kind}
		n := ApplyObservation(prev, obs, Policy{})
		if n.ConsecFails != []int{0, 1, 1, 2, 0, 0, 0}[i] {
			t.Fatal("failure counting", i, n.ConsecFails)
		}
		prev = &n
	}
}
