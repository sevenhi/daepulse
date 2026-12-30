package studio

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

func TestBusinessRecommendationToExactDiff(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("unexpected write")
			w.WriteHeader(405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/groups":
			fmt.Fprint(w, `[{"id":"a","name":"ai_service"}]`)
		case "/groups/a":
			fmt.Fprint(w, `{"config_revision":"v1","members":[{"name":"protected"},{"id":"node","name":"incumbent"},{"name":"keep"}]}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer api.Close()
	dir := t.TempDir()
	qm, err := quality.NewManager(dir, config.QualityConfig{}, dae.NewClient(api.URL, "", "", 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	st := qm.Store()
	policy := st.Policy()
	policy.PublishMode = "manual"
	policy.PinnedAINodes = []string{"protected"}
	if err := st.SavePolicy(policy); err != nil {
		t.Fatal(err)
	}
	svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
	now := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
	run := quality.QualityRun{ID: "test", Status: "succeeded", Trigger: "schedule"}
	scores := map[string]quality.NodeScore{}
	var nodes []subscriptions.ParsedNode
	live := "node {\n    protected: 'anytls://x@192.0.2.50:443'\n"
	for i, alias := range []string{"incumbent", "keep", "SYNTH_NODE_3", "SYNTH_NODE_3_5"} {
		uri := fmt.Sprintf("anytls://test@192.0.2.%d:443", i+1)
		live += "    " + alias + ": '" + uri + "'\n"
		n := subscriptions.ParsedNode{Name: fmt.Sprint("subscription-", i), Proto: "anytls", SourceID: "feed", OriginalURI: uri, ClashMap: map[string]any{"type": "anytls"}}
		nodes = append(nodes, n)
		binding := st.Binding(quality.FeedNode{SourceID: n.SourceID, URI: uri, Proto: n.Proto, Raw: n.ClashMap})
		tier, definition, tag := quality.BusinessProvenance(policy, binding)
		score := quality.NodeScore{Name: n.Name, Binding: binding, HistoryBinding: "test-session", EvidenceTier: tier, CurrentBusinessObserved: true, RunID: run.ID, LastCheckedAt: now.Format(time.RFC3339), Alive: true, CountryCF: "US", CountryIPInfo: "US", ExitHash: alias, ASN: alias, AIReady: true, AIRepeat: "passed", AIStreak: 3, GroupScores: map[string]float64{"ai_service": []float64{69, 85, 100, 94}[i]}, Business: quality.BusinessHistory{}}
		if alias != "SYNTH_NODE_3" {
			for j := 2; j >= 0; j-- {
				score.Business["ai_service"] = append(score.Business["ai_service"], quality.BusinessWindow{At: now.Add(-time.Duration(j) * time.Hour).Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900, Schema: quality.BusinessWindowSchema, EvidenceTier: tier, ProbeRules: quality.BusinessProbeRules, WindowDefinition: definition, BindingTag: tag})
			}
		}
		scores[n.Name] = score
	}
	live += `}
group {
    ai_service {
        filter: name('protected') [add_latency: -1000ms]
        filter: name('incumbent', 'keep')
        policy: min_moving_avg
    }
}
routing {
    fallback: ai_service
}
`
	if err := st.SaveScores(scores); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	if ok, _ := svc.MaybeAutoPublish(context.Background(), run); ok {
		t.Fatal("manual mode published")
	}
	test := func(at time.Time, expected string) {
		t.Helper()
		out, d, r := svc.managedCandidate(live, verifiedScores(st, live, nodes, at))
		if out != expected || len(d) != 1 || len(r) != map[bool]int{true: 1, false: 0}[expected != live] {
			t.Fatalf("unexpected diff %+v %+v\n%s", d, r, out)
		}
	}
	test(now, strings.Replace(live, "'incumbent', 'keep'", "'SYNTH_NODE_3_5', 'keep'", 1))
	svc.SetHousehold(usageFixture{})
	test(now, live)
	svc.SetHousehold(nil)
	test(now.Add(31*time.Minute), live)
	nodes[3].SourceID = "changed"
	test(now, live)
}
