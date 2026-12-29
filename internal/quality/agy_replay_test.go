package quality

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Optional read-only replay. No operator logs, private bindings, names or
// endpoints are copied into the repository or used as authenticated evidence.
func TestAgyReplay(t *testing.T) {
	root := os.Getenv("DAEPULSE_REPLAY_REPORTS")
	if root == "" {
		t.Skip("local historical reports not supplied")
	}
	expected := map[string]int{"control": 200, "google": 204, "openai_auth": 200, "chatgpt": 200, "openai_api": 401}
	for _, day := range []string{"23", "25", "26"} {
		f, err := os.Open(filepath.Join(root, "phase2-2026-12-"+day, "openai", "openai.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		scan := bufio.NewScanner(f)
		total, reached, stalled, ai, passed, auth := 0, 0, 0, 0, 0, 0
		for scan.Scan() {
			var r struct {
				Target  string   `json:"target"`
				HTTP    int      `json:"http_code"`
				TCP     *float64 `json:"tcp_ms"`
				TLS     *float64 `json:"tls_ms"`
				RC      int      `json:"curl_rc"`
				Reached bool     `json:"http_reached"`
			}
			if err := json.Unmarshal(scan.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if expected[r.Target] == 0 {
				t.Fatal("unexpected target")
			}
			total++
			if r.Reached {
				reached++
			}
			if r.Target == "control" || r.Target == "google" {
				continue
			}
			ai++
			if r.RC == 0 && r.HTTP == expected[r.Target] && r.TLS != nil {
				passed++
			}
			if r.HTTP == 401 {
				auth++
			}
			if !r.Reached && r.TCP != nil && r.TLS == nil {
				stalled++
			}
		}
		f.Close()
		if scan.Err() != nil || total == 0 || ai*5 != total*3 {
			t.Fatal("incomplete input", day)
		}
		t.Logf("12-%s HTTP %d/%d; OpenAI expected anonymous %d/%d (401: %d); TCP observed, no TLS completion %d", day, reached, total, passed, ai, auth, stalled)
	}
	var edge struct {
		Nodes []struct {
			Samples []map[string]json.RawMessage `json:"samples"`
		} `json:"nodes"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "home-network", "edge.json"))
	if err != nil || json.Unmarshal(raw, &edge) != nil {
		t.Fatal("invalid Edge input")
	}
	good, count := 0, 0
	for _, node := range edge.Nodes {
		for _, sample := range node.Samples {
			for target, code := range map[string]int{"google": 204, "gemini": 200, "chatgpt": 200, "api": 401} {
				var r struct{ Code, Curl int }
				if err := json.Unmarshal(sample[target], &r); err != nil {
					t.Fatal(err)
				}
				count++
				if r.Code == code && r.Curl == 0 {
					good++
				}
			}
		}
	}
	t.Logf("Edge isolated anonymous checks %d/%d", good, count)
	var scores []NodeScore
	raw, err = os.ReadFile(os.Getenv("DAEPULSE_REPLAY_SCORES"))
	if err != nil || json.Unmarshal(raw, &scores) != nil || len(scores) == 0 {
		t.Fatal("invalid score snapshot")
	}
	alive, initial, verified := 0, 0, 0
	live := map[string][]string{"ai_service": {"SYNTH_EDGE_1", "SYNTH_EDGE_2", "SYNTH_EDGE_3", "SYNTH_EDGE_4"}}
	found := 0
	for i := range scores {
		n := &scores[i]
		if n.Alive {
			alive++
		}
		if n.AIReady {
			initial++
		}
		for _, name := range live["ai_service"] {
			if n.Name == name {
				found++
			}
		}
		// Legacy API snapshots cannot carry trusted local history.
		n.RefreshEvidence(time.Now())
		if n.BusinessReady {
			verified++
		}
	}
	rec := ComputeRecommendations(scores, live, Policy{MinScoreDelta: 15, ReplaceAfterFails: 2})
	t.Logf("scores %d, alive %d, anonymous AI %d, verified %d, AI incumbent matches %d/4, actionable replacements %d", len(scores), alive, initial, verified, found, len(rec))
	if found != 4 || verified != 0 || len(rec) != 0 {
		t.Fatal("unexpected replay result")
	}
}
