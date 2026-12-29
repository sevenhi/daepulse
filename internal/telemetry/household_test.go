package telemetry

import (
	"testing"
	"time"
)

func TestHouseholdCounts(t *testing.T) {
	rows := []any{}
	for _, domain := range []string{"chatgpt.com", "api.openai.com", "notchatgpt.com", "chatgpt.com.example.org", "gemini.google.com", "chatgpt.com", "chatgpt.com", "chatgpt.com"} {
		c := map[string]any{"domain": domain, "src": "192.168.1.42:1234", "chain": []any{"g", "n"}, "outbound": "ai_service", "chain_source": "evaluation", "state": "active", "upload_bytes": 100, "download_bytes": 200}
		switch len(rows) {
		case 4:
			c["pname"] = "daepulse"
		case 5:
			c["src"] = "127.0.0.1:1234"
		case 6:
			c["download_bytes"] = 0
		case 7:
			c["chain"] = []any{"g", "other"}
		}
		rows = append(rows, c)
	}
	counts, _ := (&Adapter{}).householdCounts(map[string]any{"tcp": rows}, "g", map[string]string{"n": "N"}, "r")
	if len(counts) != 1 || counts["N"] != 2 {
		t.Fatal(counts)
	}
}

func TestMovingWindows(t *testing.T) {
	a := &Adapter{}
	c := map[string]any{"domain": "chatgpt.com", "src": "192.168.1.42:1234", "chain": []any{"g", "n"}, "outbound": "ai_service", "chain_source": "evaluation", "state": "active", "upload_bytes": 100, "download_bytes": 200, "id": "one"}
	raw := map[string]any{"instance_id": "daemon", "tcp": []any{c}}
	check := func(rev string, want int) {
		t.Helper()
		_, s := a.householdCounts(raw, "g", map[string]string{"n": "node"}, rev)
		if s.Moving["n"] != want {
			t.Fatal(s)
		}
	}
	check("v1", 0)
	check("v1", 0)
	c["upload_bytes"] = 300
	c["download_bytes"] = 5000
	check("v1", 1)
	check("v1", 0)
	c["upload_bytes"] = 600
	c["download_bytes"] = 10000
	check("v2", 0)
	now := time.Now()
	var snaps []map[string]any
	for _, m := range []int{1500, 60, 55, 30, 29, -1} {
		snaps = append(snaps, map[string]any{"at": now.Add(-time.Duration(m) * time.Minute).UnixMilli(), "ai_activity": map[string]any{"revision": "v1", "moving": map[string]any{"n": 2}}})
	}
	if got := movingWindows(snaps, now); got["v1/n"] != 2 || len(got) != 1 {
		t.Fatal(got)
	}
}
