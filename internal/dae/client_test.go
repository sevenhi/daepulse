package dae

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPaginationAndHostHeaderOverride(t *testing.T) {
	var seenHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		if r.URL.Path == "/api/v1/nodes" {
			cur := r.URL.Query().Get("cursor")
			if cur == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"observed_at": "2026-12-26T00:00:00Z",
					"nodes":       []map[string]any{{"id": "n_1", "name": "NodeA", "protocol": "anytls"}},
					"next_cursor": "p2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"observed_at": "2026-12-26T00:00:01Z",
				"nodes":       []map[string]any{{"id": "n_2", "name": "NodeB", "protocol": "ss"}},
				"next_cursor": nil,
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewClient(srv.URL+"/api/v1", "127.0.0.1:9527", "", 3, 60)
	nodes, _, err := c.GetAllNodes(context.Background(), false)
	if err != nil {
		t.Fatalf("GetAllNodes error: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	if seenHost != "127.0.0.1:9527" {
		t.Fatalf("expected Host override 127.0.0.1:9527, got %q", seenHost)
	}
	if got := c.ResolveMemberName("n_2"); got != "NodeB" {
		t.Fatalf("expected NodeB, got %q", got)
	}
}

func TestNormalizeRuntimeStringInts(t *testing.T) {
	rt := NormalizeRuntime(map[string]any{
		"lifecycle": map[string]any{"state": "running", "uptime_seconds": "12345"},
		"traffic": map[string]any{
			"bytes": map[string]any{"upload": "100", "download": "200"},
			"rates": map[string]any{"download_bytes_per_second": "50"},
		},
	})
	if rt["uptime_seconds"].(int64) != 12345 {
		t.Fatalf("unexpected uptime: %v", rt["uptime_seconds"])
	}
	if rt["bytes"].(map[string]int64)["download"] != 200 {
		t.Fatalf("unexpected bytes: %v", rt["bytes"])
	}
}
