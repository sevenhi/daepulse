package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

func newMockDAE() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"engine": map[string]any{"version": "2026.12.05"}})
		case "/api/v1/runtime":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lifecycle": map[string]any{"state": "running", "uptime_seconds": "100"},
				"traffic":   map[string]any{"connections": map[string]any{"tcp": 1, "udp": 0, "total": 1}},
			})
		case "/api/v1/groups":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "g_1", "name": "proxy", "policy": map[string]any{"native": "min_moving_avg"}, "member_count": 1, "selection": map[string]any{"tcp_member_id": "n_1"}}})
		case "/api/v1/groups/g_1/selection":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{"nodes": []map[string]any{{"id": "n_1", "name": "NodeA", "protocol": "anytls", "group_ids": []string{"g_1"}}}, "next_cursor": nil})
		case "/api/v1/runtime/outbounds":
			_ = json.NewEncoder(w).Encode(map[string]any{"outbounds": []any{}})
		case "/api/v1/runtime/direct-stats":
			_ = json.NewEncoder(w).Encode(map[string]any{"enabled": true, "attached": true})
		case "/api/v1/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{"tcp": []any{}, "udp": []any{}})
		case "/api/v1/runtime/memory/history":
			_ = json.NewEncoder(w).Encode(map[string]any{"samples": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestSetupLoginSettingsAndSelectionFlow(t *testing.T) {
	mock := newMockDAE()
	defer mock.Close()

	cfg := config.Default()
	cfg.Auth.ViewerToken = "test-viewer-token"
	dir := t.TempDir()
	cfg.Storage.DataDir = dir
	cfg.Dae.APIURL = mock.URL + "/api/v1"
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Overview works read-only
	request, _ := http.NewRequest("GET", ts.URL+"/api/overview", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Auth.ViewerToken)
	r, err := http.DefaultClient.Do(request)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("overview failed: %v", err)
	}
	var ov map[string]any
	_ = json.NewDecoder(r.Body).Decode(&ov)
	r.Body.Close()
	if ov["connected"] != true {
		t.Fatalf("expected connected=true, got %#v", ov)
	}

	// 2. Protected route rejects unauthenticated calls
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/groups/g_1/selection", bytes.NewBufferString(`{"member_id":"n_1","network":"tcp"}`))
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before setup/login, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 3. Complete setup wizard with password
	resp, err = http.Post(ts.URL+"/api/setup/complete", "application/json", bytes.NewBufferString(`{"auth_mode":"password","password":"testpass123"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("setup complete failed: %v status=%d", err, resp.StatusCode)
	}
	cookies := resp.Cookies()
	resp.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after setup")
	}

	// 4. Second setup attempt is rejected (409)
	resp, _ = http.Post(ts.URL+"/api/setup/complete", "application/json", bytes.NewBufferString(`{"auth_mode":"lan_open"}`))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on repeated setup, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 5. Cookie authorizes node switch & writes audit entry
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/api/groups/g_1/selection", bytes.NewBufferString(`{"member_id":"n_1","network":"tcp"}`))
	req.AddCookie(cookies[0])
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	if len(st.ListAudit(10)) < 2 {
		t.Fatalf("expected at least 2 audit entries, got %d", len(st.ListAudit(10)))
	}
}
