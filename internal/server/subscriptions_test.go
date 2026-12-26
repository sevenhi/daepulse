package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

func TestSubscriptionsEndpointsAndQualityIntegration(t *testing.T) {
	subToken := "secret-sub-token-xyz"
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, subToken) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Subscription-Userinfo", "upload=10; download=200; total=300; expire=2000000000")
		_, _ = w.Write([]byte(`
proxies:
  - name: "US_Edge_01"
    type: ss
    server: 198.51.100.40
    port: 8388
    cipher: aes-256-gcm
    password: secret-node-password
  - name: "SG_Node_01"
    type: anytls
    server: 198.51.100.41
    port: 443
    password: secret-anytls-password
`))
	}))
	defer subSrv.Close()

	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	cfg := config.Default()
	cfg.Storage.DataDir = dir
	cfg.Auth.AdminToken = "test-admin-token"
	srv := New(cfg, st, nil)
	defer srv.Close()
	h := srv.Handler()

	// 1. Pre-setup preview works without auth
	plain := "ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@198.51.100.99:8388#JP-Test"
	prevBody, _ := json.Marshal(map[string]any{"type": "manual_nodes", "raw_uris": plain})
	req := httptest.NewRequest(http.MethodPost, "/api/subscriptions/preview", bytes.NewReader(prevBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pre-setup preview expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Empty summary works publicly
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authGet("/api/subscriptions", cfg.Auth.AdminToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/subscriptions expected 200, got %d", rec.Code)
	}

	// 3. Create requires admin
	createBody, _ := json.Marshal(map[string]any{
		"name": "Test Sub",
		"type": "subscription_url",
		"url":  subSrv.URL + "/sub?token=" + subToken,
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/subscriptions", bytes.NewReader(createBody)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/subscriptions without auth expected 401, got %d", rec.Code)
	}

	// 4. Create with admin succeeds
	req = httptest.NewRequest(http.MethodPost, "/api/subscriptions", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/subscriptions expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID        string `json:"id"`
		NodeCount int    `json:"node_count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if !strings.Contains(rec.Body.String(), `"remaining_bytes":90`) {
		t.Fatal("subscription usage missing")
	}
	if created.NodeCount != 2 {
		t.Fatalf("expected 2 nodes, got %d", created.NodeCount)
	}

	// 5. Verify zero leakage in GET /api/subscriptions and GET /api/audit
	for _, ep := range []string{"/api/subscriptions", "/api/audit"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, authGet(ep, cfg.Auth.AdminToken))
		body := rec.Body.String()
		for _, forbidden := range []string{subToken, "secret-node-password", "secret-anytls-password", "198.51.100.40", "198.51.100.41"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("%s leaked %q: %s", ep, forbidden, body)
			}
		}
	}

	// 6. Verify /api/quality/status sees unified subscription automatically
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authGet("/api/quality/status", cfg.Auth.AdminToken))
	var qs struct {
		SubscriptionCount  int  `json:"subscription_count"`
		SubStoreConfigured bool `json:"substore_configured"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &qs); err != nil {
		t.Fatalf("decode quality status: %v", err)
	}
	if qs.SubscriptionCount != 1 || !qs.SubStoreConfigured {
		t.Fatalf("expected quality to reuse subscription (count=1, configured=true), got %+v", qs)
	}

	// 7. Refresh works with admin
	req = httptest.NewRequest(http.MethodPost, "/api/subscriptions/"+created.ID+"/refresh", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Delete works with admin
	req = httptest.NewRequest(http.MethodDelete, "/api/subscriptions/"+created.ID, nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 9. After delete, quality count is 0
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, authGet("/api/quality/status", cfg.Auth.AdminToken))
	if err := json.Unmarshal(rec.Body.Bytes(), &qs); err != nil {
		t.Fatalf("decode quality status 2: %v", err)
	}
	if qs.SubscriptionCount != 0 {
		t.Fatalf("expected count=0 after delete, got %d", qs.SubscriptionCount)
	}
}
