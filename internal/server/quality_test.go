package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

func TestQualityEndpointsRequireAdmin(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = dir
	cfg.Auth.AdminToken = "secret-admin-token"
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, nil)
	defer srv.Close()
	h := srv.Handler()

	// Read-only status endpoints return 200
	for _, p := range []string{"/api/quality/status", "/api/quality/core/status", "/api/quality/scores", "/api/quality/runs"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d (%s)", p, rr.Code, rr.Body.String())
		}
	}

	// Admin-protected endpoints return 401 when unauthenticated
	protected := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/quality/policy", ""},
		{http.MethodPut, "/api/quality/policy", `{"enabled":true}`},
		{http.MethodPost, "/api/quality/core/install", `{"mode":"download"}`},
		{http.MethodPost, "/api/quality/runs", ""},
		{http.MethodPost, "/api/quality/runs/qr-1/cancel", ""},
	}
	for _, tc := range protected {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s expected 401 unauth, got %d", tc.method, tc.path, rr.Code)
		}
	}

	// Authorized GET policy returns 200 with enabled=false default
	req := httptest.NewRequest(http.MethodGet, "/api/quality/policy", nil)
	req.Header.Set("Authorization", "Bearer secret-admin-token")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("authorized GET /api/quality/policy expected 200, got %d", rr.Code)
	}
}
