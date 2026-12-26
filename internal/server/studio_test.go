package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

func TestStudioEndpointsReadonlyGuard(t *testing.T) {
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

	// Candidate endpoint is readable and redacted
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/studio/candidate", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/studio/candidate expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"ss://", "vless://", "vmess://", "trojan://", "anytls://", "hysteria2://", "hy2://", "tuic://"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Fatalf("studio candidate leaked proxy URI scheme %q: %s", forbidden, body)
		}
	}
	var rep struct {
		LintTotal   int  `json:"lint_total"`
		DeployReady bool `json:"deploy_ready"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode candidate: %v", err)
	}
	if rep.LintTotal != 8 || rep.DeployReady {
		t.Fatalf("expected 8 lint checks and deploy_ready=false, got %+v", rep)
	}

	// Publish blocked without deploy_enabled
	req := httptest.NewRequest(http.MethodPost, "/api/studio/publish", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST /api/studio/publish expected 409 when readonly, got %d", rec.Code)
	}

	// Resume auto requires admin auth
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/studio/auto/resume", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/studio/auto/resume expected 401 without auth, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/studio/auto/resume", nil)
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/studio/auto/resume expected 200, got %d", rec.Code)
	}

	// Core switch requires admin auth
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/quality/core/switch", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/quality/core/switch expected 401 without auth, got %d", rec.Code)
	}

	// Stage 1-3 endpoints auth checks
	for _, path := range []string{"/api/studio/rules", "/api/studio/groups"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("PUT %s expected 401 without auth, got %d", path, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/studio/geodata/update", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/studio/geodata/update expected 401 without auth, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/studio/rules", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/studio/rules expected 200, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/studio/geodata", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/studio/geodata expected 200, got %d", rec.Code)
	}
}
