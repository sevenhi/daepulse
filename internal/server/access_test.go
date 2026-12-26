package server

import (
	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func authGet(path, token string) *http.Request {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}
func TestReadAccess(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.ViewerToken = "test-viewer-token"
	cfg.Auth.AdminToken = "test-admin-token"
	st, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, nil)
	defer srv.Close()
	check := func(r *http.Request, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", r.URL, w.Code, want)
		}
		return w
	}
	for _, path := range []string{"overview", "stream", "logs/stream", "connections", "dns/log", "audit", "subscriptions", "studio/candidate"} {
		check(httptest.NewRequest("GET", "/api/"+path, nil), 401)
	}
	check(httptest.NewRequest("GET", "/api/rules/catalog", nil), 401)
	check(httptest.NewRequest("POST", "/api/rules/preview", nil), 401)
	check(authGet("/api/rules/catalog", cfg.Auth.ViewerToken), 200)
	preview := httptest.NewRequest("POST", "/api/rules/preview", strings.NewReader(`{"quic":"off","allow":"test.example"}`))
	preview.Header.Set("Authorization", "Bearer "+cfg.Auth.ViewerToken)
	if !strings.Contains(check(preview, 200).Body.String(), "test.example") {
		t.Fatal("missing preview")
	}
	if b := srv.studio.Rules().Get(); len(b.CustomGroups)+len(b.CustomRules) != 0 {
		t.Fatal("preview changed managed rules")
	}
	for _, token := range []string{cfg.Auth.ViewerToken, cfg.Auth.AdminToken} {
		login := httptest.NewRequest("POST", "/api/auth/token", nil)
		login.Header.Set("Authorization", "Bearer "+token)
		cookie := check(login, 200).Result().Cookies()[0]
		for _, path := range []string{"/api/quality/status", "/api/audit", "/api/settings"} {
			r := httptest.NewRequest("GET", path, nil)
			r.AddCookie(cookie)
			want := 200
			if token == cfg.Auth.ViewerToken && path != "/api/quality/status" {
				want = 401
			}
			check(r, want)
		}
		if token == cfg.Auth.ViewerToken {
			r := httptest.NewRequest("POST", "/api/dns/cache/flush", nil)
			r.AddCookie(cookie)
			check(r, 401)
		}
	}
}
func TestSharedTick(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/api/v1/groups" {
			w.Write([]byte("[]"))
			return
		}
		w.Write([]byte("{}"))
	}))
	defer upstream.Close()
	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Dae.APIURL = upstream.URL + "/api/v1"
	st, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, nil)
	defer srv.Close()
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); srv.sharedTick() }()
	}
	wg.Wait()
	if calls.Load() != 4 {
		t.Fatalf("got %d upstream requests", calls.Load())
	}
}
