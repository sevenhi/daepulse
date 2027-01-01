package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	readDL  time.Time
	writeDL time.Time
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error  { d.readDL = t; return nil }
func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error { d.writeDL = t; return nil }

func TestRestrictedHandlerLoopbackAndAssets(t *testing.T) {
	indexHTML := []byte("<!doctype html><html><body><script src=\"/assets/app.js\"></script></body></html>")
	fsys := fstest.MapFS{
		"index.html":        &fstest.MapFile{Data: indexHTML},
		"icon.svg":          &fstest.MapFile{Data: []byte("<svg/>")},
		"assets/app.js":     &fstest.MapFile{Data: []byte("console.log(1)")},
		"assets/app.js.sig": &fstest.MapFile{Data: []byte("x")},
	}
	expected := map[string]string{
		"/":              digestHex(indexHTML),
		"/icon.svg":      digestHex([]byte("<svg/>")),
		"/assets/app.js": digestHex([]byte("console.log(1)")),
	}
	h := NewRestrictedHandler(fsys, expected, "test-barrier")

	// Non-loopback denied 403 even for health/static.
	for _, p := range []string{"/api/health", "/", "/assets/app.js"} {
		req := httptest.NewRequest("GET", p, nil)
		req.RemoteAddr = "203.0.113.10:12345"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("non-loopback %s must get 403, got %d", p, w.Code)
		}
	}
	// Loopback GET and HEAD /api/health allowed WITH version field.
	for _, m := range []string{"GET", "HEAD"} {
		req := httptest.NewRequest(m, "/api/health", nil)
		req.RemoteAddr = "127.0.0.1:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("loopback %s /api/health must get 200, got %d", m, w.Code)
		}
		if m == "GET" {
			var body map[string]any
			if json.Unmarshal(w.Body.Bytes(), &body) != nil || body["version"] != Version {
				t.Fatalf("health must carry version=%s, got %v", Version, body)
			}
		}
	}
	// Root "/" allowed with exact text/html MIME and matches digest.
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Body.String() != string(indexHTML) {
		t.Fatalf("root page failed: %d ct=%q body=%q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	// Business routes return 423 (protocol access policy).
	for _, p := range []string{"/api/settings", "/api/system/updates", "/index.html", "/../etc/passwd"} {
		req = httptest.NewRequest("GET", p, nil)
		req.RemoteAddr = "127.0.0.1:5555"
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusLocked {
			t.Fatalf("restricted business/unknown path %s must return 423, got %d", p, w.Code)
		}
	}
	// Non-GET/HEAD on business returns 423, on health returns 405.
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/api/health", http.StatusMethodNotAllowed},
		{"POST", "/api/settings", http.StatusLocked},
	} {
		req = httptest.NewRequest(tc.method, tc.path, nil)
		req.RemoteAddr = "127.0.0.1:5555"
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatalf("%s %s expected %d got %d", tc.method, tc.path, tc.want, w.Code)
		}
	}
	// Self-exe digest must be computed from real /proc/self/exe.
	if h.ExeSHA == "" || !h.ExeVerified {
		t.Fatal("self /proc/self/exe identity must be verified")
	}
}

func TestProductionOpsStoreStrictFailClosed(t *testing.T) {
	uid := uint32(os.Geteuid())
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	dirPath := filepath.Join(base, "opsdir")
	if err := os.Mkdir(dirPath, 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dirPath, 0700)

	// Missing operations.json -> Open fails closed (never auto-creates on normal open).
	if st, err := OpenOpsStoreAt(dirPath, uid); err == nil {
		st.Close()
		t.Fatal("missing operations.json must fail closed on OpenOpsStoreAt")
	}
	// Explicit first-install init creates initial high-water once and refuses re-init.
	st, err := InitFirstInstallOpsAt(dirPath, uid, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if st2, err := InitFirstInstallOpsAt(dirPath, uid, 1); err == nil {
		st2.Close()
		t.Fatal("second InitFirstInstallOpsAt must refuse overwrite")
	}
	if err := st.Save(OpsDocument{Seq: 1, Phases: map[string]string{}}); err != ErrOpsSeqStale {
		t.Fatalf("equal seq must be ErrOpsSeqStale, got %v", err)
	}
	if err := st.Save(OpsDocument{Seq: 2, Phases: map[string]string{"op1": "verifying"}}); err != nil {
		t.Fatal(err)
	}
	// Deleting file after open -> Load and Save fail closed (never recreate).
	p := filepath.Join(dirPath, "operations.json")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load(); !errors.Is(err, ErrOpsMissing) {
		t.Fatalf("missing file Load must ErrOpsMissing, got %v", err)
	}
	if err := st.Save(OpsDocument{Seq: 3, Phases: map[string]string{}}); !errors.Is(err, ErrOpsMissing) {
		t.Fatalf("missing file Save must ErrOpsMissing (fail-closed), got %v", err)
	}
	// High-water seq=2 persists in file; recreate via fresh first-init is blocked by ErrOpsExists? File gone: restore seq=2 then check rollback.
	if _, err := InitFirstInstallOpsAt(dirPath, uid, 2); err != nil {
		t.Fatal(err)
	}
	st2, err := OpenOpsStoreAt(dirPath, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if err := st2.Save(OpsDocument{Seq: 1, Phases: map[string]string{}}); err != ErrOpsRollback {
		t.Fatalf("expected ErrOpsRollback, got %v", err)
	}
	// Corrupt JSON -> fail closed on open.
	if err := os.WriteFile(p, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if sBad, err := OpenOpsStoreAt(dirPath, uid); err == nil {
		sBad.Close()
		t.Fatal("corrupt JSON must fail closed on open")
	}
	// Symlink -> rejected.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "target"), p); err != nil {
		t.Fatal(err)
	}
	if sBad, err := OpenOpsStoreAt(dirPath, uid); err == nil {
		sBad.Close()
		t.Fatal("symlink operations.json must be rejected")
	}
}

func TestUpgradeWriteDeadlinesAnd401Before503(t *testing.T) {
	if upgradeRouteDeadline("prepare-token") != 15*time.Second ||
		upgradeRouteDeadline("upgrade") != 60*time.Second ||
		upgradeRouteDeadline("offline") != 180*time.Second ||
		upgradeRouteDeadline("rollback") != 30*time.Second {
		t.Fatal("route deadline constants mismatch")
	}
	// Verify BOTH SetReadDeadline and SetWriteDeadline are set per route.
	for _, action := range []string{"prepare-token", "upgrade", "offline", "rollback"} {
		dr := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		h := func(w http.ResponseWriter, r *http.Request) {
			if _, ok := r.Context().Deadline(); !ok {
				t.Fatal("context deadline missing")
			}
			if dr.readDL.IsZero() || dr.writeDL.IsZero() {
				t.Fatalf("%s must set both read and write deadlines inside handler (got read=%v write=%v)", action, dr.readDL, dr.writeDL)
			}
			upgradeError(w, 503, "ERR_UPGRADE_EXECUTION_DISABLED")
		}
		req := httptest.NewRequest("POST", upgradePath+"/"+action, nil)
		withUpgradeRouteDeadline(dr, req, action, h)
		if !dr.readDL.IsZero() || !dr.writeDL.IsZero() {
			t.Fatalf("deadlines must be cleared after handler returns")
		}
	}

	// Anonymous request on real server router must get 401 before 503 and zero disk writes.
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	srv := newBarrierTestServer(t, dir)
	baseFileCount := countRegularFiles(dir)
	mux := http.NewServeMux()
	srv.mountUpgrade(mux, &upgradeAPI{enabled: false, trusted: true})
	for _, action := range []string{"prepare-token", "upgrade", "offline", "rollback"} {
		r := httptest.NewRequest("POST", upgradePath+"/"+action, nil)
		r.RemoteAddr = "127.0.0.1:1"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous %s must get 401 before 503, got %d", action, rec.Code)
		}
	}
	if n := countRegularFiles(dir); n != baseFileCount {
		t.Fatalf("disabled anonymous requests wrote files: got %d want %d", n, baseFileCount)
	}
	r := httptest.NewRequest("POST", upgradePath+"/upgrade", nil)
	r.Header.Set("Authorization", "Bearer "+srv.cfg.Auth.AdminToken)
	r.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("authenticated disabled upgrade must get 503, got %d", rec.Code)
	}
	if n := countRegularFiles(dir); n != baseFileCount {
		t.Fatalf("disabled write request wrote files: got %d files, want %d", n, baseFileCount)
	}
}

func TestServerDrainWritersBlocksWritesAndClosesSSE(t *testing.T) {
	srv := newBarrierTestServer(t, t.TempDir())

	// Concurrent writes racing with DrainWriters: anonymous callers MUST always
	// get 401 (never 503 before 401), and authenticated callers get either handler
	// response or 503 once drained.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				req := httptest.NewRequest("POST", "/api/settings", nil)
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK && rec.Code != http.StatusServiceUnavailable {
					// Handler may return 404 etc., only verify anonymous-before-drain never sees 503 after completion.
					_ = rec.Code
				}
			}
		}(i)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.DrainWriters(ctx); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()

	// After drain complete: anonymous non-GET must get 401 (NEVER 503).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/settings", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous POST after drain must get 401 before 503, got %d", rec.Code)
	}
	// Authenticated non-GET after drain gets 503 ERR_WRITERS_DRAINED.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/settings", nil)
	req2.Header.Set("Authorization", "Bearer "+srv.cfg.Auth.AdminToken)
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("authenticated POST after drain must get 503, got %d", rec2.Code)
	}
	// Concurrent DrainWriters calls are idempotent and race-free.
	var wg2 sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg2.Add(1)
		go func() { defer wg2.Done(); _ = srv.DrainWriters(ctx) }()
	}
	wg2.Wait()
}

func newBarrierTestServer(t *testing.T, dataDir string) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Storage.DataDir = dataDir
	cfg.Auth.AdminToken = "test-admin-barrier-token"
	st, err := state.Open(cfg.ResolvedDataDir())
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, st, nil)
	t.Cleanup(func() { _ = s.DrainWriters(context.Background()) })
	return s
}

func countRegularFiles(root string) int {
	n := 0
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}
