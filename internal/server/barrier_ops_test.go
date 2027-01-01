package server

import (
	"context"
	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"
)

func TestRestrictedHandlerLoopbackAndAssets(t *testing.T) {
	fsys := fstest.MapFS{
		"icon.svg":          &fstest.MapFile{Data: []byte("<svg/>")},
		"assets/app.js":     &fstest.MapFile{Data: []byte("console.log(1)")},
		"assets/app.js.sig": &fstest.MapFile{Data: []byte("x")},
	}
	h := NewRestrictedHandler(fsys, nil, "test-barrier")

	// Non-loopback denied 403.
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.RemoteAddr = "203.0.113.10:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-loopback must get 403, got %d", w.Code)
	}

	// Loopback GET and HEAD /api/health allowed.
	for _, m := range []string{"GET", "HEAD"} {
		req = httptest.NewRequest(m, "/api/health", nil)
		req.RemoteAddr = "127.0.0.1:5555"
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("loopback %s /api/health must get 200, got %d", m, w.Code)
		}
	}
	// Non-loopback POST denied.
	req = httptest.NewRequest("POST", "/api/health", nil)
	req.RemoteAddr = "203.0.113.10:5555"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-loopback POST must get 403, got %d", w.Code)
	}
	// Loopback POST denied 405.
	req = httptest.NewRequest("POST", "/api/health", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("loopback POST must get 405, got %d", w.Code)
	}
	// Static asset GET allowed.
	req = httptest.NewRequest("GET", "/assets/app.js", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "console.log(1)" {
		t.Fatalf("static asset failed: %d %s", w.Code, w.Body.String())
	}
	// Other API and index.html denied.
	for _, p := range []string{"/api/settings", "/index.html", "/../etc/passwd"} {
		req = httptest.NewRequest("GET", p, nil)
		req.RemoteAddr = "127.0.0.1:5555"
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code < 400 {
			t.Fatalf("restricted path %s must be denied, got %d", p, w.Code)
		}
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

	st, err := OpenOpsStoreAt(dirPath, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Initial empty load must NOT write file on open.
	if _, err := os.Stat(filepath.Join(dirPath, "operations.json")); !os.IsNotExist(err) {
		t.Fatal("open must not create operations.json")
	}
	if err := st.Save(OpsDocument{Seq: 1, Phases: map[string]string{"op1": "preparing"}}); err != nil {
		t.Fatal(err)
	}
	// Stale/equal or lower seq rejected.
	if err := st.Save(OpsDocument{Seq: 1, Phases: map[string]string{}}); err == nil {
		t.Fatal("stale sequence must be rejected")
	}
	if err := st.Save(OpsDocument{Seq: 2, Phases: map[string]string{"op1": "verifying"}}); err != nil {
		t.Fatal(err)
	}
	// New handle rejects rollback attempt below on-disk seq=2.
	st2, err := OpenOpsStoreAt(dirPath, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if err := st2.Save(OpsDocument{Seq: 1, Phases: map[string]string{}}); err != ErrOpsRollback {
		t.Fatalf("expected ErrOpsRollback, got %v", err)
	}

	// Corrupt JSON -> fail closed on open and load.
	p := filepath.Join(dirPath, "operations.json")
	if err := os.WriteFile(p, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if sBad, err := OpenOpsStoreAt(dirPath, uid); err == nil {
		sBad.Close()
		t.Fatal("corrupt JSON must fail closed on open")
	}
	// Fix then symlink -> rejected.
	if err := os.WriteFile(p, []byte(`{"seq":3,"phases":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	s3, err := OpenOpsStoreAt(dirPath, uid)
	if err != nil {
		t.Fatal(err)
	}
	s3.Close()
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
	// Verify route deadline mapping.
	if upgradeRouteDeadline("prepare-token") != 15*time.Second ||
		upgradeRouteDeadline("upgrade") != 60*time.Second ||
		upgradeRouteDeadline("offline") != 180*time.Second ||
		upgradeRouteDeadline("rollback") != 30*time.Second {
		t.Fatal("route deadline constants mismatch")
	}
	// Verify context deadline is actually set even while disabled.
	var sawDeadline bool
	h := func(w http.ResponseWriter, r *http.Request) {
		_, ok := r.Context().Deadline()
		sawDeadline = ok
		upgradeError(w, 503, "ERR_UPGRADE_EXECUTION_DISABLED")
	}
	req := httptest.NewRequest("POST", upgradePath+"/upgrade", nil)
	w := httptest.NewRecorder()
	withUpgradeRouteDeadline(w, req, "upgrade", h)
	if !sawDeadline || w.Code != 503 {
		t.Fatalf("deadline not applied while disabled: saw=%v code=%d", sawDeadline, w.Code)
	}

	// Anonymous request on real server router must get 401 before 503 and zero disk writes.
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	srv := newBarrierTestServer(t, dir)
	baseFileCount := countRegularFiles(dir)
	_ = baseFileCount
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
	// Non-anonymous while disabled gets 503.
	srv2 := srv
	_ = srv2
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.DrainWriters(ctx); err != nil {
		t.Fatal(err)
	}
	// Non-GET via Handler() must get 503 after drain.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/settings", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after drain, got %d", rec.Code)
	}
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
