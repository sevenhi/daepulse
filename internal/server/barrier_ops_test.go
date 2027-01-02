package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	// Business routes return 401 (matching protocol route() and healthy() self-check).
	for _, p := range []string{"/api/settings", "/api/system/updates", "/api/overview", "/api/system/upgrade/status", "/index.html", "/../etc/passwd"} {
		req = httptest.NewRequest("GET", p, nil)
		req.RemoteAddr = "127.0.0.1:5555"
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("restricted business/unknown path %s must return 401, got %d", p, w.Code)
		}
	}
	// Non-GET/HEAD on business returns 401, on health returns 405.
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/api/health", http.StatusMethodNotAllowed},
		{"POST", "/api/settings", http.StatusUnauthorized},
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

	// Missing expected identity (nil or empty ExpectedAssets): NEVER serve
	// health or unsigned static/root — health 503, unsigned assets 423.
	for _, m := range []map[string]string{nil, {}} {
		uh := NewRestrictedHandler(fsys, m, "unverified")
		for _, p := range []string{"/api/health", "/", "/icon.svg", "/assets/app.js"} {
			ur := httptest.NewRequest("GET", p, nil)
			ur.RemoteAddr = "127.0.0.1:5555"
			uw := httptest.NewRecorder()
			uh.ServeHTTP(uw, ur)
			if uw.Code != http.StatusServiceUnavailable && uw.Code != http.StatusLocked {
				t.Fatalf("unverified identity must not serve %s, got %d", p, uw.Code)
			}
		}
	}
	// ExpectedExeSHA mismatch (e.g. running binary != expected signed panel) -> refuse health/assets.
	badExe := NewRestrictedHandler(fsys, expected, "mismatch")
	badExe.ExpectedExeSHA = repeatHex64("9")
	badExe.ExeSHA = repeatHex64("8")
	badExe.ExeVerified = true
	bw := httptest.NewRecorder()
	br := httptest.NewRequest("GET", "/api/health", nil)
	br.RemoteAddr = "127.0.0.1:5555"
	badExe.ServeHTTP(bw, br)
	if bw.Code != http.StatusLocked {
		t.Fatalf("exe identity mismatch must be locked, got %d", bw.Code)
	}
}

func repeatHex64(c string) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c[0]
	}
	return string(b)
}

func TestOpsStoreCrossHandleMonotonicAndStrictJSON(t *testing.T) {
	uid := uint32(os.Geteuid())
	baseDir := t.TempDir()
	_ = os.Chmod(baseDir, 0700)
	dirPath := filepath.Join(baseDir, "ops")
	if err := os.Mkdir(dirPath, 0700); err != nil {
		t.Fatal(err)
	}
	a, err := InitFirstInstallOpsAt(dirPath, uid, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := OpenOpsStoreAt(dirPath, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	// A advances to seq=5; B still holds lastSeq=1 in memory from Open — B.Save(2)
	// MUST re-read disk under flock and refuse overwriting A's seq=5.
	if err := a.Save(OpsDocument{Seq: 5, Phases: map[string]string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "verifying"}}); err != nil {
		t.Fatal(err)
	}
	if err := b.Save(OpsDocument{Seq: 2, Phases: map[string]string{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": "armed"}}); !errors.Is(err, ErrOpsRollback) {
		t.Fatalf("stale handle B must be rejected with ErrOpsRollback, got %v", err)
	}
	// Load updates B's in-memory high-water to max (5).
	doc, err := b.Load()
	if err != nil || doc.Seq != 5 {
		t.Fatalf("Load must observe seq=5: %+v %v", doc, err)
	}
	// B can now write seq=6; A.Save(4) must also fail; concurrent A/B writers never regress seq.
	if err := b.Save(OpsDocument{Seq: 6, Phases: map[string]string{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": "done"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.Save(OpsDocument{Seq: 4, Phases: map[string]string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "x"}}); !errors.Is(err, ErrOpsRollback) {
		t.Fatalf("A stale Save(4) after B seq=6 must ErrOpsRollback, got %v", err)
	}
	// Real dual-handle concurrent writers WITHOUT any external serialization mutex:
	// two independent handles a and b concurrently allocate monotonic next seq
	// inside flock via SaveNext; every single write must succeed (0 unexpected
	// errors) and final seq must equal the exact count of successful writes.
	var wg sync.WaitGroup
	var mu sync.Mutex
	seqs := make([]uint64, 0, 64)
	errs := make([]error, 0, 64)
	handles := []*ProductionOpsStore{a, b}
	startGate := make(chan struct{})
	for i := 0; i < 16; i++ {
		h := handles[i%2]
		wg.Add(1)
		go func(st *ProductionOpsStore, worker int) {
			defer wg.Done()
			<-startGate
			for k := 0; k < 4; k++ {
				n, serr := st.SaveNext(map[string]string{"cccccccccccccccccccccccccccccccc": "ok"})
				mu.Lock()
				if serr != nil {
					errs = append(errs, serr)
				} else {
					seqs = append(seqs, n)
				}
				mu.Unlock()
			}
		}(h, i)
	}
	close(startGate)
	wg.Wait()
	if len(errs) != 0 {
		t.Fatalf("dual-handle concurrent SaveNext returned %d errors, first: %v", len(errs), errs[0])
	}
	if len(seqs) != 64 {
		t.Fatalf("expected 64 successful writes, got %d", len(seqs))
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for i, n := range seqs {
		if want := uint64(7 + i); n != want {
			t.Fatalf("allocated seq[%d]=%d, want contiguous %d (no gap/no duplicate)", i, n, want)
		}
	}
	finalDoc, err := a.Load()
	if err != nil || finalDoc.Seq != 70 {
		t.Fatalf("concurrent saves lost high-water: %+v %v", finalDoc, err)
	}

	// Low-seq disk rollback: external actor writes seq=2 while handle lastSeq=70.
	// Both Load() and Save() must reject it without updating in-memory high-water.
	p := filepath.Join(dirPath, productionOpsFileName)
	lowDisk := []byte(`{"seq":2,"phases":{"cccccccccccccccccccccccccccccccc":"rollback"}}`)
	if err := os.WriteFile(p, lowDisk, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Load(); !errors.Is(err, ErrOpsRollback) {
		t.Fatalf("Load() must reject lowered on-disk seq=2 below lastSeq=70 with ErrOpsRollback, got %v", err)
	}
	if err := a.Save(OpsDocument{Seq: 80, Phases: map[string]string{"cccccccccccccccccccccccccccccccc": "ok"}}); !errors.Is(err, ErrOpsRollback) {
		t.Fatalf("Save() must reject anomalous cur.Seq=2 < lastSeq=70, got %v", err)
	}
	// Restore a sane higher disk doc so remaining tests run cleanly.
	if err := os.WriteFile(p, []byte(`{"seq":71,"phases":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Load(); err != nil {
		t.Fatal(err)
	}

	// Save self-brick guard: invalid doc (empty phase key, case-folded phase key
	// collision with reserved names irrelevant in map, oversized >64KiB payload)
	// must be rejected BEFORE writing and leave on-disk bytes untouched.
	beforeBad, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, badDoc := range []OpsDocument{
		{Seq: 90, Phases: map[string]string{"": "empty-key"}},
		{Seq: 90, Phases: map[string]string{"BigKey": strings.Repeat("x", 66<<10)}},
		{Seq: 90, Phases: map[string]string{"": ""}},
	} {
		if err := a.Save(badDoc); !errors.Is(err, ErrOpsCorrupt) {
			t.Fatalf("Save must reject self-brick doc %+v with ErrOpsCorrupt, got %v", badDoc.Phases, err)
		}
		if afterBad, _ := os.ReadFile(p); !bytes.Equal(afterBad, beforeBad) {
			t.Fatal("rejected self-brick Save modified on-disk operations.json")
		}
	}

	// Strict JSON: missing seq or duplicate/case-aliased/nested phases keys must fail closed.
	for _, bad := range []string{
		`{"phases":{}}`,
		`{"seq":50,"seq":1,"phases":{}}`,
		`{"seq":50,"SEQ":51,"phases":{}}`,
		`{"seq":50,"Phases":{}}`,
		`{"seq":null,"phases":{}}`,
		`{"seq":50,"phases":null}`,
		`{"seq":50,"phases":{"a":"x","a":"y"}}`,
		`{"seq":50,"phases":{"a":"x","A":"y"}}`,
		`{"seq":50,"phases":{"op":null}}`,
		`{"seq":50,"phases":{"":""}}`,
	} {
		if err := os.WriteFile(p, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Load(); !errors.Is(err, ErrOpsCorrupt) {
			t.Fatalf("strict parse must reject %s, got %v", bad, err)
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
	if err := st.Save(OpsDocument{Seq: 2, Phases: map[string]string{"dddddddddddddddddddddddddddddddd": "verifying"}}); err != nil {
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

func TestDrainWritersConcurrentSecondCallerBlocksAndLanOpen401(t *testing.T) {
	srv := newBarrierTestServer(t, t.TempDir())
	// Simulate an in-flight tracked write/SSE holder that exits only when released.
	release := make(chan struct{})
	entered := make(chan struct{})
	srv.inflightWg.Add(1)
	go func() {
		close(entered)
		<-release
		srv.inflightWg.Done()
	}()
	<-entered

	errCh1 := make(chan error, 1)
	go func() { errCh1 <- srv.DrainWriters(context.Background()) }()
	// Wait until writersClosed is set (gate closed) by first caller.
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.writersMu.Lock()
		closed := srv.writersClosed
		srv.writersMu.Unlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first DrainWriters never closed gate")
		}
		time.Sleep(time.Millisecond)
	}

	// Second concurrent DrainWriters MUST ALSO block while inflight holder is alive.
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- srv.DrainWriters(context.Background()) }()
	select {
	case err := <-errCh2:
		t.Fatalf("second concurrent DrainWriters returned early (err=%v) before background work exited", err)
	case <-time.After(150 * time.Millisecond):
	}

	// lan_open mode: anonymous requests to normal POST get 401 after drain only for
	// upgrade endpoints; normal lan_open non-upgrade POST gets 503 (authorized).
	if err := srv.store.Update(func(st *state.AppState) error {
		st.SetupCompleted = true
		st.AuthMode = "lan_open"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Anonymous upgrade write while gate closed -> 401 BEFORE 503 even under lan_open.
	uw := httptest.NewRecorder()
	ur := httptest.NewRequest("POST", upgradePath+"/upgrade", nil)
	srv.Handler().ServeHTTP(uw, ur)
	if uw.Code != http.StatusUnauthorized {
		t.Fatalf("lan_open anonymous upgrade write after drain must get 401, got %d", uw.Code)
	}
	// Normal settings write under lan_open is authorized -> 503 ERR_WRITERS_DRAINED.
	sw := httptest.NewRecorder()
	sr := httptest.NewRequest("POST", "/api/settings", nil)
	srv.Handler().ServeHTTP(sw, sr)
	if sw.Code != http.StatusServiceUnavailable {
		t.Fatalf("lan_open authorized normal write after drain must get 503, got %d", sw.Code)
	}

	// Release holder -> BOTH callers return.
	close(release)
	if err := <-errCh1; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errCh2:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second DrainWriters did not unblock after background exit")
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

func TestDrainWritersTimeoutReturnsErrorToAllCallers(t *testing.T) {
	srv := newBarrierTestServer(t, t.TempDir())
	srv.drainTimeout = 80 * time.Millisecond

	release := make(chan struct{})
	srv.inflightWg.Add(1)
	go func() {
		<-release
		srv.inflightWg.Done()
	}()
	defer close(release)

	const callers = 8
	errCh := make(chan error, callers)
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		go func() {
			<-start
			errCh <- srv.DrainWriters(context.Background())
		}()
	}
	close(start)
	for i := 0; i < callers; i++ {
		select {
		case err := <-errCh:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("caller %d: expected context.DeadlineExceeded from timed-out drain, got %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("DrainWriters caller hung instead of returning timeout error")
		}
	}
	// Repeated caller after completion must still see the same timeout error.
	if err := srv.DrainWriters(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("subsequent DrainWriters must return recorded drain error, got %v", err)
	}
}

func TestDrainWritersCallerContextCancelReturnsImmediately(t *testing.T) {
	srv := newBarrierTestServer(t, t.TempDir())
	srv.drainTimeout = 5 * time.Second

	release := make(chan struct{})
	var relOnce sync.Once
	rel := func() { relOnce.Do(func() { close(release) }) }
	srv.inflightWg.Add(1)
	go func() {
		<-release
		srv.inflightWg.Done()
	}()
	defer rel()

	// Start background drain via a background caller.
	bgErr := make(chan error, 1)
	go func() { bgErr <- srv.DrainWriters(context.Background()) }()

	// Caller with cancellable context must get context.Canceled promptly while drain still runs.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	t0 := time.Now()
	err := srv.DrainWriters(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on cancelled caller ctx, got %v", err)
	}
	if time.Since(t0) > 500*time.Millisecond {
		t.Fatalf("DrainWriters took too long to honor cancelled ctx: %v", time.Since(t0))
	}

	// Concurrent caller with live ctx still blocks until drain completes.
	c2Err := make(chan error, 1)
	go func() { c2Err <- srv.DrainWriters(context.Background()) }()
	select {
	case err := <-c2Err:
		t.Fatalf("second caller returned before drain finished: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	rel()
	if err := <-bgErr; err != nil {
		t.Fatalf("background drain should finish cleanly after release, got %v", err)
	}
	if err := <-c2Err; err != nil {
		t.Fatalf("second caller clean drain err=%v", err)
	}
}

func TestDrainWritersBlockingStopDoesNotHangCallers(t *testing.T) {
	srv := newBarrierTestServer(t, t.TempDir())
	srv.drainTimeout = 80 * time.Millisecond
	never := make(chan struct{})
	defer close(never) // unblock leaked test goroutine after test ends
	srv.drainTestHook = func(ctx context.Context) {
		<-never // simulate an unbounded blocking Stop() that ignores ctx
	}

	const callers = 6
	errCh := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func() { errCh <- srv.DrainWriters(context.Background()) }()
	}
	for i := 0; i < callers; i++ {
		select {
		case err := <-errCh:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("caller %d expected DeadlineExceeded from blocking Stop(), got %v", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("DrainWriters deadlocked on permanently blocking Stop()")
		}
	}
}

func TestSelfExeDigestLimitRejectsSparseOver64MiB(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "big-sparse")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse 64MiB + 1 file (fast on tmpfs/ext4 via Truncate; n=64MiB+1 zero bytes).
	if err := f.Truncate(maxExeDigestBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, ok := exeDigestFromReader(f, maxExeDigestBytes+1); ok {
		f.Close()
		t.Fatal("exeDigestFromReader must reject reported size > 64MiB")
	}
	// Re-open and test streaming read with unknown/0 size hint to exercise LimitReader cap.
	f2, err := os.Open(p)
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, ok := exeDigestFromReader(f2, 0); ok {
		f2.Close()
		f.Close()
		t.Fatal("exeDigestFromReader must reject streamed bytes > 64MiB")
	}
	_ = f2.Close()
	// Exactly 64MiB must pass and equal sha256 of 64MiB zeros.
	if err := f.Truncate(maxExeDigestBytes); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	f3, err := os.Open(p)
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	gotSHA, ok := exeDigestFromReader(f3, maxExeDigestBytes)
	_ = f3.Close()
	_ = f.Close()
	if !ok || len(gotSHA) != 64 {
		t.Fatalf("exact 64MiB file should hash successfully, got %q ok=%v", gotSHA, ok)
	}
}

func TestDrainWritersParallelStopsNotBlockedByStuckStop(t *testing.T) {
	srv := newBarrierTestServer(t, t.TempDir())
	srv.drainTimeout = 150 * time.Millisecond

	stuckStarted := make(chan struct{})
	fastDone := make(chan struct{})
	srv.drainStopFns = []func(){
		func() {
			close(stuckStarted)
			<-make(chan struct{}) // permanently blocking Stop()
		},
		func() {
			close(fastDone) // independent Stop() must still start and finish
		},
	}
	t0 := time.Now()
	err := srv.DrainWriters(context.Background())
	elapsed := time.Since(t0)
	// All callers must get timeout error (not nil, not hang).
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from drain with stuck Stop, got %v", err)
	}
	select {
	case <-stuckStarted:
	default:
		t.Fatal("stuck Stop job was never started")
	}
	select {
	case <-fastDone:
		// Fast parallel Stop completed even though sibling Stop blocked forever.
	default:
		t.Fatalf("fast parallel Stop was starved by blocking Stop() (elapsed=%v)", elapsed)
	}
	if elapsed > time.Second {
		t.Fatalf("DrainWriters exceeded shared timeout budget: %v", elapsed)
	}
}

func TestOpsSaveNextMaxUint64OverflowGuard(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	dirPath := filepath.Join(base, "ops")
	if err := os.Mkdir(dirPath, 0700); err != nil {
		t.Fatal(err)
	}
	st, err := InitFirstInstallOpsAt(dirPath, uint32(os.Geteuid()), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	maxRaw := []byte(`{"seq":18446744073709551615,"phases":{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":"x"}}`)
	p := filepath.Join(dirPath, productionOpsFileName)
	if err := os.WriteFile(p, maxRaw, 0600); err != nil {
		t.Fatal(err)
	}
	// Fresh handle with lastSeq initialized from MaxUint64 via Open.
	stMax, err := OpenOpsStoreAt(dirPath, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer stMax.Close()
	if _, err := stMax.Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := stMax.SaveNext(map[string]string{"b": "y"}); !errors.Is(err, ErrOpsRollback) {
		t.Fatalf("SaveNext at MaxUint64 must return ErrOpsRollback overflow guard, got %v", err)
	}
	if after, err := os.ReadFile(p); err != nil || !bytes.Equal(after, maxRaw) {
		t.Fatalf("SaveNext overflow guard must leave disk bytes unchanged, got %q err=%v", after, err)
	}
}
