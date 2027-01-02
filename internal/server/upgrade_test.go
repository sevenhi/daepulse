package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type unread struct{}

func (unread) Read([]byte) (int, error) { panic("read before admission") }

type fakeUpgrade struct {
	mu               sync.Mutex
	hold, reject     bool
	view             upgradeStatus
	entered, release chan struct{}
}

func (f *fakeUpgrade) status(string) upgradeStatus { f.mu.Lock(); defer f.mu.Unlock(); return f.view }
func (f *fakeUpgrade) accept(job, action, target string, parts map[string][]byte) bool {
	if f.entered != nil {
		close(f.entered)
		<-f.release
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reject {
		return false
	}
	if !f.hold {
		f.view = upgradeStatus{Job: job, Phase: "completed"}
	}
	return action != "offline" || len(parts) == 5
}
func TestUpgradeContract(t *testing.T) {
	// Isolate platform execution capability AND enablement credential paths
	// for the ENTIRE test (including arm64 where UpgradeExecutionEnabled=true)
	// so NO subtest ever touches host /etc/daepulse/upgrade/operations.json or
	// host enablement credential paths. Do NOT call t.Parallel with globals.
	savedCap, savedPaths := platformExecutionEnabled, localEnablementPaths
	platformExecutionEnabled = false
	tmpCredDir := t.TempDir()
	localEnablementPaths = struct {
		cred, upgrader, initScript string
		uid, gid                   uint32
	}{
		cred:       filepath.Join(tmpCredDir, "enablement.json"),
		upgrader:   filepath.Join(tmpCredDir, "daepulse-upgrader"),
		initScript: filepath.Join(tmpCredDir, "daepulse-upgrader.init"),
		uid:        uint32(os.Geteuid()),
		gid:        uint32(os.Getegid()),
	}
	t.Cleanup(func() { platformExecutionEnabled, localEnablementPaths = savedCap, savedPaths })

	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.AdminToken = "test-admin-upgrade"
	cfg.Auth.ViewerToken = "test-viewer-upgrade"
	st, e := state.Open(cfg.Storage.DataDir)
	if e != nil {
		t.Fatal(e)
	}
	s := New(cfg, st, nil)
	defer s.Close()
	admin := "Bearer " + cfg.Auth.AdminToken
	send := func(h http.Handler, path string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
		method := "POST"
		if strings.HasPrefix(path, "status") {
			method = "GET"
		}
		r := httptest.NewRequest(method, "https://panel.test"+upgradePath+"/"+path, body)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	want := func(w *httptest.ResponseRecorder, n int) {
		t.Helper()
		if w.Code != n {
			t.Fatalf("%d want %d: %s", w.Code, n, w.Body.String())
		}
	}
	mock := &fakeUpgrade{view: upgradeStatus{Phase: "idle"}}
	now := time.Now()
	a := &upgradeAPI{controller: mock, clock: func() time.Time { return now }}
	mux := http.NewServeMux()
	s.mountUpgrade(mux, a)
	t.Run("auth-first-and-no-body", func(t *testing.T) {
		for _, path := range []string{"status", "prepare-token", "upgrade", "offline", "rollback"} {
			for _, credential := range []string{"", "Bearer " + cfg.Auth.ViewerToken} {
				want(send(s.Handler(), path, unread{}, map[string]string{"Authorization": credential}), 401)
			}
			if path == "status" {
				continue
			}
			for _, h := range []http.Handler{s.Handler(), mux} {
				w := send(h, path+"?execution_enabled=true", unread{}, map[string]string{"Authorization": admin})
				want(w, 503)
				if !strings.Contains(w.Body.String(), "ERR_UPGRADE_EXECUTION_DISABLED") {
					t.Fatal(path)
				}
			}
			a.enabled = true
			w := send(mux, path, unread{}, map[string]string{"Authorization": admin})
			want(w, 503)
			if !strings.Contains(w.Body.String(), "ERR_TRUST_ANCHOR_UNCONFIGURED") {
				t.Fatal(path)
			}
			a.enabled = false
		}
		if len(a.tokens) != 0 || UpgradeExecutionEnabled != expectedBuildExecEnabled {
			t.Fatalf("unexpected tokens or UpgradeExecutionEnabled=%v (want %v)", UpgradeExecutionEnabled, expectedBuildExecEnabled)
		}
	})
	a.trusted = true
	t.Run("whitelist-disabled-manual", func(t *testing.T) {
		mock.view = upgradeStatus{Phase: "failed_manual_required", Job: nonce(), From: Version, To: "/secret", Hint: "secret", Code: "secret", Backups: []upgradeBackup{{nonce(), Version, now, "abcdef12"}, {"secret", "secret", now, "secret"}}}
		for range 2 {
			w := send(mux, "status", nil, map[string]string{"Authorization": admin})
			want(w, 200)
			var data map[string]any
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data) != 9 || data["execution_enabled"] != false || data["trust_anchor_configured"] != true || data["phase"] != "failed_manual_required" || data["manual_recovery_hint"] == nil || strings.Contains(w.Body.String(), "secret") {
				t.Fatal(w.Body.String())
			}
			backups := data["available_backups"].([]any)
			if len(backups) != 1 || len(backups[0].(map[string]any)) != 4 {
				t.Fatal()
			}
		}
		mock.view = upgradeStatus{Phase: "idle"}
	})
	a.enabled = true
	dir := t.TempDir()
	if e := os.WriteFile(filepath.Join(dir, "operations.json"), []byte(`{"Phases":{}}`), 0600); e != nil {
		t.Fatal(e)
	}
	a.journal = &operationStore{dir: dir}
	sum := sha256.Sum256([]byte("binary"))
	target := hex.EncodeToString(sum[:])
	headers := func(op string) map[string]string {
		return map[string]string{"X-Operation-ID": nonce(), "Authorization": admin, "Origin": "https://panel.test", "X-Upgrade-Request": "1", "X-Upgrade-Action": op, "X-Upgrade-Target": target}
	}
	prepare := func(op string) map[string]string {
		h := headers(op)
		if op == "rollback" {
			h["X-Upgrade-Target"] = nonce()
		}
		w := send(mux, "prepare-token", nil, h)
		want(w, 200)
		var reply map[string]string
		json.Unmarshal(w.Body.Bytes(), &reply)
		if reply["confirm_token"] == "" || reply["job_id"] == "" {
			t.Fatal("ticket")
		}
		if reply["job_id"] != h["X-Operation-ID"] {
			t.Fatal("unbound operation")
		}
		h["X-Confirm-Token"] = reply["confirm_token"]
		return h
	}
	t.Run("csrf-binding-replay", func(t *testing.T) {
		for k, v := range map[string]string{"Origin": "https://evil.test", "Referer": "http://panel.test/", "X-Upgrade-Request": ""} {
			h := headers("upgrade")
			h[k] = v
			want(send(mux, "prepare-token", nil, h), 403)
		}
		for _, bad := range []string{"session", "action", "target", "ttl", "version", "operation"} {
			h := prepare("upgrade")
			path := "upgrade"
			switch bad {
			case "operation":
				h["X-Operation-ID"] = nonce()
			case "session":
				h["Cookie"] = "daepulse_session=other"
			case "action":
				path = "rollback"
			case "target":
				h["X-Upgrade-Target"] = strings.Repeat("0", 64)
			case "ttl":
				now = now.Add(5 * time.Minute)
			case "version":
				k := h["X-Confirm-Token"]
				c := a.tokens[k]
				c.version = "old"
				a.tokens[k] = c
			}
			want(send(mux, path, nil, h), 403)
			clean := headers("upgrade")
			clean["X-Confirm-Token"] = h["X-Confirm-Token"]
			want(send(mux, "upgrade", nil, clean), 403)
		}
		h := prepare("rollback")
		want(send(mux, "rollback", nil, h), 202)
		want(send(mux, "rollback", nil, h), 403)
	})
	t.Run("concurrency", func(t *testing.T) {
		mock.entered = make(chan struct{})
		mock.release = make(chan struct{})
		h := prepare("upgrade")
		second := prepare("upgrade")
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- send(mux, "upgrade", nil, h) }()
		<-mock.entered
		want(send(mux, "upgrade", nil, second), 409)
		want(send(mux, "upgrade", nil, h), 403)
		close(mock.release)
		want(<-done, 202)
		mock.entered = nil
	})
	t.Run("stream-bounds", func(t *testing.T) {
		var prefix bytes.Buffer
		mw := multipart.NewWriter(&prefix)
		mw.CreateFormFile("binary", "ignored")
		h := prepare("offline")
		h["Content-Type"] = mw.FormDataContentType()
		want(send(mux, "offline", io.MultiReader(&prefix, io.LimitReader(zeros{}, (64<<20)+1), strings.NewReader("\r\n--"+mw.Boundary()+"--\r\n")), h), 413)
		for _, mode := range []string{"ok", "missing", "missing_recovery_auth", "missing_recovery_sig", "duplicate", "malformed", "overhead", "manifest", "signature", "binary", "encoding", "digest"} {
			h := prepare("offline")
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			for _, k := range []string{"binary", "manifest", "signature", "recovery_auth", "recovery_auth_sig"} {
				if mode == "missing" && k == "signature" {
					continue
				}
				if mode == "missing_recovery_auth" && k == "recovery_auth" {
					continue
				}
				if mode == "missing_recovery_sig" && k == "recovery_auth_sig" {
					continue
				}
				part, _ := mw.CreateFormFile(k, "../../ignored")
				if mode == k && k != "binary" {
					part.Write(make([]byte, 65537))
				} else if mode == "digest" && k == "binary" {
					part.Write([]byte("wrong"))
				} else {
					part.Write([]byte(k))
				}
			}
			if mode == "duplicate" {
				mw.WriteField("manifest", "duplicate")
			}
			mw.Close()
			h["Content-Type"] = mw.FormDataContentType()
			n := 400
			switch mode {
			case "ok":
				n = 202
			case "overhead":
				buf.Write(make([]byte, overhead))
				n = 413
			case "manifest", "signature":
				n = 413
			case "binary":
				n = 413
				r := httptest.NewRequest("POST", "https://panel.test"+upgradePath+"/offline", unread{})
				r.ContentLength = bundleLimit + 1
				for k, v := range h {
					r.Header.Set(k, v)
				}
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, r)
				want(w, n)
				continue
			case "malformed":
				buf.Truncate(20)
			case "encoding":
				h["Content-Encoding"] = "gzip"
			}
			w := send(mux, "offline", &buf, h)
			if w.Code != n {
				t.Errorf("%s got %d want %d", mode, w.Code, n)
			}
		}
	})

	t.Run("rejected-operation-after-reopen", func(t *testing.T) {
		first := prepare("upgrade")
		mock.reject = true
		want(send(mux, "upgrade", nil, first), 409)
		mock.reject = false
		fresh := http.NewServeMux()
		s.mountUpgrade(fresh, &upgradeAPI{enabled: true, trusted: true, controller: mock, journal: &operationStore{dir: dir}})
		w := send(fresh, "status?job_id="+first["X-Operation-ID"], nil, first)
		want(w, 200)
		if !strings.Contains(w.Body.String(), "aborted_rejected") {
			t.Fatal(w.Body.String())
		}
		want(send(fresh, "prepare-token", nil, first), 409)
		next := headers("upgrade")
		w = send(fresh, "prepare-token", nil, next)
		want(w, 200)
		var ticket map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &ticket); err != nil {
			t.Fatal(err)
		}
		next["X-Confirm-Token"] = ticket["confirm_token"]
		want(send(fresh, "upgrade", nil, next), 202)
	})
	t.Run("lost-202-and-restart", func(t *testing.T) {
		mock.hold = true
		first, second := prepare("upgrade"), prepare("upgrade")
		id := first["X-Operation-ID"]
		want(send(mux, "upgrade", nil, first), 202) // discard the response and reconstruct the API
		want(send(mux, "upgrade", nil, second), 409)
		want(send(mux, "upgrade", nil, first), 403)
		again := &upgradeAPI{enabled: true, trusted: true, controller: mock, journal: &operationStore{dir: dir}}
		fresh := http.NewServeMux()
		s.mountUpgrade(fresh, again)
		mock.view = upgradeStatus{Phase: "idle"}
		want(send(fresh, "prepare-token", nil, headers("upgrade")), 409)
		w := send(fresh, "status?job_id="+id, nil, first)
		want(w, 200)
		if !strings.Contains(w.Body.String(), id) || !strings.Contains(w.Body.String(), "preparing") {
			t.Fatal(w.Body.String())
		}
		mock.view = upgradeStatus{Phase: "completed", Job: nonce()}
		want(send(fresh, "prepare-token", nil, headers("upgrade")), 409)
		mock.view = upgradeStatus{Phase: "completed", Job: id}
		want(send(fresh, "prepare-token", nil, first), 409)
		want(send(fresh, "prepare-token", nil, headers("upgrade")), 200)
		mock.view = upgradeStatus{Phase: "failed_manual_required", Job: id}
		want(send(fresh, "prepare-token", nil, headers("upgrade")), 423)
		mock.view = upgradeStatus{Phase: "idle"}
		want(send(mux, "prepare-token", nil, headers("upgrade")), 423)
	})
}
