package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/upgrade"
)

type countingUpgradeController struct {
	acceptCalls atomic.Int32
}

func (c *countingUpgradeController) status(string) upgradeStatus { return upgradeStatus{Phase: "idle"} }
func (c *countingUpgradeController) accept(string, string, string, map[string][]byte) bool {
	c.acceptCalls.Add(1)
	return true
}

func TestUpgradeLocalEnablementGateOnWriteEndpoints(t *testing.T) {
	savedCap := platformExecutionEnabled
	platformExecutionEnabled = true
	defer func() { platformExecutionEnabled = savedCap }()

	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	credDir := filepath.Join(base, "etc", "daepulse", "upgrade")
	if err := os.MkdirAll(credDir, 0700); err != nil {
		t.Fatal(err)
	}
	for p := credDir; len(p) > len(base); p = filepath.Dir(p) {
		_ = os.Chmod(p, 0700)
	}
	upgBin := filepath.Join(base, "daepulse-upgrader")
	initFile := filepath.Join(base, "init-script")
	_ = os.WriteFile(upgBin, []byte("UPG-BIN"), 0755)
	_ = os.WriteFile(initFile, []byte("INIT"), 0755)
	shaOf := func(p string) string {
		b, _ := os.ReadFile(p)
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	doc := upgrade.LocalEnablement{Schema: 1, InstallID: "enable-1", UpgraderSHA: shaOf(upgBin), UpgraderInit: shaOf(initFile)}
	credPath := filepath.Join(credDir, "enablement.json")
	writeDoc := func(d upgrade.LocalEnablement) {
		raw, _ := json.Marshal(d)
		_ = os.WriteFile(credPath, raw, 0600)
		_ = os.Chmod(credPath, 0600)
	}
	writeDoc(doc)
	_ = os.Remove(credPath)

	savedPaths := localEnablementPaths
	localEnablementPaths.cred, localEnablementPaths.upgrader, localEnablementPaths.initScript = credPath, upgBin, initFile
	localEnablementPaths.uid, localEnablementPaths.gid = uint32(os.Geteuid()), uint32(os.Getegid())
	defer func() { localEnablementPaths = savedPaths }()

	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.AdminToken = "test-enable-admin"
	st, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, st, nil)
	defer s.Close()

	ctrl := &countingUpgradeController{}
	mux := http.NewServeMux()
	s.mountUpgrade(mux, &upgradeAPI{enabled: true, trusted: true, controller: ctrl})

	admin := "Bearer " + cfg.Auth.AdminToken
	doReq := func(h http.Handler, path, token string, extra map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://panel.local"+upgradePath+"/"+path, nil)
		if token != "" {
			r.Header.Set("Authorization", token)
		}
		for k, v := range extra {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Case 1: missing enablement credential -> anonymous 401, authenticated 503 and ZERO writes/tasks.
	for _, path := range []string{"prepare-token", "upgrade", "offline", "rollback"} {
		if w := doReq(mux, path, "", nil); w.Code != 401 {
			t.Fatalf("anonymous %s with missing credential must return 401, got %d", path, w.Code)
		}
		extra := map[string]string{"Origin": "http://panel.local", "X-Operation-ID": "0123456789abcdef0123456789abcdef"}
		w := doReq(mux, path, admin, extra)
		if w.Code != 503 {
			t.Fatalf("auth %s without enablement must return 503, got %d body=%s", path, w.Code, w.Body.String())
		}
		if w.Body.String() == "" || !strings.Contains(w.Body.String(), "ERR_LOCAL_ENABLEMENT_REQUIRED") {
			t.Fatalf("expected ERR_LOCAL_ENABLEMENT_REQUIRED, got %s", w.Body.String())
		}
	}
	if ctrl.acceptCalls.Load() != 0 {
		t.Fatal("controller.accept must never be called when enablement fails")
	}

	// Case 2: bad perm credential -> 503 zero writes.
	writeDoc(doc)
	_ = os.Chmod(credPath, 0644)
	if w := doReq(mux, "prepare-token", admin, map[string]string{"Origin": "http://panel.local", "X-Operation-ID": "0123456789abcdef0123456789abcdef", "X-Upgrade-Action": "upgrade", "X-Upgrade-Target": shaOf(upgBin)}); w.Code != 503 {
		t.Fatalf("0644 enablement must yield 503, got %d", w.Code)
	}
	_ = os.Chmod(credPath, 0600)

	// Case 3: bad target SHA field mismatch -> 503.
	badDoc := doc
	badDoc.UpgraderSHA = strings.Repeat("0", 64)
	writeDoc(badDoc)
	if w := doReq(mux, "prepare-token", admin, map[string]string{"Origin": "http://panel.local", "X-Operation-ID": "0123456789abcdef0123456789abcdef", "X-Upgrade-Action": "upgrade", "X-Upgrade-Target": shaOf(upgBin)}); w.Code != 503 {
		t.Fatalf("mismatched target sha must yield 503, got %d", w.Code)
	}

	// Case 4: valid enablement credential -> passes enablement admission gate.
	// With no pre-initialized operations journal the next business gate returns
	// 423 ERR_MANUAL_REQUIRED (NOT 503 ERR_LOCAL_ENABLEMENT_REQUIRED) and creates no task.
	writeDoc(doc)
	w := doReq(mux, "prepare-token", admin, map[string]string{"X-Upgrade-Request": "1", "Origin": "http://panel.local", "X-Operation-ID": "0123456789abcdef0123456789abcdef", "X-Upgrade-Action": "upgrade", "X-Upgrade-Target": shaOf(upgBin)})
	if w.Code == 503 || strings.Contains(w.Body.String(), "ERR_LOCAL_ENABLEMENT_REQUIRED") {
		t.Fatalf("valid enablement must pass enablement gate, got %d body=%s", w.Code, w.Body.String())
	}
	if ctrl.acceptCalls.Load() != 0 {
		t.Fatal("admission pass without task creation must not invoke controller.accept")
	}
}
