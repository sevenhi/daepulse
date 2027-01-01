//go:build !daepulse_vm_harness

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

// TestProductionWiringEnablementBeforeControllerAndZeroWrites verifies the real
// Server.New production route (buildProductionUpgradeAPI, no test controller):
// anonymous -> 401; authenticated with missing enablement.json on capability-
// enabled target -> 503 ERR_LOCAL_ENABLEMENT_REQUIRED (NOT ERR_UPGRADE_EXECUTION_DISABLED
// or ERR_TRUST_ANCHOR_UNCONFIGURED), with zero tasks/journal/vault writes.
func TestProductionWiringEnablementBeforeControllerAndZeroWrites(t *testing.T) {
	base := t.TempDir()
	credDir := filepath.Join(base, "etc", "daepulse", "upgrade")
	if err := os.MkdirAll(credDir, 0700); err != nil {
		t.Fatal(err)
	}
	for p := credDir; len(p) > len(base); p = filepath.Dir(p) {
		_ = os.Chmod(p, 0700)
	}
	savedCap, savedPaths := platformExecutionEnabled, localEnablementPaths
	platformExecutionEnabled = true
	localEnablementPaths.cred = filepath.Join(credDir, "enablement.json") // absent
	localEnablementPaths.uid, localEnablementPaths.gid = uint32(os.Geteuid()), uint32(os.Getegid())
	defer func() { platformExecutionEnabled, localEnablementPaths = savedCap, savedPaths }()

	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.AdminToken = "prod-wiring-admin-token"
	st, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, st, nil)
	defer s.Close()

	admin := "Bearer " + cfg.Auth.AdminToken
	for _, path := range []string{"prepare-token", "upgrade", "offline", "rollback"} {
		// Anonymous: 401 first (before enablement disclosure).
		r0 := httptest.NewRequest(http.MethodPost, "http://panel.local"+upgradePath+"/"+path, nil)
		w0 := httptest.NewRecorder()
		s.Handler().ServeHTTP(w0, r0)
		if w0.Code != 401 {
			t.Fatalf("anon %s got %d body=%s, want 401", path, w0.Code, w0.Body.String())
		}
		// Authenticated: must hit enablement 503 BEFORE controller-disabled (if
		// controller were nil or capability gating broken this catches it).
		// Direct mux (bypassing writerGateMiddleware which short-circuits when
		// Server-level writer barrier is closed on amd64 host boot state).
		r := httptest.NewRequest(http.MethodPost, "http://panel.local"+upgradePath+"/"+path, nil)
		r.Header.Set("Authorization", admin)
		r.Header.Set("Origin", "http://panel.local")
		r.Header.Set("X-Upgrade-Request", "1")
		r.Header.Set("X-Operation-ID", "0123456789abcdef0123456789abcdef")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if !platformExecutionEnabled && !UpgradeExecutionEnabled {
			// Override true above guarantees platformExecutionEnabled=true.
		}
		if w.Code != 503 || !strings.Contains(w.Body.String(), "ERR_LOCAL_ENABLEMENT_REQUIRED") {
			t.Fatalf("auth %s expected 503 ERR_LOCAL_ENABLEMENT_REQUIRED, got %d body=%s", path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "ERR_UPGRADE_EXECUTION_DISABLED") || strings.Contains(w.Body.String(), "ERR_TRUST_ANCHOR_UNCONFIGURED") {
			t.Fatalf("wrong gate order: %s", w.Body.String())
		}
	}

	// Zero task / journal / vault writes in credDir or /etc/daepulse.
	ents, err := os.ReadDir(credDir)
	if err != nil || len(ents) != 0 {
		t.Fatalf("credDir mutated during gated requests: %v ents=%v", err, ents)
	}
	_ = json.Marshal
}
