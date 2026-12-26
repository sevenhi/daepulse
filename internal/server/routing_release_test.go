package server

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/studio"
	"github.com/sevenhi/daepulse/internal/subscriptions"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func isolatedRouting(t *testing.T) (*Server, string, string, *int) {
	t.Helper()
	dir := t.TempDir()
	mock := newMockDAE()
	t.Cleanup(mock.Close)
	cfg := config.Default()
	cfg.Storage.DataDir = dir
	cfg.Dae.APIURL = mock.URL + "/api/v1"
	cfg.Auth.AdminToken = "isolated-routing-admin"
	cfg.Auth.ViewerToken = "isolated-routing-viewer"
	path := filepath.Join(dir, "config.dae")
	cfg.Studio = config.StudioConfig{RoutingChanges: true, DeployMode: "local", ConfigPath: path, ManagerScript: filepath.Join(dir, "absent")}
	original, _, err := studio.GenerateStarterConfig([]subscriptions.ParsedNode{{Name: "NodeA", Region: "SG", OriginalURI: "trojan://fake-secret@192.0.2.1:443"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	original = strings.Replace(original, "enabled: true", "enabled: true\n    secret: isolated-mock-secret", 1)
	original = strings.ReplaceAll(original, "geosite: apple-cn, ", "")
	original = strings.ReplaceAll(original, "googledns", "fallbackdns")
	original = strings.Replace(original, "    dscp(4)", "    # handcrafted protection\n    dscp(4)", 1)
	if err = os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Update(func(a *state.AppState) error { a.SetupCompleted = true; return nil }); err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, os.DirFS("../web/dist"))
	t.Cleanup(srv.Close)
	fail := 0
	srv.studio.SetDeployer(studio.NewDeployer(cfg.Studio, studio.WithDataDir(dir), studio.WithReloader(func(context.Context, string) error { return nil }), studio.WithVerifier(func(context.Context) ([]studio.StepResult, bool) {
		if fail > 0 {
			fail--
			return nil, false
		}
		return nil, true
	})))
	return srv, path, original, &fail
}

func TestRoutingRelease(t *testing.T) {
	srv, path, original, fail := isolatedRouting(t)
	d := studio.DefaultRouteDraft()
	d.Allow = "allow.example.com"
	d.Deny = "deny.example.com"
	d.TrafficAds = false
	d.QUIC = "selected"
	d.Limited = []string{"github"}
	d.Groups["gaming"] = "NodeA"
	d.Targets["github"] = "gaming"
	c := studio.RouteChange{Draft: d, Sections: []string{"lists", "services", "groups", "quic", "trafficAds"}}
	call := func(op string, code int) studio.RouteReview {
		b, _ := json.Marshal(c)
		method := "POST"
		if op == "status" {
			method = "GET"
		}
		req := httptest.NewRequest(method, "/api/studio/routing/"+op, bytes.NewReader(b))
		token := srv.cfg.Auth.AdminToken
		if code == 401 {
			token = srv.cfg.Auth.ViewerToken
		}
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != code || strings.Contains(w.Body.String(), "fake-secret") {
			t.Fatalf("%s %d: %s", op, w.Code, w.Body.String())
		}
		var r studio.RouteReview
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	read := func() string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	write := func(v string) {
		if err := os.WriteFile(path, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range []string{"status", "preview", "publish", "rollback"} {
		call(op, 401)
	}
	call("publish", 409)
	if _, err := exec.LookPath("dae"); err != nil {
		t.Skip("integration requires dae validate")
	}
	if out, err := exec.Command("dae", "validate", "-c", path).CombinedOutput(); err != nil {
		t.Fatalf("fixture: %s", out)
	}
	p := call("preview", 200)
	if read() != original || len(p.Diff) == 0 {
		t.Fatal("preview changed config or empty")
	}
	c.Revision = p.Revision
	write(original + "# drift\n")
	call("publish", 409)
	write(original)
	c.Draft.Allow = "changed.example.org"
	call("publish", 409)
	c.Draft = d
	*fail = 1
	call("publish", 409)
	if read() != original {
		t.Fatal("automatic recovery failed")
	}
	res := call("publish", 200)
	after := read()
	for _, s := range []string{"allow.example.com) -> fallbackdns", "deny.example.com) -> block", "githubusercontent.com) -> gaming", "handcrafted protection", "dscp(4) -> must_direct", "fake-secret", "qname(geosite: category-ads-all) -> reject"} {
		if !strings.Contains(after, s) {
			t.Fatalf("missing %s", s)
		}
	}
	if strings.Contains(after, "domain(geosite: category-ads-all) -> block") {
		t.Fatal("traffic ads still enabled")
	}
	call("publish", 409)
	call("preview", 409)
	if call("status", 200).Rollback != res.Rollback || res.Rollback == "" {
		t.Fatal("missing rollback")
	}
	c.Revision = res.Rollback
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "studio", "routing-*.json"))
	if len(files) != 1 {
		t.Fatal("expected one rollback snapshot")
	}
	saved, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(files[0], []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	call("rollback", 409)
	if err = os.WriteFile(files[0], saved, 0600); err != nil {
		t.Fatal(err)
	}
	write(after + "# drift\n")
	call("rollback", 409)
	write(after)
	*fail = 1
	call("rollback", 409)
	if read() != after {
		t.Fatal("failed rollback did not restore published version")
	}
	call("rollback", 200)
	if read() != original {
		t.Fatal("not byte identical")
	}
	call("rollback", 409)
	write(strings.Replace(original, "log_level: info", "unknown_option: nonsense", 1))
	call("preview", 409)
}

func TestStarterConfigPassesRealDAEValidate(t *testing.T) {
	if _, err := exec.LookPath("dae"); err != nil {
		t.Skip("requires dae binary")
	}
	full, preview, err := studio.GenerateStarterConfig([]subscriptions.ParsedNode{
		{Name: "NodeA", Region: "SG", Proto: "trojan", OriginalURI: "trojan://fake-secret@192.0.2.1:443"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(preview, "fake-secret") {
		t.Fatal("preview leaked node credential")
	}
	tmp := filepath.Join(t.TempDir(), "starter.dae")
	if err := os.WriteFile(tmp, []byte(full), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("dae", "validate", "-c", tmp).CombinedOutput(); err != nil {
		t.Fatalf("unmodified starter config failed dae validate: %s", out)
	}
	checks := studio.RunInvariantLint(preview, preview, nil, false)
	for _, c := range checks {
		if c.Required && c.Status != "pass" {
			t.Fatalf("required lint check %s failed: %s (%s)", c.ID, c.Status, c.Detail)
		}
	}
}

func TestRoutingReleaseMultiVersionHistory(t *testing.T) {
	dir := t.TempDir()
	fakeBin := t.TempDir()
	if err := os.WriteFile(filepath.Join(fakeBin, "dae"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+":"+os.Getenv("PATH"))

	mock := newMockDAE()
	defer mock.Close()

	cfgPath := filepath.Join(dir, "config.dae")
	original, _, err := studio.GenerateStarterConfig([]subscriptions.ParsedNode{
		{Name: "NodeA", Region: "SG", Proto: "trojan", OriginalURI: "trojan://fake-local-secret@192.0.2.1:443"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Storage.DataDir = dir
	cfg.Dae.APIURL = mock.URL + "/api/v1"
	cfg.Auth.AdminToken = "isolated-local-admin-token"
	cfg.Studio = config.StudioConfig{
		RoutingChanges: true,
		DeployMode:     "local",
		ConfigPath:     cfgPath,
		ManagerScript:  filepath.Join(dir, "absent"),
	}

	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(a *state.AppState) error { a.SetupCompleted = true; return nil }); err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, os.DirFS("../web/dist"))
	defer srv.Close()

	fail := 0
	srv.studio.SetDeployer(studio.NewDeployer(
		cfg.Studio,
		studio.WithDataDir(dir),
		studio.WithReloader(func(context.Context, string) error { return nil }),
		studio.WithVerifier(func(context.Context) ([]studio.StepResult, bool) {
			if fail > 0 {
				fail--
				return nil, false
			}
			return nil, true
		}),
	))

	call := func(op string, change studio.RouteChange, wantCode int) studio.RouteReview {
		b, _ := json.Marshal(change)
		method := "POST"
		if op == "status" {
			method = "GET"
		}
		req := httptest.NewRequest(method, "/api/studio/routing/"+op, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer isolated-local-admin-token")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != wantCode {
			t.Fatalf("%s expected %d, got %d: %s", op, wantCode, w.Code, w.Body.String())
		}
		var r studio.RouteReview
		_ = json.Unmarshal(w.Body.Bytes(), &r)
		return r
	}
	read := func() string {
		b, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	s0 := call("status", studio.RouteChange{}, 200)
	if !s0.Enabled || s0.Mode != "local" {
		t.Fatalf("expected local enabled, got %+v", s0)
	}

	// Release #1
	d1 := studio.DefaultRouteDraft()
	d1.Allow = "first.example.org"
	c1 := studio.RouteChange{Draft: d1, Sections: []string{"lists"}}
	p1 := call("preview", c1, 200)
	c1.Revision = p1.Revision

	// Verify auto-recovery on failed verification
	fail = 1
	call("publish", c1, 409)
	if read() != original {
		t.Fatal("local auto-recovery did not restore original config")
	}

	// Succeed release #1
	r1 := call("publish", c1, 200)
	if !strings.Contains(read(), "first.example.org") || len(r1.History) != 1 {
		t.Fatalf("expected release #1 applied with 1 history snapshot, got %+v", r1)
	}

	// Release #2
	d2 := studio.DefaultRouteDraft()
	d2.Allow = "second.example.org"
	c2 := studio.RouteChange{Draft: d2, Sections: []string{"lists"}}
	p2 := call("preview", c2, 200)
	c2.Revision = p2.Revision
	r2 := call("publish", c2, 200)
	if !strings.Contains(read(), "second.example.org") || len(r2.History) != 2 {
		t.Fatalf("expected release #2 applied with 2 history snapshots, got %+v", r2)
	}

	// Roll back directly to snapshot #1 (original) using target_id
	snap1 := r2.History[1]
	call("rollback", studio.RouteChange{TargetID: snap1.ID, Revision: snap1.RollbackToken}, 200)
	if read() != original {
		t.Fatal("multi-version rollback to snapshot #1 did not restore exact original bytes")
	}
}
