package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/systemupdates"
)

type fakeUpdatesProvider struct {
	mu      sync.Mutex
	checks  []bool
	lastOut systemupdates.Updates
}

func (f *fakeUpdatesProvider) Get(_ context.Context, check bool) systemupdates.Updates {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks = append(f.checks, check)
	out := systemupdates.Updates{
		LatestVersion: "",
		CheckStatus:   systemupdates.StatusNotChecked,
		Daepulse: systemupdates.ComponentUpdate{
			Name:                   "daepulse",
			InstalledVersion:       Version,
			InstalledVersionStatus: systemupdates.StatusInstalled,
			Status:                 systemupdates.StatusNotChecked,
		},
		Dae: systemupdates.ComponentUpdate{
			Name:                   "dae",
			InstalledVersion:       "2026.12.05",
			InstalledVersionStatus: systemupdates.StatusInstalled,
			Status:                 systemupdates.StatusNotChecked,
		},
	}
	if check {
		out.LatestVersion = "v0.2.6"
		out.CheckStatus = systemupdates.StatusUpdateAvailable
		out.ChecksumMaterialAvailable = true
		out.Daepulse.LatestVersion = "v0.2.6"
		out.Daepulse.LatestVersionStatus = systemupdates.StatusLatest
		out.Daepulse.Status = systemupdates.StatusUpdateAvailable
		out.Daepulse.ChecksumMaterialAvailable = true
		out.Dae.LatestVersion = "2026.12.05"
		out.Dae.LatestVersionStatus = systemupdates.StatusLatest
		out.Dae.Status = systemupdates.StatusUpToDate
		out.Dae.ChecksumMaterialAvailable = true
	}
	f.lastOut = out
	return out
}

func (f *fakeUpdatesProvider) recordedChecks() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]bool, len(f.checks))
	copy(out, f.checks)
	return out
}

func TestSystemUpdatesRequiresAdminAndDefaultsToLocalOnly(t *testing.T) {
	// Stand up a mock dae API that would redirect if ever contacted. With the
	// REAL production server wiring, default local diagnostics must make zero
	// outbound HTTP requests to it (including zero /version calls).
	var daeHits atomic.Int32
	var redirectTargetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		http.Error(w, "unexpected redirect target request", http.StatusInternalServerError)
	}))
	defer redirectTarget.Close()
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		daeHits.Add(1)
		http.Redirect(w, r, redirectTarget.URL+"/redirected", http.StatusFound)
	}))
	defer mock.Close()

	cfg := config.Default()
	dir := t.TempDir()
	cfg.Storage.DataDir = dir
	cfg.Dae.APIURL = mock.URL + "/api/v1"
	cfg.Dae.APISecret = "dummy-dae-secret-for-test"
	cfg.Auth.AdminToken = "test-admin-token"
	cfg.Auth.ViewerToken = "test-viewer-token"
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, nil)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Unauthenticated => 401.
	resp, err := http.Get(ts.URL + "/api/system/updates")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", resp.StatusCode)
	}

	// Viewer token is not admin => 401.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/system/updates", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Auth.ViewerToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for viewer token, got %d", resp.StatusCode)
	}

	// Admin token => 200 local-only diagnostics; zero outbound requests.
	for _, query := range []string{"", "?check=0", "?check=false"} {
		req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/system/updates"+query, nil)
		req.Header.Set("Authorization", "Bearer "+cfg.Auth.AdminToken)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("query %q: expected 200 for admin, got %d", query, resp.StatusCode)
		}
		var body systemupdates.Updates
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			resp.Body.Close()
			t.Fatal(err)
		}
		resp.Body.Close()
		if body.LatestVersion != "" || body.CheckStatus != systemupdates.StatusNotChecked {
			t.Fatalf("query %q: default endpoint must be local-only not_checked: %+v", query, body)
		}
		if body.Daepulse.InstalledVersion != Version || body.Daepulse.InstalledVersionStatus != systemupdates.StatusInstalled || body.Daepulse.Status != systemupdates.StatusNotChecked {
			t.Fatalf("query %q: unexpected daepulse diagnostics: %+v", query, body.Daepulse)
		}
		if body.Dae.InstalledVersion != systemupdates.StatusUnknown || body.Dae.InstalledVersionStatus != systemupdates.StatusUnknown || body.Dae.Status != systemupdates.StatusNotChecked {
			t.Fatalf("query %q: dae must be unknown locally without a trusted cache: %+v", query, body.Dae)
		}
	}
	if daeHits.Load() != 0 || redirectTargetHits.Load() != 0 {
		t.Fatalf("default local diagnostics must make zero outbound HTTP requests: dae_hits=%d redirect_target_hits=%d", daeHits.Load(), redirectTargetHits.Load())
	}
}

func TestSystemUpdatesExplicitCheckFlagMapping(t *testing.T) {
	cfg := config.Default()
	dir := t.TempDir()
	cfg.Storage.DataDir = dir
	cfg.Auth.AdminToken = "test-admin-token"
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, nil)
	srv.Close()
	fake := &fakeUpdatesProvider{}
	srv.updates = fake
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cases := []struct {
		query string
		want  bool
	}{
		{"", false},
		{"?check=0", false},
		{"?check=false", false},
		{"?check=unexpected", false},
		{"?url=http://example.invalid/ignored", false},
		{"?check=1", true},
		{"?check=true", true},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/system/updates"+tc.query, nil)
		req.Header.Set("Authorization", "Bearer "+cfg.Auth.AdminToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("query %q: expected 200, got %d", tc.query, resp.StatusCode)
		}
		var body systemupdates.Updates
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			resp.Body.Close()
			t.Fatal(err)
		}
		resp.Body.Close()
		wantStatus := systemupdates.StatusNotChecked
		if tc.want {
			wantStatus = systemupdates.StatusUpdateAvailable
		}
		if body.CheckStatus != wantStatus {
			t.Fatalf("query %q: check_status=%s want %s", tc.query, body.CheckStatus, wantStatus)
		}
	}
	got := fake.recordedChecks()
	want := []bool{false, false, false, false, false, true, true}
	if len(got) != len(want) {
		t.Fatalf("checks recorded=%v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("check[%d]=%v want %v (all=%v)", i, got[i], want[i], got)
		}
	}
}
