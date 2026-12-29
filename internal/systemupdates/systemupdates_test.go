package systemupdates

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func newTestService(t *testing.T) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	dpBin := filepath.Join(dir, "bin", "daepulse")
	daeBin := filepath.Join(dir, "bin", "dae")
	writeFile(t, dpBin, "daepulse-binary-content", 0755)
	writeFile(t, daeBin, "dae-binary-content", 0755)

	dpBackupDir := filepath.Join(dir, "backups", "daepulse")
	daeBackupDir := filepath.Join(dir, "backups", "dae")
	writeFile(t, filepath.Join(dpBackupDir, "daepulse-20261229-010000"), "secret-backup-content-one", 0600)
	writeFile(t, filepath.Join(dpBackupDir, "daepulse-20261229-020000"), "secret-backup-content-two", 0600)
	writeFile(t, filepath.Join(dpBackupDir, "unrelated-file"), "must-not-appear", 0600)
	writeFile(t, filepath.Join(daeBackupDir, "dae-20261228-230000"), "secret-dae-backup", 0600)
	writeFile(t, filepath.Join(daeBackupDir, "unrelated-dae"), "must-not-appear", 0600)

	s := New("0.2.5", func(context.Context) string { return "2026.12.05" })
	s.daepulseBinary = dpBin
	s.daeBinary = daeBin
	s.daepulseBackupDir = dpBackupDir
	s.daeBackupDir = daeBackupDir
	s.daepulseBackupPrefix = "daepulse-"
	s.daeBackupPrefix = "dae-"
	return s, dir
}

type treeEntry struct {
	size int64
	mod  int64
	mode os.FileMode
}

func snapshotTree(t *testing.T, root string) map[string]treeEntry {
	t.Helper()
	out := map[string]treeEntry{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		out[path] = treeEntry{size: info.Size(), mod: info.ModTime().UnixNano(), mode: info.Mode()}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func releaseBody(tag string, fetchChecksum bool) string {
	assets := []map[string]any{
		{"name": "daepulse_linux_arm64.tar.gz", "size": 123},
	}
	if fetchChecksum {
		assets = append(assets, map[string]any{"name": "checksums.txt", "size": 456})
	}
	b, _ := json.Marshal(map[string]any{
		"tag_name": tag,
		"name":     tag,
		"assets":   assets,
	})
	return string(b)
}

func newReleaseServers(t *testing.T, dpHandler, daeHandler http.HandlerFunc) (*httptest.Server, *httptest.Server) {
	t.Helper()
	dp := httptest.NewServer(dpHandler)
	dae := httptest.NewServer(daeHandler)
	t.Cleanup(dp.Close)
	t.Cleanup(dae.Close)
	return dp, dae
}

func TestLocalOnlyPerformsNoNetworkAndNoWrites(t *testing.T) {
	s, dir := newTestService(t)
	var hits atomic.Int32
	rewrite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer rewrite.Close()
	s.daepulseReleaseURL = rewrite.URL + "/daepulse"
	s.daeReleaseURL = rewrite.URL + "/dae"

	before := snapshotTree(t, dir)
	res := s.Get(context.Background(), false)
	after := snapshotTree(t, dir)

	if hits.Load() != 0 {
		t.Fatalf("local-only mode must not make outbound requests, got %d", hits.Load())
	}
	if len(before) != len(after) {
		t.Fatalf("local-only mode changed tree entries: before=%d after=%d", len(before), len(after))
	}
	for path, entry := range before {
		if after[path] != entry {
			t.Fatalf("local-only mode wrote to %s", path)
		}
	}
	if res.LatestVersion != "" || res.CheckStatus != StatusNotChecked || res.ChecksumMaterialAvailable || res.RateLimited {
		t.Fatalf("unexpected local-only top-level result: %+v", res)
	}
	if res.Daepulse.InstalledVersion != "0.2.5" || res.Daepulse.InstalledVersionStatus != StatusInstalled {
		t.Fatalf("unexpected daepulse version diagnostics: %+v", res.Daepulse)
	}
	if res.Dae.InstalledVersion != "2026.12.05" || res.Dae.InstalledVersionStatus != StatusInstalled {
		t.Fatalf("unexpected dae version diagnostics: %+v", res.Dae)
	}
	for _, component := range []ComponentUpdate{res.Daepulse, res.Dae} {
		if component.Status != StatusNotChecked || component.LatestVersionStatus != StatusNotChecked || component.LatestVersion != "" {
			t.Fatalf("component should be not_checked locally: %+v", component)
		}
		if component.Arch != runtime.GOARCH || component.OS != runtime.GOOS {
			t.Fatalf("bad runtime info: %+v", component)
		}
		if !component.Binary.Exists || component.Binary.SizeBytes == 0 || component.Binary.ModifiedAt == "" {
			t.Fatalf("binary stat missing: %+v", component.Binary)
		}
		if component.DiskFreeBytes == nil || *component.DiskFreeBytes <= 0 {
			t.Fatalf("disk free bytes missing: %+v", component.DiskFreeBytes)
		}
	}
	if res.Daepulse.Backup.Count != 2 || len(res.Daepulse.Backup.Items) != 2 || res.Daepulse.Backup.LatestAt == "" {
		t.Fatalf("unexpected daepulse backup summary: %+v", res.Daepulse.Backup)
	}
	for _, item := range res.Daepulse.Backup.Items {
		if !strings.HasPrefix(item.Name, "daepulse-") || item.SizeBytes == 0 || item.ModifiedAt == "" {
			t.Fatalf("unexpected backup item: %+v", item)
		}
	}
	if res.Dae.Backup.Count != 1 || len(res.Dae.Backup.Items) != 1 || res.Dae.Backup.Items[0].Name != "dae-20261228-230000" {
		t.Fatalf("unexpected dae backup summary: %+v", res.Dae.Backup)
	}
	raw, _ := json.Marshal(res)
	for _, forbidden := range []string{"secret-backup-content", "must-not-appear", "daepulse-binary-content", "dae-binary-content"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("diagnostics leaked file content %q", forbidden)
		}
	}
}

func TestExplicitCheckStatuses(t *testing.T) {
	t.Run("up_to_date", func(t *testing.T) {
		s, _ := newTestService(t)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("v0.2.5", true))) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("2026.12.05", true))) },
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if res.CheckStatus != StatusUpToDate || res.Daepulse.Status != StatusUpToDate || res.Dae.Status != StatusUpToDate {
			t.Fatalf("expected up_to_date, got %+v", res)
		}
		if res.Daepulse.LatestVersionStatus != StatusLatest || res.Dae.LatestVersionStatus != StatusLatest {
			t.Fatalf("expected latest metadata status, got %+v / %+v", res.Daepulse, res.Dae)
		}
		if !res.Daepulse.ChecksumMaterialAvailable || !res.Dae.ChecksumMaterialAvailable || !res.ChecksumMaterialAvailable {
			t.Fatalf("expected checksum material available: %+v", res)
		}
		if res.CheckedAt == "" || res.RateLimited {
			t.Fatalf("unexpected check metadata: %+v", res)
		}
	})

	t.Run("update_available", func(t *testing.T) {
		s, _ := newTestService(t)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("v0.2.6", true))) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("2026.12.06", true))) },
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if res.CheckStatus != StatusUpdateAvailable || res.Daepulse.Status != StatusUpdateAvailable || res.Dae.Status != StatusUpdateAvailable {
			t.Fatalf("expected update_available, got %+v", res)
		}
		if res.Daepulse.LatestVersion != "v0.2.6" || res.Dae.LatestVersion != "2026.12.06" {
			t.Fatalf("unexpected latest versions: %+v", res)
		}
	})

	t.Run("missing_checksum_asset_never_claims_update", func(t *testing.T) {
		s, _ := newTestService(t)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("v0.2.6", false))) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("2026.12.05", false))) },
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if res.Daepulse.ChecksumMaterialAvailable {
			t.Fatal("expected checksum_material_available=false")
		}
		if res.Daepulse.Status == StatusUpdateAvailable || res.Daepulse.Status != StatusUnknown {
			t.Fatalf("missing checksum must not claim update_available: %+v", res.Daepulse)
		}
		if res.CheckStatus == StatusUpdateAvailable {
			t.Fatalf("top-level must not claim update_available without checksum: %+v", res)
		}
	})

	t.Run("invalid_version_and_arch_are_unknown", func(t *testing.T) {
		s, _ := newTestService(t)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(releaseBody("not-a-version", true)))
			},
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("2026.12.06", true))) },
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if res.Daepulse.Status != StatusUnknown || res.Daepulse.LatestVersionStatus != StatusUnknown {
			t.Fatalf("invalid latest version must be unknown: %+v", res.Daepulse)
		}
		if res.Daepulse.Status == StatusUpdateAvailable {
			t.Fatalf("invalid version must never claim update_available: %+v", res.Daepulse)
		}

		s2, _ := newTestService(t)
		s2.arch = "not-an-arch"
		dp2, dae2 := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("v0.2.6", true))) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("2026.12.06", true))) },
		)
		s2.daepulseReleaseURL = dp2.URL
		s2.daeReleaseURL = dae2.URL
		res2 := s2.Get(context.Background(), true)
		if res2.Daepulse.Status != StatusUnknown || res2.Dae.Status != StatusUnknown {
			t.Fatalf("invalid arch must be unknown: %+v", res2)
		}
		if res2.CheckStatus == StatusUpdateAvailable {
			t.Fatalf("invalid arch must never claim update_available: %+v", res2)
		}
	})

	t.Run("malformed_json_is_check_failed", func(t *testing.T) {
		s, _ := newTestService(t)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{not-json")) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("[]")) },
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if res.Daepulse.Status != StatusCheckFailed || res.Dae.Status != StatusCheckFailed || res.CheckStatus != StatusCheckFailed {
			t.Fatalf("expected check_failed for malformed JSON: %+v", res)
		}
		if res.Daepulse.LatestVersion != "" || res.Daepulse.ChecksumMaterialAvailable {
			t.Fatalf("malformed response fields should be clear: %+v", res.Daepulse)
		}
	})

	t.Run("http_error_and_network_error_are_check_failed", func(t *testing.T) {
		s, _ := newTestService(t)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			},
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("2026.12.05", true))) },
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if res.Daepulse.Status != StatusCheckFailed || res.Dae.Status != StatusUpToDate || res.CheckStatus != StatusCheckFailed {
			t.Fatalf("expected per-component failure, got %+v", res)
		}

		s2, _ := newTestService(t)
		closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		closedURL := closed.URL
		closed.Close()
		s2.daepulseReleaseURL = closedURL
		s2.daeReleaseURL = closedURL
		res2 := s2.Get(context.Background(), true)
		if res2.Daepulse.Status != StatusCheckFailed || res2.Dae.Status != StatusCheckFailed {
			t.Fatalf("network error should be check_failed: %+v", res2)
		}
	})

	t.Run("timeout_is_check_failed", func(t *testing.T) {
		s, _ := newTestService(t)
		block := make(chan struct{})
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-block:
				case <-time.After(200 * time.Millisecond):
				}
			},
			func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-block:
				case <-time.After(200 * time.Millisecond):
				}
			},
		)
		defer close(block)
		s.client.Timeout = 40 * time.Millisecond
		s.timeout = 40 * time.Millisecond
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		start := time.Now()
		res := s.Get(context.Background(), true)
		if time.Since(start) > 2*time.Second {
			t.Fatalf("timeout was not enforced quickly: %v", time.Since(start))
		}
		if res.Daepulse.Status != StatusCheckFailed || res.Dae.Status != StatusCheckFailed {
			t.Fatalf("timeout should be check_failed: %+v", res)
		}
	})

	t.Run("cross_host_redirect_blocked", func(t *testing.T) {
		s, _ := newTestService(t)
		var targetHits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_, _ = w.Write([]byte(releaseBody("v9.9.9", true)))
		}))
		defer target.Close()
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+"/release", http.StatusFound)
			},
			func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+"/release", http.StatusFound)
			},
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if res.Daepulse.Status != StatusCheckFailed || res.Dae.Status != StatusCheckFailed {
			t.Fatalf("redirect should be blocked as check_failed: %+v", res)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("redirect target must not be contacted, got %d hits", targetHits.Load())
		}
	})

	t.Run("oversized_body_rejected", func(t *testing.T) {
		s, _ := newTestService(t)
		big := strings.Repeat(" ", maxReleaseMetadataBytes+64)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(big)) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(big)) },
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if res.Daepulse.Status != StatusCheckFailed || res.Dae.Status != StatusCheckFailed {
			t.Fatalf("oversized body should be check_failed: %+v", res)
		}
	})

	t.Run("rate_limit_cooldown_avoids_network", func(t *testing.T) {
		s, _ := newTestService(t)
		var hits atomic.Int32
		body := releaseBody("v0.2.5", true)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = w.Write([]byte(body))
			},
			func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = w.Write([]byte(body))
			},
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		s.now = func() time.Time { return now }

		first := s.Get(context.Background(), true)
		if first.RateLimited || hits.Load() != 2 {
			t.Fatalf("first check should query once per component: hits=%d res=%+v", hits.Load(), first)
		}
		second := s.Get(context.Background(), true)
		if !second.RateLimited || second.CooldownRemainingSeconds <= 0 || hits.Load() != 2 {
			t.Fatalf("cooldown should avoid network: hits=%d res=%+v", hits.Load(), second)
		}
		now = now.Add(31 * time.Second)
		third := s.Get(context.Background(), true)
		if third.RateLimited || hits.Load() != 4 {
			t.Fatalf("expired cooldown should re-check: hits=%d res=%+v", hits.Load(), third)
		}
	})

	t.Run("explicit_check_has_zero_disk_writes", func(t *testing.T) {
		s, dir := newTestService(t)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("v0.2.5", true))) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(releaseBody("2026.12.05", true))) },
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		before := snapshotTree(t, dir)
		_ = s.Get(context.Background(), true)
		after := snapshotTree(t, dir)
		if len(before) != len(after) {
			t.Fatalf("explicit check changed tree entries: before=%d after=%d", len(before), len(after))
		}
		for path, entry := range before {
			if after[path] != entry {
				t.Fatalf("explicit check wrote to %s", path)
			}
		}
	})
}
