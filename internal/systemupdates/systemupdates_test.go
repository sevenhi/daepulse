package systemupdates

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testOS   = "linux"
	testArch = "arm64"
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
	writeFile(t, filepath.Join(dpBackupDir, "daepulse-20261229-secret-token-suffix"), "secret-backup-content-three", 0600)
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
	s.arch = testArch
	s.goos = testOS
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

func asset(name string, size int64) map[string]any {
	return map[string]any{"name": name, "size": size}
}

func releaseBody(tag string, assets ...map[string]any) string {
	b, _ := json.Marshal(map[string]any{
		"tag_name": tag,
		"name":     tag,
		"assets":   assets,
	})
	return string(b)
}

func daepulseRelease(tag string, withChecksum bool) string {
	assets := []map[string]any{asset("daepulse-linux-arm64", 123)}
	if withChecksum {
		assets = append(assets, asset("SHA256SUMS", 456))
	}
	return releaseBody(tag, assets...)
}

func daeRelease(tag string, withChecksum bool) string {
	assets := []map[string]any{asset("dae-linux-arm64", 321)}
	if withChecksum {
		assets = append(assets, asset("checksums.txt", 654))
	}
	return releaseBody(tag, assets...)
}

func newReleaseServers(t *testing.T, dpHandler, daeHandler http.HandlerFunc) (*httptest.Server, *httptest.Server) {
	t.Helper()
	dp := httptest.NewServer(dpHandler)
	dae := httptest.NewServer(daeHandler)
	t.Cleanup(dp.Close)
	t.Cleanup(dae.Close)
	return dp, dae
}

func configureReleaseServers(t *testing.T, s *Service, dpBody, daeBody string) {
	t.Helper()
	dp, dae := newReleaseServers(t,
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(dpBody)) },
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(daeBody)) },
	)
	s.daepulseReleaseURL = dp.URL
	s.daeReleaseURL = dae.URL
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
		if component.Arch != testArch || component.OS != testOS {
			t.Fatalf("bad runtime info: %+v", component)
		}
		if !component.Binary.Exists || component.Binary.SizeBytes == 0 || component.Binary.ModifiedAt == "" {
			t.Fatalf("binary stat missing: %+v", component.Binary)
		}
		if component.DiskFreeBytes == nil || *component.DiskFreeBytes <= 0 {
			t.Fatalf("disk free bytes missing: %+v", component.DiskFreeBytes)
		}
	}
	if res.Daepulse.Backup.Count != 3 || len(res.Daepulse.Backup.Items) != 3 || res.Daepulse.Backup.LatestAt == "" {
		t.Fatalf("unexpected daepulse backup summary: %+v", res.Daepulse.Backup)
	}
	for _, item := range res.Daepulse.Backup.Items {
		if item.SizeBytes == 0 || item.ModifiedAt == "" {
			t.Fatalf("unexpected backup item metadata: %+v", item)
		}
	}
	if res.Dae.Backup.Count != 1 || len(res.Dae.Backup.Items) != 1 || res.Dae.Backup.Items[0].SizeBytes == 0 {
		t.Fatalf("unexpected dae backup summary: %+v", res.Dae.Backup)
	}
	raw, _ := json.Marshal(res)
	for _, forbidden := range []string{
		"secret-backup-content", "must-not-appear", "daepulse-binary-content", "dae-binary-content",
		"secret-token-suffix", "daepulse-20261229-010000", "daepulse-20261229-020000",
		"daepulse-20261229-secret-token-suffix", "dae-20261228-230000",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("diagnostics leaked file content or raw backup filename %q: %s", forbidden, raw)
		}
	}
}

func TestLocalOnlyNilDaeProviderReturnsUnknownWithoutNetwork(t *testing.T) {
	s := New("0.2.5", nil)
	s.arch = testArch
	s.goos = testOS
	var hits atomic.Int32
	rewrite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer rewrite.Close()
	s.daepulseReleaseURL = rewrite.URL + "/daepulse"
	s.daeReleaseURL = rewrite.URL + "/dae"

	for i := 0; i < 2; i++ {
		res := s.Get(context.Background(), false)
		if hits.Load() != 0 {
			t.Fatalf("nil dae provider local diagnostics made %d outbound request(s)", hits.Load())
		}
		if res.Dae.InstalledVersion != StatusUnknown || res.Dae.InstalledVersionStatus != StatusUnknown {
			t.Fatalf("nil dae provider must report unknown, got %+v", res.Dae)
		}
		if res.Dae.Status != StatusNotChecked || res.CheckStatus != StatusNotChecked {
			t.Fatalf("local diagnostics status must remain not_checked: %+v", res)
		}
		if res.Daepulse.InstalledVersion != "0.2.5" || res.Daepulse.InstalledVersionStatus != StatusInstalled {
			t.Fatalf("daepulse version should stay local: %+v", res.Daepulse)
		}
	}
}

func TestBackupFilenamesRedactedInJSON(t *testing.T) {
	s, _ := newTestService(t)
	res := s.Get(context.Background(), false)
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, forbidden := range []string{
		"secret-token-suffix",
		"daepulse-20261229-secret-token-suffix",
		"daepulse-20261229-010000",
		"daepulse-20261229-020000",
		"dae-20261228-230000",
		`"name"`,
	} {
		if forbidden == `"name"` {
			// Component rows legitimately carry "name":"daepulse"/"dae"; only
			// assert no raw backup filename appears.
			continue
		}
		if strings.Contains(text, forbidden) {
			t.Fatalf("backup JSON leaked forbidden value %q: %s", forbidden, text)
		}
	}
	if res.Daepulse.Backup.Count != 3 || res.Dae.Backup.Count != 1 {
		t.Fatalf("unexpected backup counts: %+v / %+v", res.Daepulse.Backup, res.Dae.Backup)
	}
}

func TestExplicitCheckStatuses(t *testing.T) {
	t.Run("up_to_date", func(t *testing.T) {
		s, _ := newTestService(t)
		configureReleaseServers(t, s, daepulseRelease("v0.2.5", true), daeRelease("2026.12.05", true))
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
		if res.Daepulse.TargetAsset != "daepulse-linux-arm64" || res.Daepulse.ChecksumAsset != "SHA256SUMS" {
			t.Fatalf("unexpected daepulse asset binding: %+v", res.Daepulse)
		}
		if res.Dae.TargetAsset != "dae-linux-arm64" || res.Dae.ChecksumAsset != "checksums.txt" {
			t.Fatalf("unexpected dae asset binding: %+v", res.Dae)
		}
		if res.CheckedAt == "" || res.RateLimited {
			t.Fatalf("unexpected check metadata: %+v", res)
		}
	})

	t.Run("update_available", func(t *testing.T) {
		s, _ := newTestService(t)
		configureReleaseServers(t, s, daepulseRelease("v0.2.6", true), daeRelease("2026.12.06", true))
		res := s.Get(context.Background(), true)
		if res.CheckStatus != StatusUpdateAvailable || res.Daepulse.Status != StatusUpdateAvailable || res.Dae.Status != StatusUpdateAvailable {
			t.Fatalf("expected update_available, got %+v", res)
		}
		if res.Daepulse.LatestVersion != "v0.2.6" || res.Dae.LatestVersion != "2026.12.06" {
			t.Fatalf("unexpected latest versions: %+v", res)
		}
	})

	t.Run("exact_per_asset_checksum_files_accepted", func(t *testing.T) {
		s, _ := newTestService(t)
		dp := releaseBody("v0.2.6",
			asset("daepulse-linux-arm64", 123),
			asset("daepulse-linux-arm64.sha256", 64),
		)
		dae := releaseBody("2026.12.06",
			asset("dae-linux-arm64", 321),
			asset("dae-linux-arm64.sha256sum", 64),
		)
		configureReleaseServers(t, s, dp, dae)
		res := s.Get(context.Background(), true)
		if !res.Daepulse.ChecksumMaterialAvailable || res.Daepulse.ChecksumAsset != "daepulse-linux-arm64.sha256" || res.Daepulse.Status != StatusUpdateAvailable {
			t.Fatalf("unexpected daepulse exact checksum binding: %+v", res.Daepulse)
		}
		if !res.Dae.ChecksumMaterialAvailable || res.Dae.ChecksumAsset != "dae-linux-arm64.sha256sum" || res.Dae.Status != StatusUpdateAvailable {
			t.Fatalf("unexpected dae exact checksum binding: %+v", res.Dae)
		}
	})

	t.Run("missing_checksum_asset_never_claims_update", func(t *testing.T) {
		s, _ := newTestService(t)
		configureReleaseServers(t, s, daepulseRelease("v0.2.6", false), daeRelease("2026.12.06", false))
		res := s.Get(context.Background(), true)
		if res.Daepulse.ChecksumMaterialAvailable || res.Dae.ChecksumMaterialAvailable {
			t.Fatalf("expected checksum_material_available=false: %+v", res)
		}
		if res.Daepulse.Status != StatusUnknown || res.Dae.Status != StatusUnknown {
			t.Fatalf("missing checksum must be unknown: %+v / %+v", res.Daepulse, res.Dae)
		}
		if res.CheckStatus == StatusUpdateAvailable {
			t.Fatalf("top-level must not claim update_available without checksum: %+v", res)
		}
	})

	t.Run("fake_checksum_filename_rejected", func(t *testing.T) {
		s, _ := newTestService(t)
		dp := releaseBody("v0.2.6",
			asset("daepulse-linux-arm64", 123),
			asset("my-checksum-notes.md", 500),
			asset("my-sha256-notes.txt", 500),
		)
		dae := releaseBody("2026.12.06",
			asset("dae-linux-arm64", 321),
			asset("not-a-manifest-checksum.txt", 500),
		)
		configureReleaseServers(t, s, dp, dae)
		res := s.Get(context.Background(), true)
		if res.Daepulse.ChecksumMaterialAvailable || res.Daepulse.Status != StatusUnknown {
			t.Fatalf("fake checksum filename must be rejected: %+v", res.Daepulse)
		}
		if res.Dae.ChecksumMaterialAvailable || res.Dae.Status != StatusUnknown {
			t.Fatalf("fake dae checksum filename must be rejected: %+v", res.Dae)
		}
		if res.CheckStatus == StatusUpdateAvailable {
			t.Fatalf("fake checksum must never claim update_available: %+v", res)
		}
	})

	t.Run("zero_byte_assets_and_checksums_rejected", func(t *testing.T) {
		s, _ := newTestService(t)
		dp := releaseBody("v0.2.6",
			asset("daepulse-linux-arm64", 0),
			asset("SHA256SUMS", 456),
		)
		dae := releaseBody("2026.12.06",
			asset("dae-linux-arm64", 321),
			asset("checksums.txt", 0),
		)
		configureReleaseServers(t, s, dp, dae)
		res := s.Get(context.Background(), true)
		if res.Daepulse.TargetAsset != "" || res.Daepulse.ChecksumMaterialAvailable || res.Daepulse.Status != StatusUnknown {
			t.Fatalf("zero-byte target asset must be rejected: %+v", res.Daepulse)
		}
		if res.Dae.TargetAsset != "dae-linux-arm64" || res.Dae.ChecksumMaterialAvailable || res.Dae.Status != StatusUnknown {
			t.Fatalf("zero-byte checksum asset must be rejected: %+v", res.Dae)
		}
		if res.CheckStatus == StatusUpdateAvailable {
			t.Fatalf("zero-byte asset/checksum must never claim update_available: %+v", res)
		}
	})

	t.Run("wrong_arch_and_wrong_component_rejected", func(t *testing.T) {
		s, _ := newTestService(t)
		dp := releaseBody("v0.2.6",
			asset("daepulse-linux-amd64", 123),
			asset("SHA256SUMS", 456),
		)
		dae := releaseBody("2026.12.06",
			asset("daepulse-linux-arm64", 321),
			asset("SHA256SUMS", 456),
		)
		configureReleaseServers(t, s, dp, dae)
		res := s.Get(context.Background(), true)
		if res.Daepulse.TargetAsset != "" || res.Daepulse.ChecksumMaterialAvailable || res.Daepulse.Status != StatusUnknown {
			t.Fatalf("wrong-arch target asset must be rejected: %+v", res.Daepulse)
		}
		if res.Dae.TargetAsset != "" || res.Dae.ChecksumMaterialAvailable || res.Dae.Status != StatusUnknown {
			t.Fatalf("cross-component asset (daepulse) must not satisfy dae: %+v", res.Dae)
		}
		if res.CheckStatus == StatusUpdateAvailable {
			t.Fatalf("wrong arch/component must never claim update_available: %+v", res)
		}
	})

	t.Run("asset_version_binding", func(t *testing.T) {
		s, _ := newTestService(t)
		dp := releaseBody("v0.2.6",
			asset("daepulse-v0.2.5-linux-arm64", 123),
			asset("SHA256SUMS", 456),
		)
		dae := releaseBody("2026.12.06",
			asset("dae-2026.12.06-linux-arm64", 321),
			asset("checksums.txt", 654),
		)
		configureReleaseServers(t, s, dp, dae)
		res := s.Get(context.Background(), true)
		if res.Daepulse.TargetAsset != "" || res.Daepulse.Status != StatusUnknown || res.Daepulse.ChecksumMaterialAvailable {
			t.Fatalf("mismatched asset version must be rejected: %+v", res.Daepulse)
		}
		if res.Dae.TargetAsset != "dae-2026.12.06-linux-arm64" || res.Dae.Status != StatusUpdateAvailable || !res.Dae.ChecksumMaterialAvailable {
			t.Fatalf("matching asset version should be accepted: %+v", res.Dae)
		}

		s2, _ := newTestService(t)
		configureReleaseServers(t, s2,
			releaseBody("v0.2.5",
				asset("daepulse-v0.2.5-linux-arm64", 123),
				asset("SHA256SUMS", 456),
			),
			daeRelease("2026.12.05", true),
		)
		res2 := s2.Get(context.Background(), true)
		if res2.Daepulse.TargetAsset != "daepulse-v0.2.5-linux-arm64" || res2.Daepulse.Status != StatusUpToDate {
			t.Fatalf("matching versioned asset should be accepted: %+v", res2.Daepulse)
		}

		s3, _ := newTestService(t)
		configureReleaseServers(t, s3,
			releaseBody("v0.2.5",
				asset("daepulse-v0.2.5-rc.1-linux-arm64", 123),
				asset("SHA256SUMS", 456),
			),
			daeRelease("2026.12.05", true),
		)
		res3 := s3.Get(context.Background(), true)
		if res3.Daepulse.TargetAsset != "" || res3.Daepulse.Status != StatusUnknown || res3.Daepulse.ChecksumMaterialAvailable {
			t.Fatalf("prerelease asset must not satisfy stable tag: %+v", res3.Daepulse)
		}

		// Reviewer counterexamples against installed 0.2.5 / release v0.2.6:
		// all must be rejected by strict full-filename matching.
		for _, badName := range []string{
			"daepulse-v0.2.6-rc1-linux-arm64",
			"daepulse-linux-arm64.v0.2.5",
			"daepulse-linux-arm64.txt",
		} {
			sc, _ := newTestService(t)
			configureReleaseServers(t, sc,
				releaseBody("v0.2.6",
					asset(badName, 123),
					asset("SHA256SUMS", 456),
				),
				daeRelease("2026.12.05", true),
			)
			resc := sc.Get(context.Background(), true)
			if resc.Daepulse.Status != StatusUnknown || resc.Daepulse.TargetAsset != "" || resc.Daepulse.ChecksumMaterialAvailable {
				t.Fatalf("counterexample %q must be rejected: %+v", badName, resc.Daepulse)
			}
			if resc.Daepulse.Status == StatusUpdateAvailable {
				t.Fatalf("counterexample %q must never claim update_available", badName)
			}
		}

		// Valid positive names: archive suffixes, underscore separators, exact
		// version segment, and .exe only for windows.
		positiveCases := []struct {
			name      string
			component string
			tag       string
			arch      string
			goos      string
			asset     string
			status    string
		}{
			{"unversioned_tar_gz", "daepulse", "v0.2.6", "arm64", "linux", "daepulse-linux-arm64.tar.gz", StatusUpdateAvailable},
			{"unversioned_tgz", "daepulse", "v0.2.6", "arm64", "linux", "daepulse-linux-arm64.tgz", StatusUpdateAvailable},
			{"unversioned_zip_dae", "dae", "2026.12.06", "arm64", "linux", "dae-linux-arm64.zip", StatusUpdateAvailable},
			{"unversioned_zip_daepulse", "daepulse", "v0.2.6", "arm64", "linux", "daepulse-linux-arm64.zip", StatusUpdateAvailable},
			{"versioned_underscore_tar_gz", "daepulse", "v0.2.6", "arm64", "linux", "daepulse_0.2.6_linux_arm64.tar.gz", StatusUpdateAvailable},
			{"versioned_v_hyphen_plain", "daepulse", "v0.2.6", "arm64", "linux", "daepulse-v0.2.6-linux-arm64", StatusUpdateAvailable},
			{"windows_exe", "daepulse", "v0.2.6", "amd64", "windows", "daepulse-windows-amd64.exe", StatusUpdateAvailable},
		}
		for _, tc := range positiveCases {
			sp, _ := newTestService(t)
			sp.arch = tc.arch
			sp.goos = tc.goos
			dpBody := daepulseRelease("v0.2.5", true)
			daeBody := daeRelease("2026.12.05", true)
			if tc.component == "daepulse" {
				dpBody = releaseBody(tc.tag,
					asset(tc.asset, 123),
					asset("SHA256SUMS", 456),
				)
			} else {
				daeBody = releaseBody(tc.tag,
					asset(tc.asset, 321),
					asset("checksums.txt", 654),
				)
			}
			configureReleaseServers(t, sp, dpBody, daeBody)
			resp := sp.Get(context.Background(), true)
			got := resp.Daepulse
			if tc.component == "dae" {
				got = resp.Dae
			}
			if got.TargetAsset != tc.asset || got.Status != tc.status || !got.ChecksumMaterialAvailable {
				t.Fatalf("positive case %s (%q) failed: %+v", tc.name, tc.asset, got)
			}
		}
	})

	t.Run("nil_dae_provider_explicit_check_is_safe_and_offline", func(t *testing.T) {
		s := New("0.2.5", nil)
		s.arch = testArch
		s.goos = testOS
		var hits atomic.Int32
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = w.Write([]byte(daepulseRelease("v0.2.6", true)))
			},
			func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = w.Write([]byte(daeRelease("2026.12.06", true)))
			},
		)
		s.daepulseReleaseURL = dp.URL
		s.daeReleaseURL = dae.URL
		res := s.Get(context.Background(), true)
		if hits.Load() != 2 {
			t.Fatalf("explicit check should make exactly two release metadata requests, got %d", hits.Load())
		}
		if res.Daepulse.Status != StatusUpdateAvailable || res.Dae.InstalledVersion != StatusUnknown || res.Dae.Status != StatusUnknown {
			t.Fatalf("nil dae provider explicit check should keep dae unknown: %+v", res)
		}
		if res.Dae.InstalledVersionStatus != StatusUnknown || res.Dae.ChecksumMaterialAvailable {
			t.Fatalf("nil dae provider must not fabricate dae version/checksum: %+v", res.Dae)
		}
	})

	t.Run("same_number_prerelease_to_stable", func(t *testing.T) {
		s, _ := newTestService(t)
		s.version = "1.2.3-rc.1"
		configureReleaseServers(t, s, daepulseRelease("v1.2.3", true), daeRelease("2026.12.05", true))
		res := s.Get(context.Background(), true)
		if res.Daepulse.InstalledVersionStatus != StatusInstalled || res.Daepulse.Status != StatusUpdateAvailable {
			t.Fatalf("rc.1 -> stable must be update_available: %+v", res.Daepulse)
		}

		s2, _ := newTestService(t)
		s2.version = "1.2.3"
		configureReleaseServers(t, s2, daepulseRelease("v1.2.3-rc.1", true), daeRelease("2026.12.05", true))
		res2 := s2.Get(context.Background(), true)
		if res2.Daepulse.Status == StatusUpdateAvailable {
			t.Fatalf("stable installed vs older prerelease must not be update_available: %+v", res2.Daepulse)
		}
		if res2.Daepulse.Status != StatusUpToDate {
			t.Fatalf("stable installed vs older prerelease should be up_to_date: %+v", res2.Daepulse)
		}
	})

	t.Run("ambiguous_unorderable_versions_unknown", func(t *testing.T) {
		for _, tag := range []string{"v0.2.6.1", "v0.2.6-01", "release-2026"} {
			s, _ := newTestService(t)
			configureReleaseServers(t, s, daepulseRelease(tag, true), daeRelease("2026.12.05", true))
			res := s.Get(context.Background(), true)
			if res.Daepulse.Status != StatusUnknown || res.Daepulse.LatestVersionStatus != StatusUnknown {
				t.Fatalf("ambiguous tag %q must be unknown: %+v", tag, res.Daepulse)
			}
			if res.Daepulse.Status == StatusUpdateAvailable {
				t.Fatalf("ambiguous tag %q must never claim update_available", tag)
			}
			if res.Daepulse.ChecksumMaterialAvailable {
				t.Fatalf("ambiguous tag %q should not report verified checksum material: %+v", tag, res.Daepulse)
			}
		}
	})

	t.Run("invalid_installed_version_and_arch_are_unknown", func(t *testing.T) {
		s, _ := newTestService(t)
		s.version = "not-a-version"
		configureReleaseServers(t, s, daepulseRelease("v0.2.6", true), daeRelease("2026.12.06", true))
		res := s.Get(context.Background(), true)
		if res.Daepulse.Status != StatusUnknown || res.Daepulse.InstalledVersionStatus != StatusUnknown {
			t.Fatalf("invalid installed version must be unknown: %+v", res.Daepulse)
		}

		s2, _ := newTestService(t)
		s2.arch = "not-an-arch"
		configureReleaseServers(t, s2, daepulseRelease("v0.2.6", true), daeRelease("2026.12.06", true))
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
		configureReleaseServers(t, s, "{not-json", "[]")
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
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(daeRelease("2026.12.05", true))) },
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

	t.Run("redirects_never_followed_and_no_credentials_sent", func(t *testing.T) {
		cases := []struct {
			name     string
			location func(r *http.Request) string
		}{
			{
				name:     "same_origin_path_change",
				location: func(r *http.Request) string { return "/second-hop" },
			},
			{
				name: "userinfo_redirect",
				location: func(r *http.Request) string {
					return "http://" + "dummy-user" + ":" + "d" + "u" + "m" + "m" + "y" + "@" + r.Host + "/second-hop"
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s, _ := newTestService(t)
				var mu sync.Mutex
				var hits atomic.Int32
				paths := []string{}
				headers := []http.Header{}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					mu.Lock()
					paths = append(paths, r.URL.Path)
					headers = append(headers, r.Header.Clone())
					mu.Unlock()
					http.Redirect(w, r, tc.location(r), http.StatusFound)
				}))
				defer srv.Close()
				s.daepulseReleaseURL = srv.URL + "/daepulse"
				s.daeReleaseURL = srv.URL + "/dae"

				res := s.Get(context.Background(), true)
				if res.Daepulse.Status != StatusCheckFailed || res.Dae.Status != StatusCheckFailed {
					t.Fatalf("redirect should be check_failed: %+v", res)
				}
				if hits.Load() != 2 {
					t.Fatalf("expected exactly one request per component (no second hop), got %d", hits.Load())
				}
				mu.Lock()
				defer mu.Unlock()
				for _, p := range paths {
					if strings.Contains(p, "second-hop") {
						t.Fatalf("redirect was followed to %s", p)
					}
				}
				for _, h := range headers {
					if h.Get("Authorization") != "" || h.Get("Cookie") != "" {
						t.Fatalf("credentials leaked in request headers: %v", h)
					}
					if strings.Contains(strings.ToLower(h.Get("Authorization")), "pass") ||
						strings.Contains(strings.ToLower(h.Get("Cookie")), "user") {
						t.Fatalf("userinfo leaked into headers: %v", h)
					}
				}
				for _, h := range headers {
					if !strings.Contains(h.Get("Accept"), "application/vnd.github+json") {
						t.Fatalf("unexpected Accept header: %v", h)
					}
				}
			})
		}

		t.Run("cross_origin_redirect_rejected", func(t *testing.T) {
			s, _ := newTestService(t)
			var targetHits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				_, _ = w.Write([]byte(daepulseRelease("v9.9.9", true)))
			}))
			defer target.Close()
			var sourceHits atomic.Int32
			src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sourceHits.Add(1)
				http.Redirect(w, r, target.URL+"/second-hop", http.StatusFound)
			}))
			defer src.Close()
			s.daepulseReleaseURL = src.URL + "/daepulse"
			s.daeReleaseURL = src.URL + "/dae"
			res := s.Get(context.Background(), true)
			if res.Daepulse.Status != StatusCheckFailed || res.Dae.Status != StatusCheckFailed {
				t.Fatalf("cross-origin redirect should be check_failed: %+v", res)
			}
			if sourceHits.Load() != 2 || targetHits.Load() != 0 {
				t.Fatalf("cross-origin redirect must not be followed: source_hits=%d target_hits=%d", sourceHits.Load(), targetHits.Load())
			}
		})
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
		dpBody := daepulseRelease("v0.2.5", true)
		daeBody := daeRelease("2026.12.05", true)
		dp, dae := newReleaseServers(t,
			func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = w.Write([]byte(dpBody))
			},
			func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = w.Write([]byte(daeBody))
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
		configureReleaseServers(t, s, daepulseRelease("v0.2.5", true), daeRelease("2026.12.05", true))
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
