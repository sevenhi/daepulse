package systemupdates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Status values are deliberately a closed, structured set for the read-only
// diagnostics API. Slice 1 never downloads, installs, rolls back, or restarts.
const (
	StatusInstalled       = "installed"
	StatusLatest          = "latest"
	StatusUnknown         = "unknown"
	StatusCheckFailed     = "check_failed"
	StatusUpToDate        = "up_to_date"
	StatusUpdateAvailable = "update_available"
	StatusNotChecked      = "not_checked"
)

const (
	defaultDaepulseBinary     = "/usr/bin/daepulse"
	defaultDaeBinary          = "/usr/bin/dae"
	defaultDaepulseBackupDir  = "/etc/daepulse/backups/daepulse"
	defaultDaeBackupDir       = "/etc/daepulse/backups/dae"
	defaultDaepulseBackupPref = "daepulse-"
	defaultDaeBackupPref      = "dae-"
	daepulseReleaseEndpoint   = "https://api.github.com/repos/sevenhi/daepulse/releases/latest"
	daeReleaseEndpoint        = "https://api.github.com/repos/daeuniverse/dae/releases/latest"
	defaultCheckTimeout       = 8 * time.Second
	defaultCheckCooldown      = 30 * time.Second
	maxReleaseMetadataBytes   = 1 << 20
	maxRedirects              = 3
	maxBackupItemsReturned    = 50
	releaseMetadataUserAgent  = "daepulse-system-updates-readonly/1"
	releaseMetadataAccept     = "application/vnd.github+json"
	daeVersionLookupTimeout   = 2 * time.Second
)

type BinaryStatus struct {
	Path       string `json:"path"`
	Exists     bool   `json:"exists"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at,omitempty"`
}

type BackupItem struct {
	Name       string `json:"name"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at,omitempty"`
}

type BackupSummary struct {
	Directory string       `json:"directory"`
	Prefix    string       `json:"prefix"`
	Exists    bool         `json:"exists"`
	Count     int          `json:"count"`
	LatestAt  string       `json:"latest_at,omitempty"`
	Items     []BackupItem `json:"items"`
}

type ComponentUpdate struct {
	Name                      string        `json:"name"`
	InstalledVersion          string        `json:"installed_version"`
	InstalledVersionStatus    string        `json:"installed_version_status"`
	LatestVersion             string        `json:"latest_version"`
	LatestVersionStatus       string        `json:"latest_version_status"`
	Status                    string        `json:"status"`
	ChecksumMaterialAvailable bool          `json:"checksum_material_available"`
	Arch                      string        `json:"arch"`
	OS                        string        `json:"os"`
	Binary                    BinaryStatus  `json:"binary"`
	Backup                    BackupSummary `json:"backup"`
	DiskFreeBytes             *int64        `json:"disk_free_bytes"`
}

type Updates struct {
	LatestVersion             string          `json:"latest_version"`
	CheckStatus               string          `json:"check_status"`
	ChecksumMaterialAvailable bool            `json:"checksum_material_available"`
	RateLimited               bool            `json:"rate_limited"`
	CooldownRemainingSeconds  int             `json:"cooldown_remaining_seconds"`
	CheckedAt                 string          `json:"checked_at,omitempty"`
	Daepulse                  ComponentUpdate `json:"daepulse"`
	Dae                       ComponentUpdate `json:"dae"`
}

// Service is the fixed-path, read-only diagnostics implementation. Release
// endpoints are hardcoded to the two official GitHub repositories; no request
// parameter, environment variable, or caller can supply a target URL/path.
type Service struct {
	version              string
	daeVersionFn         func(context.Context) string
	daepulseBinary       string
	daeBinary            string
	daepulseBackupDir    string
	daeBackupDir         string
	daepulseBackupPrefix string
	daeBackupPrefix      string
	daepulseReleaseURL   string
	daeReleaseURL        string
	arch                 string
	goos                 string
	timeout              time.Duration
	cooldown             time.Duration
	client               *http.Client
	now                  func() time.Time

	mu          sync.Mutex
	lastCheckAt time.Time
	lastResult  *Updates
}

func New(version string, daeVersionFn func(context.Context) string) *Service {
	s := &Service{
		version:              strings.TrimSpace(version),
		daeVersionFn:         daeVersionFn,
		daepulseBinary:       defaultDaepulseBinary,
		daeBinary:            defaultDaeBinary,
		daepulseBackupDir:    defaultDaepulseBackupDir,
		daeBackupDir:         defaultDaeBackupDir,
		daepulseBackupPrefix: defaultDaepulseBackupPref,
		daeBackupPrefix:      defaultDaeBackupPref,
		daepulseReleaseURL:   daepulseReleaseEndpoint,
		daeReleaseURL:        daeReleaseEndpoint,
		arch:                 runtime.GOARCH,
		goos:                 runtime.GOOS,
		timeout:              defaultCheckTimeout,
		cooldown:             defaultCheckCooldown,
		now:                  time.Now,
	}
	s.client = s.newHTTPClient()
	return s
}

func (s *Service) newHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 nil, // never inherit proxy environment settings
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: s.timeout,
	}
	return &http.Client{
		Timeout:   s.timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			if len(via) == 0 {
				return nil
			}
			origin := via[0].URL
			if req.URL.Scheme != origin.Scheme || req.URL.Hostname() != origin.Hostname() || req.URL.Port() != origin.Port() {
				return errors.New("cross-host redirect blocked")
			}
			return nil
		},
	}
}

// Get returns local diagnostics only unless check is explicitly true.
// It performs no persistent writes in either mode.
func (s *Service) Get(ctx context.Context, check bool) Updates {
	now := s.now()
	if !check {
		return s.localDiagnostics(ctx)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastCheckAt.IsZero() {
		elapsed := now.Sub(s.lastCheckAt)
		if elapsed < s.cooldown {
			if s.lastResult != nil {
				out := *s.lastResult
				out.RateLimited = true
				remaining := s.cooldown - elapsed
				out.CooldownRemainingSeconds = int((remaining + time.Second - 1) / time.Second)
				return out
			}
			return s.localDiagnostics(ctx)
		}
	}

	result := s.runCheck(ctx, now)
	s.lastCheckAt = now
	s.lastResult = &result
	return result
}

func (s *Service) localDiagnostics(ctx context.Context) Updates {
	daepulse := s.localComponent("daepulse", s.version, s.daepulseBinary, s.daepulseBackupDir, s.daepulseBackupPrefix)
	daeVersion := s.resolveDaeVersion(ctx)
	dae := s.localComponent("dae", daeVersion, s.daeBinary, s.daeBackupDir, s.daeBackupPrefix)
	return Updates{
		LatestVersion:             "",
		CheckStatus:               StatusNotChecked,
		ChecksumMaterialAvailable: false,
		RateLimited:               false,
		CooldownRemainingSeconds:  0,
		Daepulse:                  daepulse,
		Dae:                       dae,
	}
}

func (s *Service) resolveDaeVersion(ctx context.Context) string {
	if s.daeVersionFn == nil {
		return StatusUnknown
	}
	lookupCtx, cancel := context.WithTimeout(ctx, daeVersionLookupTimeout)
	defer cancel()
	v := strings.TrimSpace(s.daeVersionFn(lookupCtx))
	if v == "" || strings.EqualFold(v, StatusUnknown) {
		return StatusUnknown
	}
	return v
}

func (s *Service) localComponent(name, version, binaryPath, backupDir, backupPrefix string) ComponentUpdate {
	installed := strings.TrimSpace(version)
	installedStatus := StatusUnknown
	if installed != "" && !strings.EqualFold(installed, StatusUnknown) {
		if _, ok := parseVersion(installed); ok {
			installedStatus = StatusInstalled
		}
	}
	if installedStatus != StatusInstalled {
		installed = StatusUnknown
	}
	return ComponentUpdate{
		Name:                      name,
		InstalledVersion:          installed,
		InstalledVersionStatus:    installedStatus,
		LatestVersion:             "",
		LatestVersionStatus:       StatusNotChecked,
		Status:                    StatusNotChecked,
		ChecksumMaterialAvailable: false,
		Arch:                      s.arch,
		OS:                        s.goos,
		Binary:                    binaryStatus(binaryPath),
		Backup:                    summarizeBackups(backupDir, backupPrefix),
		DiskFreeBytes:             diskFreeBytes(binaryPath, backupDir),
	}
}

func (s *Service) runCheck(ctx context.Context, now time.Time) Updates {
	daepulse := s.localComponent("daepulse", s.version, s.daepulseBinary, s.daepulseBackupDir, s.daepulseBackupPrefix)
	daeVersion := s.resolveDaeVersion(ctx)
	dae := s.localComponent("dae", daeVersion, s.daeBinary, s.daeBackupDir, s.daeBackupPrefix)

	s.checkComponent(ctx, &daepulse, s.daepulseReleaseURL)
	s.checkComponent(ctx, &dae, s.daeReleaseURL)

	result := Updates{
		LatestVersion:             daepulse.LatestVersion,
		CheckStatus:               aggregateStatus(daepulse.Status, dae.Status),
		ChecksumMaterialAvailable: daepulse.ChecksumMaterialAvailable,
		RateLimited:               false,
		CooldownRemainingSeconds:  0,
		CheckedAt:                 now.UTC().Format(time.RFC3339),
		Daepulse:                  daepulse,
		Dae:                       dae,
	}
	return result
}

func (s *Service) checkComponent(ctx context.Context, component *ComponentUpdate, endpoint string) {
	release, err := s.fetchRelease(ctx, endpoint)
	if err != nil {
		component.LatestVersion = ""
		component.LatestVersionStatus = StatusCheckFailed
		component.Status = StatusCheckFailed
		component.ChecksumMaterialAvailable = false
		return
	}

	latestRaw := strings.TrimSpace(release.TagName)
	component.LatestVersion = latestRaw
	component.ChecksumMaterialAvailable = hasChecksumAsset(release.Assets)
	if latestRaw == "" {
		component.LatestVersionStatus = StatusUnknown
		component.Status = StatusUnknown
		return
	}

	_, installedOK := parseVersion(component.InstalledVersion)
	_, latestOK := parseVersion(latestRaw)
	if component.InstalledVersionStatus != StatusInstalled || !installedOK || !latestOK || !validArch(s.arch) {
		component.LatestVersionStatus = StatusUnknown
		component.Status = StatusUnknown
		return
	}
	component.LatestVersionStatus = StatusLatest
	latestParsed, _ := parseVersion(latestRaw)
	installedParsed, _ := parseVersion(component.InstalledVersion)
	if compareParsedVersions(latestParsed, installedParsed) > 0 {
		if component.ChecksumMaterialAvailable {
			component.Status = StatusUpdateAvailable
		} else {
			// An update must never be advertised as available when checksum
			// material is absent. The UI still receives the raw latest version.
			component.Status = StatusUnknown
		}
		return
	}
	component.Status = StatusUpToDate
}

func (s *Service) fetchRelease(ctx context.Context, endpoint string) (releaseMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return releaseMetadata{}, err
	}
	// No local system information, credentials, tokens, or cookies are sent.
	req.Header.Set("Accept", releaseMetadataAccept)
	req.Header.Set("User-Agent", releaseMetadataUserAgent)

	resp, err := s.client.Do(req)
	if err != nil {
		return releaseMetadata{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return releaseMetadata{}, fmt.Errorf("release metadata HTTP status %d", resp.StatusCode)
	}
	if resp.ContentLength > maxReleaseMetadataBytes {
		return releaseMetadata{}, errors.New("release metadata response too large")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseMetadataBytes+1))
	if err != nil {
		return releaseMetadata{}, err
	}
	if len(body) > maxReleaseMetadataBytes {
		return releaseMetadata{}, errors.New("release metadata response too large")
	}
	var meta releaseMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return releaseMetadata{}, err
	}
	return meta, nil
}

type releaseMetadata struct {
	TagName string         `json:"tag_name"`
	Name    string         `json:"name"`
	Assets  []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func hasChecksumAsset(assets []releaseAsset) bool {
	for _, asset := range assets {
		name := strings.ToLower(strings.TrimSpace(asset.Name))
		if name == "" {
			continue
		}
		if strings.Contains(name, "checksum") || strings.Contains(name, "sha256") ||
			strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, ".sha256sum") ||
			strings.HasSuffix(name, "sums.txt") {
			return true
		}
	}
	return false
}

func parseVersion(raw string) ([]int, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return nil, false
	}
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

func compareParsedVersions(a, b []int) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func validArch(arch string) bool {
	switch strings.TrimSpace(strings.ToLower(arch)) {
	case "amd64", "arm64", "arm", "386", "mips", "mipsle", "mips64", "mips64le", "ppc64le", "riscv64", "s390x", "loong64":
		return true
	default:
		return false
	}
}

func aggregateStatus(a, b string) string {
	if a == StatusNotChecked && b == StatusNotChecked {
		return StatusNotChecked
	}
	if a == StatusCheckFailed || b == StatusCheckFailed {
		return StatusCheckFailed
	}
	if a == StatusUnknown || b == StatusUnknown || a == StatusNotChecked || b == StatusNotChecked {
		return StatusUnknown
	}
	if a == StatusUpdateAvailable || b == StatusUpdateAvailable {
		return StatusUpdateAvailable
	}
	if a == StatusUpToDate && b == StatusUpToDate {
		return StatusUpToDate
	}
	return StatusUnknown
}

func binaryStatus(path string) BinaryStatus {
	status := BinaryStatus{Path: path}
	info, err := os.Stat(path)
	if err != nil {
		return status
	}
	status.Exists = true
	status.SizeBytes = info.Size()
	status.ModifiedAt = info.ModTime().UTC().Format(time.RFC3339)
	return status
}

func summarizeBackups(dir, prefix string) BackupSummary {
	summary := BackupSummary{
		Directory: dir,
		Prefix:    prefix,
		Items:     []BackupItem{},
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return summary
	}
	summary.Exists = true
	items := make([]BackupItem, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if prefix != "" && !strings.HasPrefix(name, prefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil || info.IsDir() {
			continue
		}
		items = append(items, BackupItem{
			Name:       name,
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	summary.Count = len(items)
	sort.Slice(items, func(i, j int) bool {
		if items[i].ModifiedAt != items[j].ModifiedAt {
			return items[i].ModifiedAt > items[j].ModifiedAt
		}
		return items[i].Name < items[j].Name
	})
	if len(items) > 0 {
		summary.LatestAt = items[0].ModifiedAt
	}
	if len(items) > maxBackupItemsReturned {
		items = items[:maxBackupItemsReturned]
	}
	summary.Items = items
	return summary
}

func diskFreeBytes(paths ...string) *int64 {
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		var stat syscall.Statfs_t
		if err := syscall.Statfs(path, &stat); err != nil {
			continue
		}
		free := uint64(stat.Bavail) * uint64(stat.Bsize)
		v := int64(free)
		return &v
	}
	return nil
}
