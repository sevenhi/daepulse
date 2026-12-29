package systemupdates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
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
	maxBackupItemsReturned    = 50
	releaseMetadataUserAgent  = "daepulse-system-updates-readonly/1"
	releaseMetadataAccept     = "application/vnd.github+json"
	daeVersionLookupTimeout   = 2 * time.Second
)

var assetBaseVersionRe = regexp.MustCompile(`(?i)(?:^|[-_])v?([0-9]+\.[0-9]+\.[0-9]+)`)

type BinaryStatus struct {
	Path       string `json:"path"`
	Exists     bool   `json:"exists"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at,omitempty"`
}

// BackupItem intentionally omits raw filenames. Only normalized metadata
// (size and file mtime) is exposed so backup name suffixes cannot leak.
type BackupItem struct {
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
	TargetAsset               string        `json:"target_asset,omitempty"`
	ChecksumAsset             string        `json:"checksum_asset,omitempty"`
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
		// Never follow any redirect: even same-origin path changes or
		// userinfo redirects can become an unintended second hop.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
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

// resolveDaeVersion uses only an in-process value/provider supplied by the
// caller. Production wiring passes nil (no HTTP /version call), yielding
// "unknown"; tests may inject known local values.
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
		if _, ok := parseSemver(installed); ok {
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
	component.TargetAsset = ""
	component.ChecksumAsset = ""
	component.ChecksumMaterialAvailable = false

	release, err := s.fetchRelease(ctx, endpoint)
	if err != nil {
		component.LatestVersion = ""
		component.LatestVersionStatus = StatusCheckFailed
		component.Status = StatusCheckFailed
		return
	}

	latestRaw := strings.TrimSpace(release.TagName)
	component.LatestVersion = latestRaw
	latestVer, latestOK := parseSemver(latestRaw)
	installedVer, installedOK := parseSemver(component.InstalledVersion)
	osName := strings.ToLower(strings.TrimSpace(s.goos))
	if latestRaw == "" || !latestOK || component.InstalledVersionStatus != StatusInstalled || !installedOK ||
		!validArch(s.arch) || osName == "" {
		component.LatestVersionStatus = StatusUnknown
		component.Status = StatusUnknown
		return
	}

	component.LatestVersionStatus = StatusLatest
	target, hasTarget := findTargetAsset(release.Assets, component.Name, osName, strings.ToLower(strings.TrimSpace(s.arch)), latestRaw, latestVer)
	if !hasTarget {
		component.Status = StatusUnknown
		return
	}
	component.TargetAsset = target.Name
	checksumName, hasChecksum := findChecksumAsset(release.Assets, target.Name)
	if !hasChecksum {
		component.Status = StatusUnknown
		return
	}
	component.ChecksumAsset = checksumName
	component.ChecksumMaterialAvailable = true

	switch compareSemver(latestVer, installedVer) {
	case 1:
		component.Status = StatusUpdateAvailable
	default:
		component.Status = StatusUpToDate
	}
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

func findTargetAsset(assets []releaseAsset, componentName, osName, arch, tag string, tagVer semver) (releaseAsset, bool) {
	componentToken := strings.ToLower(strings.TrimSpace(componentName))
	if componentToken == "" || osName == "" || arch == "" {
		return releaseAsset{}, false
	}
	candidates := make([]releaseAsset, 0, 2)
	for _, asset := range assets {
		if asset.Size <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(asset.Name))
		if name == "" || isChecksumAssetName(name) || isSignatureAssetName(name) {
			continue
		}
		tokens := splitAssetTokens(name)
		if !containsToken(tokens, componentToken) || !containsToken(tokens, osName) || !containsToken(tokens, arch) {
			continue
		}
		if !assetVersionCompatible(name, tag, tagVer) {
			continue
		}
		candidates = append(candidates, asset)
	}
	if len(candidates) == 0 {
		return releaseAsset{}, false
	}
	sort.Slice(candidates, func(i, j int) bool {
		li, lj := strings.ToLower(candidates[i].Name), strings.ToLower(candidates[j].Name)
		if len(li) != len(lj) {
			return len(li) < len(lj)
		}
		return li < lj
	})
	return candidates[0], true
}

func splitAssetTokens(name string) []string {
	return strings.FieldsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

func containsToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}

func assetVersionCompatible(nameLower, tag string, tagVer semver) bool {
	matches := assetBaseVersionRe.FindAllStringSubmatchIndex(nameLower, -1)
	tokens := make([]string, 0, len(matches))
	for _, match := range matches {
		start, end := match[2], match[3]
		if end < len(nameLower) {
			next := nameLower[end]
			if !(next == '-' || next == '_' || next == '.') {
				continue
			}
		}
		if !tagVer.hasPre && end < len(nameLower) && nameLower[end] == '-' {
			seg := nameLower[end+1:]
			if cut := strings.IndexAny(seg, "-_."); cut >= 0 {
				seg = seg[:cut]
			}
			if isPrereleaseLabel(seg) {
				return false
			}
		}
		tokens = append(tokens, nameLower[start:end])
	}
	if len(tokens) == 0 {
		return true // release naming omits version; component+OS+arch still bound
	}
	for _, token := range tokens {
		v, ok := parseSemver(token)
		if !ok || v.major != tagVer.major || v.minor != tagVer.minor || v.patch != tagVer.patch {
			return false
		}
	}
	if tagVer.hasPre {
		// If the asset names a version and the release is a prerelease, require
		// the full prerelease tag spelling so a stable asset is not accepted.
		full := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(tag), "v"), "V"))
		if !containsBoundarySubstring(nameLower, full) {
			return false
		}
	}
	return true
}

func containsBoundarySubstring(haystack, needle string) bool {
	if needle == "" {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], needle)
		if idx < 0 {
			return false
		}
		idx += offset
		beforeOK := idx == 0 || isAssetSeparator(haystack[idx-1])
		afterIdx := idx + len(needle)
		afterOK := afterIdx == len(haystack) || isAssetSeparator(haystack[afterIdx])
		if beforeOK && afterOK {
			return true
		}
		offset = idx + 1
	}
}

func isAssetSeparator(b byte) bool {
	return b == '-' || b == '_' || b == '.'
}

func isPrereleaseLabel(seg string) bool {
	if seg == "" {
		return false
	}
	if seg[0] >= '0' && seg[0] <= '9' {
		return true
	}
	switch seg {
	case "alpha", "beta", "rc", "pre", "preview", "dev", "nightly", "canary", "test":
		return true
	default:
		return false
	}
}

func findChecksumAsset(assets []releaseAsset, targetName string) (string, bool) {
	targetLower := strings.ToLower(strings.TrimSpace(targetName))
	if targetLower == "" {
		return "", false
	}
	exact := []string{targetLower + ".sha256", targetLower + ".sha256sum"}
	for _, asset := range assets {
		if asset.Size <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(asset.Name))
		for _, want := range exact {
			if name == want {
				return asset.Name, true
			}
		}
	}
	for _, asset := range assets {
		if asset.Size <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(asset.Name))
		if isChecksumManifestName(name) {
			return asset.Name, true
		}
	}
	return "", false
}

func isChecksumManifestName(lowerName string) bool {
	switch lowerName {
	case "checksums.txt", "checksum.txt", "checksums", "checksums.sha256",
		"sha256sums", "sha256sums.txt", "sha256sums.sha256", "sha256sum.txt", "sha256sum":
		return true
	default:
		return false
	}
}

func isChecksumAssetName(lowerName string) bool {
	if isChecksumManifestName(lowerName) {
		return true
	}
	return strings.HasSuffix(lowerName, ".sha256") || strings.HasSuffix(lowerName, ".sha256sum")
}

func isSignatureAssetName(lowerName string) bool {
	return strings.HasSuffix(lowerName, ".sig") || strings.HasSuffix(lowerName, ".asc")
}

type semver struct {
	major  int
	minor  int
	patch  int
	pre    []string
	hasPre bool
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return semver{}, false
	}
	if s[0] == 'v' || s[0] == 'V' {
		s = s[1:]
	}
	if s == "" {
		return semver{}, false
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		build := s[i+1:]
		if build == "" || !validSemverIdentifiers(build, false) {
			return semver{}, false
		}
		s = s[:i]
	}
	v := semver{}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		preStr := s[i+1:]
		if preStr == "" {
			return semver{}, false
		}
		for _, ident := range strings.Split(preStr, ".") {
			if !validPrereleaseIdentifier(ident) {
				return semver{}, false
			}
			v.pre = append(v.pre, ident)
		}
		v.hasPre = true
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	nums := [3]int{}
	for i, part := range parts {
		if part == "" {
			return semver{}, false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return semver{}, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return semver{}, false
		}
		nums[i] = n
	}
	v.major, v.minor, v.patch = nums[0], nums[1], nums[2]
	return v, true
}

func validPrereleaseIdentifier(ident string) bool {
	if ident == "" || !validSemverIdentifiers(ident, false) {
		return false
	}
	numeric := true
	for _, r := range ident {
		if r < '0' || r > '9' {
			numeric = false
			break
		}
	}
	if numeric && len(ident) > 1 && ident[0] == '0' {
		return false // semver numeric prerelease identifiers must not have leading zeros
	}
	return true
}

func validSemverIdentifiers(s string, allowDot bool) bool {
	if s == "" {
		return false
	}
	for _, ident := range strings.Split(s, ".") {
		if ident == "" {
			return false
		}
		for _, r := range ident {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
				continue
			}
			return false
		}
	}
	_ = allowDot
	return true
}

func compareSemver(a, b semver) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	if !a.hasPre && !b.hasPre {
		return 0
	}
	if !a.hasPre {
		return 1 // stable > prerelease
	}
	if !b.hasPre {
		return -1
	}
	n := len(a.pre)
	if len(b.pre) < n {
		n = len(b.pre)
	}
	for i := 0; i < n; i++ {
		ai, bi := a.pre[i], b.pre[i]
		if ai == bi {
			continue
		}
		an, aNumeric := parseNumericIdentifier(ai)
		bn, bNumeric := parseNumericIdentifier(bi)
		switch {
		case aNumeric && bNumeric:
			if an < bn {
				return -1
			}
			return 1
		case aNumeric && !bNumeric:
			return -1
		case !aNumeric && bNumeric:
			return 1
		default:
			if ai < bi {
				return -1
			}
			return 1
		}
	}
	if len(a.pre) < len(b.pre) {
		return -1
	}
	if len(a.pre) > len(b.pre) {
		return 1
	}
	return 0
}

func parseNumericIdentifier(s string) (int, bool) {
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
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
		// Never emit the raw filename; only normalized metadata.
		items = append(items, BackupItem{
			SizeBytes:  info.Size(),
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	summary.Count = len(items)
	sort.Slice(items, func(i, j int) bool {
		if items[i].ModifiedAt != items[j].ModifiedAt {
			return items[i].ModifiedAt > items[j].ModifiedAt
		}
		if items[i].SizeBytes != items[j].SizeBytes {
			return items[i].SizeBytes > items[j].SizeBytes
		}
		return false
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
