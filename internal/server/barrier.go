package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"sync"
)

var restrictedLocalAssetRE = regexp.MustCompile(`^/assets/[A-Za-z0-9_-]+\.(js|css)$`)

// restrictedMIME matches protocol/web.go CheckWebFiles exact media types.
func digestHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func restrictedMIME(urlPath string) string {
	switch {
	case urlPath == "/":
		return "text/html; charset=utf-8"
	case urlPath == "/icon.svg":
		return "image/svg+xml"
	case urlPath == "/manifest.webmanifest":
		return "application/manifest+json"
	case restrictedLocalAssetRE.MatchString(urlPath):
		if regexp.MustCompile(`\.css$`).MatchString(urlPath) {
			return "text/css; charset=utf-8"
		}
		return "text/javascript; charset=utf-8"
	}
	return ""
}

func isAllowedRestrictedWebPath(urlPath string) bool {
	return urlPath == "/" || urlPath == "/icon.svg" || urlPath == "/manifest.webmanifest" || restrictedLocalAssetRE.MatchString(urlPath)
}

// RestrictedHandler is the minimal fail-closed HTTP handler used when the
// startup vault barrier does not allow normal state.Open/server.New startup.
// Access policy mirrors protocol_linux.go access()/route():
//   - Only verified local loopback RemoteAddr may be served; everything else 403.
//   - Only GET/HEAD; other methods get 405 (or 423 for business paths).
//   - GET/HEAD /api/health returns 200 JSON including the real binary "version"
//     ONLY when signed ExpectedAssets identity is present; otherwise 503.
//   - Signed web assets (including root "/" and strict MIME) are served ONLY
//     when every byte matches ExpectedAssets digests; without ExpectedAssets
//     nothing unsigned is ever served (423).
//   - Protected business /api/* and unknown routes return 401 Unauthorized
//     (matching protocol route() and recovery healthy() self-check contract).
type RestrictedHandler struct {
	Assets         fs.FS
	ExpectedAssets map[string]string // signed web_assets map (url path -> sha256 hex)
	Reason         string
	ExpectedExeSHA string // if non-empty, running /proc/self/exe sha256 must match
	ExeSHA         string // computed sha256 of real /proc/self/exe at construction
	ExeVerified    bool
	Version        string

	mu sync.Mutex
}

// NewRestrictedHandler builds a restricted handler. Version defaults to the
// binary's Version constant. Self-exe identity is hashed from /proc/self/exe.
func NewRestrictedHandler(assets fs.FS, expected map[string]string, reason string) *RestrictedHandler {
	exeSHA, exeOK := selfExeDigest()
	h := &RestrictedHandler{
		Assets: assets, ExpectedAssets: expected, Reason: reason,
		ExeSHA: exeSHA, ExeVerified: exeOK && exeSHA != "",
		Version: Version,
	}
	if h.ExpectedExeSHA != "" && h.ExeSHA != h.ExpectedExeSHA {
		h.ExeVerified = false
	}
	return h
}

const maxExeDigestBytes int64 = 64 << 20

func selfExeDigest() (string, bool) {
	// Open /proc/self/exe (kernel-resolved real executable inode, not argv[0]).
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	return exeDigestFromReader(f, fi.Size())
}

// exeDigestFromReader streams at most maxBytes (64MiB) into SHA-256 and refuses
// empty or oversized inputs (consistent with binaryLimit in upgrade probes).
func exeDigestFromReader(f io.Reader, reportedSize int64) (string, bool) {
	if reportedSize > maxExeDigestBytes {
		return "", false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxExeDigestBytes+1))
	if err != nil || n == 0 || n > maxExeDigestBytes || (reportedSize > 0 && n != reportedSize) {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (h *RestrictedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Protocol access policy: local loopback check first.
	if !isLoopbackRemote(r.RemoteAddr) {
		upgradeError(w, http.StatusForbidden, "ERR_BARRIER_FORBIDDEN")
		return
	}
	p := r.URL.Path
	// Self identity must be verified before serving signed content.
	if h.ExpectedExeSHA != "" && (!h.ExeVerified || h.ExeSHA != h.ExpectedExeSHA) {
		upgradeError(w, http.StatusLocked, "ERR_BARRIER_IDENTITY")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		if p == "/api/health" || isAllowedRestrictedWebPath(p) {
			upgradeError(w, http.StatusMethodNotAllowed, "ERR_BARRIER_METHOD")
			return
		}
		upgradeError(w, http.StatusUnauthorized, "ERR_BARRIER_AUTH_REQUIRED")
		return
	}
	if p == "/api/health" {
		if len(h.ExpectedAssets) == 0 {
			upgradeError(w, http.StatusServiceUnavailable, "ERR_BARRIER_UNVERIFIED")
			return
		}
		v := h.Version
		if v == "" {
			v = Version
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "restricted": true, "version": v, "reason": h.Reason,
		})
		return
	}
	if !isAllowedRestrictedWebPath(p) {
		upgradeError(w, http.StatusUnauthorized, "ERR_BARRIER_AUTH_REQUIRED")
		return
	}
	if h.Assets == nil || len(h.ExpectedAssets) == 0 {
		upgradeError(w, http.StatusLocked, "ERR_BARRIER_UNSIGNED_PAGE")
		return
	}
	name := "index.html"
	if p != "/" {
		name = p[1:]
	}
	b, err := fs.ReadFile(h.Assets, name)
	if err != nil || len(b) == 0 {
		upgradeError(w, http.StatusNotFound, "ERR_BARRIER_NOT_FOUND")
		return
	}
	want, ok := h.ExpectedAssets[p]
	if !ok || want != digestHex(b) {
		upgradeError(w, http.StatusLocked, "ERR_BARRIER_ASSET_DIGEST")
		return
	}
	w.Header().Set("Content-Type", restrictedMIME(p))
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = w.Write(b)
	} else {
		w.WriteHeader(http.StatusOK)
	}
}
