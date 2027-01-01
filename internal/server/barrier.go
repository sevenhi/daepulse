package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

func digestHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func itoa(n int) string         { return strconv.Itoa(n) }

// RestrictedHandler is the minimal HTTP handler used when the startup read-only
// vault barrier is active (verifying/rollback_verifying/non-open phase or probe
// error). It never touches state.Store, never starts background writers, and
// only serves loopback GET/HEAD /api/health plus embedded web static assets
// whose SHA-256 matches expectedAssets (when expectedAssets is non-empty).
// Everything else returns 403 or 503.
type RestrictedHandler struct {
	// Assets is the embedded web FS (e.g. web.DistFS()).
	Assets fs.FS
	// ExpectedAssets maps URL paths (e.g. "/icon.svg", "/" or asset names) to
	// expected hex sha256 digests from a signed manifest, or nil to allow embedded
	// static files by extension only. In restricted mode only non-HTML embedded
	// static assets are served unless explicitly whitelisted by digest.
	ExpectedAssets map[string]string
	// Reason is reported on /api/health for operator diagnostics.
	Reason string

	mu     sync.Mutex
	served map[string]bool
}

func NewRestrictedHandler(assets fs.FS, expected map[string]string, reason string) *RestrictedHandler {
	return &RestrictedHandler{Assets: assets, ExpectedAssets: expected, Reason: reason, served: map[string]bool{}}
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
	if !isLoopbackRemote(r.RemoteAddr) {
		upgradeError(w, http.StatusForbidden, "ERR_BARRIER_FORBIDDEN")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		upgradeError(w, http.StatusMethodNotAllowed, "ERR_BARRIER_METHOD")
		return
	}
	if r.URL.Path == "/api/health" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restricted": true, "reason": h.Reason})
		return
	}
	// Serve only embedded static web assets (never SPA fallback index or /api/*).
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(r.URL.Path, "..") {
		upgradeError(w, http.StatusForbidden, "ERR_BARRIER_PATH")
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean == "" || clean == "." || strings.HasSuffix(clean, ".html") {
		upgradeError(w, http.StatusForbidden, "ERR_BARRIER_PATH")
		return
	}
	if h.Assets == nil {
		upgradeError(w, http.StatusServiceUnavailable, "ERR_BARRIER_UNAVAILABLE")
		return
	}
	info, err := fs.Stat(h.Assets, clean)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		upgradeError(w, http.StatusNotFound, "ERR_BARRIER_NOT_FOUND")
		return
	}
	b, err := fs.ReadFile(h.Assets, clean)
	if err != nil {
		upgradeError(w, http.StatusServiceUnavailable, "ERR_BARRIER_READ")
		return
	}
	if h.ExpectedAssets != nil {
		want, ok := h.ExpectedAssets["/"+clean]
		if !ok || want != digestHex(b) {
			upgradeError(w, http.StatusForbidden, "ERR_BARRIER_ASSET_DIGEST")
			return
		}
	}
	if ct := mime.TypeByExtension(path.Ext(clean)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.Header().Set("Content-Length", itoa(len(b)))
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = w.Write(b)
	} else {
		w.WriteHeader(http.StatusOK)
	}
}
