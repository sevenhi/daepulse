package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/sevenhi/daepulse/internal/systemupdates"
)

type systemUpdatesProvider interface {
	Get(ctx context.Context, check bool) systemupdates.Updates
}

// handleSystemUpdates exposes read-only local diagnostics by default. An
// explicit check=1/true query only performs metadata GETs against the two
// hardcoded official release endpoints. No request parameter selects paths,
// URLs, commands, downloads, installs, or service actions.
func (s *Server) handleSystemUpdates(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"detail": "system updates unavailable"})
		return
	}
	raw := strings.TrimSpace(r.URL.Query().Get("check"))
	check := raw == "1" || strings.EqualFold(raw, "true")
	writeJSON(w, http.StatusOK, s.updates.Get(r.Context(), check))
}
