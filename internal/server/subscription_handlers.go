package server

import (
	"context"
	"net/http"
	"time"

	"github.com/sevenhi/daepulse/internal/auth"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

func (s *Server) ensureSubs(w http.ResponseWriter) bool {
	if s.subs == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "订阅管理模块未初始化"})
		return false
	}
	return true
}

func (s *Server) handleSubscriptionsSummary(w http.ResponseWriter, _ *http.Request) {
	if !s.ensureSubs(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.subs.Summary())
}

func (s *Server) handleSubscriptionsPreview(w http.ResponseWriter, r *http.Request) {
	if !s.ensureSubs(w) {
		return
	}
	st := s.store.Snapshot()
	if st.SetupCompleted && !auth.IsAuthorized(r, st, s.cfg.Auth.AdminToken) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "需要管理权限"})
		return
	}
	var req subscriptions.PreviewRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	res, err := s.subs.Preview(ctx, req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSubscriptionsCreate(w http.ResponseWriter, r *http.Request) {
	if !s.ensureSubs(w) {
		return
	}
	var req subscriptions.CreateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	pub, err := s.subs.Create(ctx, req)
	if err != nil {
		s.store.RecordAudit("subscriptions.create", req.Name, "error", auth.ClientIP(r), map[string]any{
			"type":  req.Type,
			"error": err.Error(),
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("subscriptions.create", pub.ID, "ok", auth.ClientIP(r), map[string]any{
		"name":       pub.Name,
		"type":       pub.Type,
		"format":     pub.FormatDetected,
		"node_count": pub.NodeCount,
		"pinned":     pub.Pinned,
	})
	writeJSON(w, http.StatusCreated, pub)
}

func (s *Server) handleSubscriptionsUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.ensureSubs(w) {
		return
	}
	id := r.PathValue("id")
	var req subscriptions.UpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	pub, err := s.subs.Update(ctx, id, req)
	if err != nil {
		s.store.RecordAudit("subscriptions.update", id, "error", auth.ClientIP(r), map[string]any{"error": err.Error()})
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("subscriptions.update", id, "ok", auth.ClientIP(r), map[string]any{
		"name":       pub.Name,
		"enabled":    pub.Enabled,
		"pinned":     pub.Pinned,
		"node_count": pub.NodeCount,
	})
	writeJSON(w, http.StatusOK, pub)
}

func (s *Server) handleSubscriptionsDelete(w http.ResponseWriter, r *http.Request) {
	if !s.ensureSubs(w) {
		return
	}
	id := r.PathValue("id")
	if err := s.subs.Delete(id); err != nil {
		s.store.RecordAudit("subscriptions.delete", id, "error", auth.ClientIP(r), map[string]any{"error": err.Error()})
		writeJSON(w, http.StatusNotFound, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("subscriptions.delete", id, "ok", auth.ClientIP(r), map[string]any{})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSubscriptionsRefresh(w http.ResponseWriter, r *http.Request) {
	if !s.ensureSubs(w) {
		return
	}
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	pub, err := s.subs.Refresh(ctx, id)
	if err != nil {
		s.store.RecordAudit("subscriptions.refresh", id, "error", auth.ClientIP(r), map[string]any{"error": err.Error()})
		writeJSON(w, http.StatusBadGateway, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("subscriptions.refresh", id, "ok", auth.ClientIP(r), map[string]any{
		"format":     pub.FormatDetected,
		"node_count": pub.NodeCount,
	})
	writeJSON(w, http.StatusOK, pub)
}

func (s *Server) handleSubscriptionsSetMode(w http.ResponseWriter, r *http.Request) {
	if !s.ensureSubs(w) {
		return
	}
	var body struct {
		ConfigMode string `json:"config_mode"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	if err := s.subs.SetConfigMode(body.ConfigMode); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("subscriptions.mode", body.ConfigMode, "ok", auth.ClientIP(r), map[string]any{"config_mode": body.ConfigMode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config_mode": body.ConfigMode})
}

func (s *Server) handleSubscriptionsConnectivity(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res := subscriptions.CheckConnectivity(ctx)
	writeJSON(w, http.StatusOK, res)
}
