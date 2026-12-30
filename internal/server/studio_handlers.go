package server

import (
	"context"
	"net/http"
	"path"
	"time"

	"github.com/sevenhi/daepulse/internal/auth"
	"github.com/sevenhi/daepulse/internal/studio"
)

func (s *Server) ensureStudio(w http.ResponseWriter) bool {
	if s.studio == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "配置管理模块未初始化"})
		return false
	}
	return true
}

func (s *Server) handleStudioCandidate(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.studio.Candidate(ctx))
}

// handleStudioAutoSafeReadiness returns the read-only, aggregate-only 8-item
// readiness summary from in-memory snapshots. It triggers no probes, network,
// candidate rebuild or writes and never authorizes a publish by itself.
func (s *Server) handleStudioAutoSafeReadiness(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.studio.AutoSafeReadiness())
}

func (s *Server) handleStudioRebuild(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	rep := s.studio.Rebuild(ctx)
	s.store.RecordAudit("studio.rebuild", rep.ConfigMode, "ok", auth.ClientIP(r), map[string]any{
		"lint_passed": rep.LintPassed,
		"lint_total":  rep.LintTotal,
		"node_count":  rep.NodeCount,
		"recs":        len(rep.Recommendations),
	})
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleStudioPublish(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	var req struct {
		Revision string `json:"revision"`
	}
	if r.ContentLength != 0 && decodeJSON(r, &req) != nil {
		writeJSON(w, 400, map[string]string{"detail": "无效审核版本"})
		return
	}
	res, err := s.studio.PublishReviewed(ctx, req.Revision)
	if err != nil {
		s.store.RecordAudit("studio.publish", "config", "blocked", auth.ClientIP(r), map[string]any{
			"reason":      err.Error(),
			"rolled_back": res.RolledBack,
		})
		writeJSON(w, http.StatusConflict, map[string]any{"detail": err.Error(), "result": res})
		return
	}
	s.store.RecordAudit("studio.publish", "config", "ok", auth.ClientIP(r), map[string]any{
		"mode":         res.Mode,
		"new_live_sha": res.NewLiveSHA,
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleStudioRollback(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res, err := s.studio.Rollback(ctx)
	if err != nil {
		s.store.RecordAudit("studio.rollback", "config", "blocked", auth.ClientIP(r), map[string]any{"reason": err.Error()})
		writeJSON(w, http.StatusConflict, map[string]any{"detail": err.Error(), "result": res})
		return
	}
	s.store.RecordAudit("studio.rollback", "config", "ok", auth.ClientIP(r), map[string]any{
		"mode":         res.Mode,
		"new_live_sha": res.NewLiveSHA,
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleStudioAutoResume(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	if err := s.studio.ResumeAuto(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("studio.auto.resume", "auto_safe", "ok", auth.ClientIP(r), map[string]any{})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStudioVerify(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	steps, ok := s.studio.VerifyNow(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "steps": steps})
}

func (s *Server) handleStudioGetRules(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	bundle := s.studio.Rules().Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"custom_rules":    bundle.CustomRules,
		"custom_groups":   bundle.CustomGroups,
		"geodata":         bundle.GeoData,
		"available_nodes": s.studio.AvailableLiveNodes(ctx),
	})
}

func (s *Server) handleStudioPutRules(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	var req struct {
		CustomRules []studio.CustomRule `json:"custom_rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	if err := s.studio.Rules().SaveRules(req.CustomRules); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	s.studio.InvalidateCache()
	s.store.RecordAudit("studio.rules.update", "custom_rules", "ok", auth.ClientIP(r), map[string]any{
		"count": len(req.CustomRules),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"custom_rules": s.studio.Rules().Get().CustomRules,
	})
}

func (s *Server) handleStudioPutGroups(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	var req struct {
		CustomGroups []studio.CustomGroup `json:"custom_groups"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	if err := s.studio.Rules().SaveGroups(req.CustomGroups); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	s.studio.InvalidateCache()
	s.store.RecordAudit("studio.groups.update", "custom_groups", "ok", auth.ClientIP(r), map[string]any{
		"count": len(req.CustomGroups),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"custom_groups": s.studio.Rules().Get().CustomGroups,
	})
}

func (s *Server) handleStudioGeoDataStatus(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.studio.Geo().Inspect(ctx))
}

func (s *Server) handleStudioGeoDataConfig(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	var req studio.GeoDataConfig
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数无效"})
		return
	}
	if err := s.studio.Rules().SaveGeoConfig(req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("studio.geodata.config", "geodata", "ok", auth.ClientIP(r), map[string]any{
		"auto_update":   req.AutoUpdate,
		"interval_days": req.IntervalDays,
		"mirror":        req.Mirror,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": s.studio.Rules().Get().GeoData})
}

func (s *Server) handleStudioGeoDataUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	st, err := s.studio.Geo().UpdateNow(ctx)
	if err != nil {
		s.store.RecordAudit("studio.geodata.update", "geodata", "error", auth.ClientIP(r), map[string]any{"error": err.Error()})
		writeJSON(w, http.StatusConflict, map[string]any{"detail": err.Error(), "status": st})
		return
	}
	s.store.RecordAudit("studio.geodata.update", "geodata", "ok", auth.ClientIP(r), map[string]any{
		"last_updated": st.Config.LastUpdated,
	})
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRouteCatalog(w http.ResponseWriter, _ *http.Request) {
	d := studio.DefaultRouteDraft()
	plan, err := studio.CompileRoutes(d)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"services": studio.ServiceRoutes, "defaults": d, "baseline": plan})
}

func (s *Server) handleRoutePreview(w http.ResponseWriter, r *http.Request) {
	var d studio.RouteDraft
	if err := decodeJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]string{"detail": "草稿格式无效"})
		return
	}
	plan, err := studio.CompileRoutes(d)
	if err != nil {
		writeJSON(w, 400, map[string]string{"detail": err.Error()})
		return
	}
	writeJSON(w, 200, plan)
}

func (s *Server) handleRoutingChange(w http.ResponseWriter, r *http.Request) {
	if !s.ensureStudio(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	action := path.Base(r.URL.Path)
	var change studio.RouteChange
	if action != "status" && decodeJSON(r, &change) != nil {
		writeJSON(w, 400, map[string]string{"detail": "无效的规则变更"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	res, err := s.studio.Routing(ctx, action, change)
	if action == "publish" || action == "rollback" {
		status := "ok"
		if err != nil {
			status = "failed"
		}
		s.store.RecordAudit("studio.routing."+action, "config", status, auth.ClientIP(r), map[string]any{"sha": res.Base})
	}
	if err != nil {
		writeJSON(w, 409, map[string]string{"detail": err.Error()})
		return
	}
	writeJSON(w, 200, res)
}
