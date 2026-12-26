package server

import (
	"context"
	"net/http"
	"time"

	"github.com/sevenhi/daepulse/internal/auth"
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
	res, err := s.studio.PublishWithTrigger(ctx, "manual")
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
