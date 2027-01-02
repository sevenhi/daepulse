package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/auth"
	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
	"github.com/sevenhi/daepulse/internal/devices"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/studio"
	"github.com/sevenhi/daepulse/internal/subscriptions"
	"github.com/sevenhi/daepulse/internal/systemupdates"
	"github.com/sevenhi/daepulse/internal/telemetry"
)

const Version = "0.4.0"

type Server struct {
	cfg           *config.Config
	store         *state.Store
	dae           *dae.Client
	devices       *devices.Resolver
	telemetry     *telemetry.Adapter
	quality       *quality.Manager
	subs          *subscriptions.Manager
	studio        *studio.Service
	updates       systemUpdatesProvider
	distFS        fs.FS
	mux           *http.ServeMux
	setupMu       sync.Mutex
	tickMu        sync.Mutex
	tickAt        time.Time
	tickFrame     []byte
	writersMu     sync.Mutex
	writersClosed bool
	drainDone     chan struct{}
	drainErr      error
	drainTimeout  time.Duration
	drainTestHook func(ctx context.Context) // test-only hook run inside supervised drain worker
	drainStopFns  []func()                  // test-only extra parallel Stop() jobs
	sseCancel     context.CancelFunc
	sseLoopCtx    context.Context
	sseWg         sync.WaitGroup
	inflightWg    sync.WaitGroup
	manualMu      sync.Mutex
	manualWg      sync.WaitGroup
}

func New(cfg *config.Config, st *state.Store, distFS fs.FS) *Server {
	snap := st.Snapshot()
	subsMgr, err := subscriptions.NewManager(cfg.ResolvedDataDir())
	if err == nil {
		subsMgr.Start()
	}

	daeCli := runtimeClient(cfg, snap)
	qm, err := quality.NewManager(cfg.ResolvedDataDir(), cfg.Quality, daeCli)
	if err == nil {
		if subsMgr != nil {
			qm.SetSubCountFunc(subsMgr.EnabledSourceCount)
			toFeed := func(pnodes []subscriptions.ParsedNode, err error) ([]quality.FeedNode, error) {
				if err != nil {
					return nil, err
				}
				out := make([]quality.FeedNode, 0, len(pnodes))
				for _, pn := range pnodes {
					out = append(out, quality.FeedNode{
						Name: pn.Name, SourceID: pn.SourceID, URI: pn.OriginalURI,
						Provider: pn.Provider,
						Proto:    pn.Proto,
						Server:   pn.Server,
						Port:     pn.Port,
						Raw:      pn.ClashMap,
					})
				}
				return out, nil
			}
			qm.SetNodeProvider(func(ctx context.Context) ([]quality.FeedNode, error) { return toFeed(subsMgr.MergedNodes(ctx)) })
			qm.SetSourceNodeProvider(func(ctx context.Context) ([]quality.FeedNode, subscriptions.Snapshot, error) {
				snap, err := subsMgr.Snapshot(ctx)
				if err != nil {
					return nil, snap, err
				}
				feeds, err := toFeed(snap.MergedNodes, nil)
				if err != nil {
					return nil, snap, err
				}
				return feeds, snap, nil
			})
			qm.SetWatchProvider(func() ([]quality.FeedNode, error) { return toFeed(subsMgr.CachedNodes()) })
		}
		qm.Start()
	}

	studioSvc := studio.NewService(cfg.Studio, subsMgr, qm, daeCli, cfg.ResolvedDataDir())
	studioSvc.SetSecretSync(func(secret string) error {
		ep := daeCli.Endpoint()
		daeCli.UpdateEndpoint(ep.APIURL, ep.HostHeader, secret)
		return st.Update(func(a *state.AppState) error {
			a.DaeAPISecret = secret
			return nil
		})
	})

	tel := telemetry.NewAdapter(cfg.Telemetry, telemetry.WithDataDir(cfg.ResolvedDataDir()), telemetry.WithDAEClient(daeCli))
	studioSvc.SetHousehold(tel)
	studioSvc.Start()
	tel.Start()

	if qm != nil {
		qm.OnRunCompleted(func(ctx context.Context, run quality.QualityRun) {
			studioSvc.InvalidateCache()
			if run.Trigger == "manual" {
				report := studioSvc.Rebuild(ctx)
				if tel.RuntimeConfig().Enabled && cfg.Telemetry.ReportsDir == "" {
					_ = tel.RunBuiltinCheck(ctx)
				}
				reasons := map[string]any{}
				for _, d := range report.GroupDiffs {
					reasons[d.Group] = d.Reason
				}
				st.RecordAudit("quality.run.review", run.ID, "completed", "local", map[string]any{
					"mode": report.PublishMode, "nodes": report.NodeCount, "groups": reasons, "recommended": len(report.Recommendations), "changes": report.HasChanges,
				})
			}
			if run.Trigger == "schedule" {
				studioSvc.MaybeAutoPublish(ctx, run)
			}
		})
	}

	// Local diagnostics never perform an outbound /version call. No trusted
	// in-process dae version cache exists yet, so dae reports "unknown" unless
	// a caller explicitly requests release metadata with check=1.
	updatesSvc := systemupdates.New(Version, nil)

	s := &Server{
		cfg:       cfg,
		store:     st,
		dae:       daeCli,
		devices:   devices.NewResolver(cfg.Devices.Aliases, snap.DeviceAliases, cfg.Devices.DHCPCmd, cfg.Devices.DHCPCacheTTLSeconds),
		telemetry: tel,
		quality:   qm,
		subs:      subsMgr,
		studio:    studioSvc,
		updates:   updatesSvc,
		distFS:    distFS,
		mux:       http.NewServeMux(),
	}
	s.routes()
	return s
}

// DaeClient exposes the underlying client (useful for tests).
func (s *Server) DaeClient() *dae.Client { return s.dae }

// Close gracefully stops background quality scheduler, subscriptions loop, and active probe runs.
func (s *Server) Close() {
	if err := s.DrainWriters(context.Background()); err != nil {
		log.Printf("drain writers on close: %v", err)
	}
}

// DrainWriters blocks new business writes, cancels SSE streams and drains all
// background writers. Concurrent and repeated callers all block on the shared
// drainDone channel and ALL receive the SAME drain error (or nil on clean exit).
// CloseWriterGate immediately closes writerGateMiddleware to new business
// writes after executor takeover/ACK. It never waits for in-flight writers and
// is safe to call from the upgrade admission path (which must not deadlock on
// drain while holding the vault lock). Status GETs remain readable.
func (s *Server) CloseWriterGate() {
	s.writersMu.Lock()
	if !s.writersClosed {
		s.writersClosed = true
		if s.sseCancel != nil {
			s.sseCancel()
		}
	}
	s.writersMu.Unlock()
}

func (s *Server) DrainWriters(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.writersMu.Lock()
	if !s.writersClosed {
		s.writersClosed = true
		if s.sseCancel != nil {
			s.sseCancel()
		}
	}
	if s.drainDone == nil {
		s.drainDone = make(chan struct{})
		done := s.drainDone
		go s.runDrain(done)
	}
	done := s.drainDone
	s.writersMu.Unlock()

	// Respect caller ctx cancellation/deadline as well as shared drain completion.
	// drainErr is written before close(done), so the done branch observes it safely.
	select {
	case <-done:
		return s.drainErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) runDrain(done chan struct{}) {
	// Order matters: close(done) AFTER s.drainErr assignment via defer LIFO.
	defer close(done)
	timeout := s.drainTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Run quality drain and each manager Stop() in its OWN parallel goroutine so
	// a permanently blocking Stop() never delays other managers from starting or
	// finishing their Stop(). All workers report to a buffered channel (cap N)
	// and runDrain selects on allJobsDone vs shared dctx timeout. If one worker
	// hangs forever, runDrain still closes(done) after dctx timeout; any stuck
	// worker goroutine remains resident in background, which is documented and
	// acceptable in that exceptional timeout path.
	var jobs []func() error
	jobs = append(jobs, func() error {
		if s.quality != nil {
			return s.quality.DrainWriters(dctx)
		}
		return nil
	})
	jobs = append(jobs, func() error {
		if s.subs != nil {
			s.subs.Stop()
		}
		return nil
	})
	jobs = append(jobs, func() error {
		if s.studio != nil {
			s.studio.Stop()
		}
		return nil
	})
	jobs = append(jobs, func() error {
		if s.telemetry != nil {
			s.telemetry.Stop()
		}
		return nil
	})
	for _, fn := range s.drainStopFns {
		f := fn
		jobs = append(jobs, func() error { f(); return nil })
	}
	if s.drainTestHook != nil {
		hook := s.drainTestHook
		jobs = append(jobs, func() error { hook(dctx); return nil })
	}
	var jobMu sync.Mutex
	var jobErrs []error
	var jobsWg sync.WaitGroup
	for _, j := range jobs {
		jobsWg.Add(1)
		go func(run func() error) {
			defer jobsWg.Done()
			err := run()
			if err != nil {
				jobMu.Lock()
				jobErrs = append(jobErrs, err)
				jobMu.Unlock()
			}
		}(j)
	}
	workDone := make(chan struct{})
	go func() {
		jobsWg.Wait()
		close(workDone)
	}()

	wgDone := make(chan struct{})
	go func() {
		s.manualWg.Wait()
		s.inflightWg.Wait()
		s.sseWg.Wait()
		close(wgDone)
	}()

	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	remaining := 2
	for remaining > 0 {
		select {
		case <-workDone:
			// jobsWg.Wait happened-before close(workDone), so jobErrs is visible.
			for _, jerr := range jobErrs {
				keep(jerr)
			}
			workDone = nil
			remaining--
		case <-wgDone:
			wgDone = nil
			remaining--
		case <-dctx.Done():
			keep(dctx.Err())
			remaining = 0
		}
	}
	s.drainErr = firstErr
}

func (s *Server) Handler() http.Handler { return s.writerGateMiddleware(s.mux) }

// isAdminRoute returns true for routes protected by requireAdmin (or upgrade
// admin endpoints) so anonymous requests on them must get 401 before 503.
func (s *Server) isAdminRoute(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, upgradePath+"/") {
		return true
	}
	// RequireAdmin handlers check auth.IsAuthorized; test whether caller is admin
	// is done at call site, so classify non-GET non-public mutation routes.
	st := s.store.Snapshot()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// Allow unauthenticated public POST routes (login/setup) to keep normal semantics.
		switch r.URL.Path {
		case "/api/auth/login", "/api/auth/token", "/api/auth/logout", "/api/setup", "/api/auth/setup", "/api/auth/password", "/api/settings/password":
			return false
		}
		// All other POST/PUT/PATCH/DELETE endpoints in panel are admin-only.
		return !auth.IsAuthorized(r, st, s.cfg.Auth.AdminToken)
	}
	return false
}

// writerGateMiddleware blocks non-GET/HEAD requests once DrainWriters begins,
// but ALWAYS checks anonymous authorization FIRST so anonymous callers get
// 401 and never learn drained state via an early 503. In-flight non-SSE
// requests are also tracked in inflightWg for full drain completion.
func (s *Server) writerGateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.writersMu.Lock()
			closed := s.writersClosed
			if !closed {
				s.inflightWg.Add(1)
			}
			s.writersMu.Unlock()
			if closed {
				// lan_open grants local network access to normal admin routes,
				// NEVER upgrade execution endpoints: those always require real
				// admin credentials and return 401 for anonymous callers first.
				upgradeEndpoint := strings.HasPrefix(r.URL.Path, upgradePath+"/")
				st := s.store.Snapshot()
				if upgradeEndpoint {
					st.AuthMode = ""
				}
				if (upgradeEndpoint || s.isAdminRoute(r)) && !auth.IsAuthorized(r, st, s.cfg.Auth.AdminToken) {
					writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "需要管理员凭据"})
					return
				}
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error_code": "ERR_WRITERS_DRAINED"})
				return
			}
			defer s.inflightWg.Done()
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /api/health", s.handleHealth)

	// Auth & Setup Wizard & Settings
	m.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	m.HandleFunc("POST /api/auth/token", s.handleTokenLogin)
	m.HandleFunc("POST /api/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/auth/logout", s.handleLogout)
	m.HandleFunc("POST /api/auth/verify", s.requireAdmin(s.handleVerify))
	m.HandleFunc("GET /api/setup/detect", s.handleSetupDetect)
	m.HandleFunc("POST /api/setup/complete", s.handleSetupComplete)
	m.HandleFunc("GET /api/settings", s.requireAdmin(s.handleGetSettings))
	m.HandleFunc("PUT /api/settings", s.requireAdmin(s.handleUpdateSettings))
	m.HandleFunc("GET /api/audit", s.requireAdmin(s.handleAudit))

	// Read-only system/core version diagnostics (Slice 1)
	m.HandleFunc("GET /api/system/updates", s.requireAdmin(s.handleSystemUpdates))
	upa := buildProductionUpgradeAPI()
	wireUpgradeWriterGate(upa, s.CloseWriterGate)
	s.mountUpgrade(m, upa)

	// Overview & SSE & History
	m.HandleFunc("GET /api/overview", s.requireRead(s.handleOverview))
	m.HandleFunc("GET /api/capabilities", s.requireRead(s.handleCapabilities))
	m.HandleFunc("GET /api/traffic/history", s.requireRead(s.handleTrafficHistory))
	m.HandleFunc("GET /api/memory/history", s.requireRead(s.handleMemoryHistory))
	m.HandleFunc("GET /api/stream", s.requireRead(s.handleStream))

	// Groups & Nodes & Probes
	m.HandleFunc("GET /api/groups", s.requireRead(s.handleListGroups))
	m.HandleFunc("GET /api/groups/{id}", s.requireRead(s.handleGetGroup))
	m.HandleFunc("PUT /api/groups/{id}/selection", s.requireAdmin(s.handleSetSelection))
	m.HandleFunc("GET /api/nodes", s.requireRead(s.handleListNodes))
	m.HandleFunc("POST /api/probes", s.requireAdmin(s.handleCreateProbe))
	m.HandleFunc("GET /api/operations/{id}", s.requireRead(s.handleGetOperation))

	// Traffic & Flows & Logs
	m.HandleFunc("GET /api/connections", s.requireRead(s.handleListConnections))
	m.HandleFunc("DELETE /api/connections/{id}", s.requireAdmin(s.handleCloseConnection))
	m.HandleFunc("POST /api/connections/close-bulk", s.requireAdmin(s.handleCloseConnectionsBulk))
	m.HandleFunc("GET /api/flows", s.requireRead(s.handleListFlows))
	m.HandleFunc("GET /api/logs/stream", s.requireRead(s.handleLogsStream))

	// DNS
	m.HandleFunc("GET /api/dns/log", s.requireRead(s.handleDNSLog))
	m.HandleFunc("GET /api/dns/cache", s.requireRead(s.handleDNSCache))
	m.HandleFunc("POST /api/dns/cache/flush", s.requireAdmin(s.handleFlushDNSCache))
	m.HandleFunc("GET /api/dns/rules", s.requireRead(s.handleDNSRules))
	m.HandleFunc("POST /api/dns/query", s.requireAdmin(s.handleDNSQuery))

	// Routing
	m.HandleFunc("GET /api/rules/catalog", s.requireRead(s.handleRouteCatalog))
	m.HandleFunc("POST /api/rules/preview", s.requireRead(s.handleRoutePreview))
	m.HandleFunc("GET /api/rules", s.requireRead(s.handleRules))
	m.HandleFunc("POST /api/routing/trace", s.requireAdmin(s.handleRoutingTrace))

	// Telemetry
	m.HandleFunc("GET /api/telemetry/summary", s.requireRead(s.handleTelemetrySummary))
	m.HandleFunc("GET /api/telemetry/probes", s.requireRead(s.handleTelemetryProbes))
	m.HandleFunc("PUT /api/telemetry/config", s.requireAdmin(s.handleTelemetryConfig))
	m.HandleFunc("POST /api/actions/refresh", s.requireAdmin(s.handleRefresh))

	// Unified Subscriptions
	m.HandleFunc("GET /api/subscriptions", s.requireRead(s.handleSubscriptionsSummary))
	m.HandleFunc("POST /api/subscriptions/preview", s.handleSubscriptionsPreview)
	m.HandleFunc("POST /api/subscriptions", s.requireAdmin(s.handleSubscriptionsCreate))
	m.HandleFunc("PUT /api/subscriptions/mode", s.requireAdmin(s.handleSubscriptionsSetMode))
	m.HandleFunc("POST /api/subscriptions/connectivity", s.requireAdmin(s.handleSubscriptionsConnectivity))
	m.HandleFunc("PUT /api/subscriptions/{id}", s.requireAdmin(s.handleSubscriptionsUpdate))
	m.HandleFunc("DELETE /api/subscriptions/{id}", s.requireAdmin(s.handleSubscriptionsDelete))
	m.HandleFunc("POST /api/subscriptions/{id}/refresh", s.requireAdmin(s.handleSubscriptionsRefresh))

	// Quality Monitoring (Phase 3A)
	m.HandleFunc("GET /api/quality/status", s.requireRead(s.handleQualityStatus))
	m.HandleFunc("GET /api/quality/core/status", s.requireRead(s.handleQualityCoreStatus))
	m.HandleFunc("POST /api/quality/core/install", s.requireAdmin(s.handleQualityCoreInstall))
	m.HandleFunc("POST /api/quality/core/switch", s.requireAdmin(s.handleQualityCoreSwitch))
	m.HandleFunc("POST /api/quality/disable", s.requireAdmin(s.handleQualityDisable))
	m.HandleFunc("GET /api/quality/policy", s.requireAdmin(s.handleQualityGetPolicy))
	m.HandleFunc("PUT /api/quality/policy", s.requireAdmin(s.handleQualityPutPolicy))
	m.HandleFunc("GET /api/quality/scores", s.requireRead(s.handleQualityScores))
	m.HandleFunc("GET /api/quality/runs", s.requireRead(s.handleQualityRuns))
	m.HandleFunc("GET /api/quality/runs/{id}", s.requireRead(s.handleQualityGetRun))
	m.HandleFunc("POST /api/quality/runs", s.requireAdmin(s.handleQualityStartRun))
	m.HandleFunc("POST /api/quality/runs/{id}/cancel", s.requireAdmin(s.handleQualityCancelRun))

	// Studio Config Workbench (Step 2)
	m.HandleFunc("GET /api/studio/candidate", s.requireRead(s.handleStudioCandidate))
	m.HandleFunc("GET /api/studio/auto-safe/readiness", s.requireRead(s.handleStudioAutoSafeReadiness))
	m.HandleFunc("POST /api/studio/candidate/rebuild", s.requireAdmin(s.handleStudioRebuild))
	m.HandleFunc("GET /api/studio/routing/status", s.requireAdmin(s.handleRoutingChange))
	for _, action := range []string{"preview", "publish", "rollback"} {
		m.HandleFunc("POST /api/studio/routing/"+action, s.requireAdmin(s.handleRoutingChange))
	}
	m.HandleFunc("POST /api/studio/publish", s.requireAdmin(s.handleStudioPublish))
	m.HandleFunc("POST /api/studio/rollback", s.requireAdmin(s.handleStudioRollback))
	m.HandleFunc("POST /api/studio/auto/resume", s.requireAdmin(s.handleStudioAutoResume))
	m.HandleFunc("POST /api/studio/verify", s.requireAdmin(s.handleStudioVerify))
	m.HandleFunc("GET /api/studio/rules", s.requireRead(s.handleStudioGetRules))
	m.HandleFunc("PUT /api/studio/rules", s.requireAdmin(s.handleStudioPutRules))
	m.HandleFunc("PUT /api/studio/groups", s.requireAdmin(s.handleStudioPutGroups))
	m.HandleFunc("GET /api/studio/geodata", s.requireRead(s.handleStudioGeoDataStatus))
	m.HandleFunc("PUT /api/studio/geodata/config", s.requireAdmin(s.handleStudioGeoDataConfig))
	m.HandleFunc("POST /api/studio/geodata/update", s.requireAdmin(s.handleStudioGeoDataUpdate))

	// Embedded SPA fallback
	m.HandleFunc("/", s.handleSPA)
}

func (s *Server) canRead(r *http.Request, st state.AppState) bool {
	if auth.IsAuthorized(r, st, s.cfg.Auth.AdminToken) || auth.VerifyBearerHeader(s.cfg.Auth.ViewerToken, r.Header.Get("Authorization")) {
		return true
	}
	c, err := r.Cookie(auth.CookieName)
	return err == nil && auth.VerifySessionValue(auth.TokenSessionKey(st.SessionSecret, "viewer", s.cfg.Auth.ViewerToken), c.Value, time.Now())
}

func (s *Server) requireRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.canRead(r, s.store.Snapshot()) {
			writeJSON(w, 401, map[string]string{"detail": "请登录后查看监控数据"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleTokenLogin(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	st := s.store.Snapshot()
	var key string
	switch {
	case auth.VerifyBearerHeader(s.cfg.Auth.AdminToken, header):
		key = auth.TokenSessionKey(st.SessionSecret, "admin", s.cfg.Auth.AdminToken)
	case auth.VerifyBearerHeader(s.cfg.Auth.ViewerToken, header):
		key = auth.TokenSessionKey(st.SessionSecret, "viewer", s.cfg.Auth.ViewerToken)
	default:
		writeJSON(w, 401, map[string]string{"detail": "访问令牌无效"})
		return
	}
	auth.SetSessionCookie(w, key, r.TLS != nil)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := s.store.Snapshot()
		if !auth.IsAuthorized(r, st, s.cfg.Auth.AdminToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="DaePulse"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "需要解锁管理模式或提供有效的管理员凭据"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeAPIError(w http.ResponseWriter, err error) {
	var ae *dae.APIError
	if errors.As(err, &ae) {
		writeJSON(w, ae.StatusCode, map[string]any{"detail": ae.Message})
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]any{"detail": err.Error()})
}

func queryInt(r *http.Request, key string, def, lo, hi int) int {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": Version})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	st := s.store.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"setup_completed":         st.SetupCompleted,
		"auth_mode":               st.AuthMode,
		"is_lan_open":             st.SetupCompleted && st.AuthMode == "lan_open",
		"authenticated":           auth.IsAuthorized(r, st, s.cfg.Auth.AdminToken),
		"password_configured":     st.PasswordHash != "",
		"can_read":                s.canRead(r, st),
		"viewer_token_configured": auth.IsTokenConfigured(s.cfg.Auth.ViewerToken),
		"admin_token_configured":  auth.IsTokenConfigured(s.cfg.Auth.AdminToken),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "Invalid JSON"})
		return
	}
	st := s.store.Snapshot()
	if st.AuthMode == "lan_open" && st.SetupCompleted {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auth_mode": "lan_open"})
		return
	}
	if st.PasswordHash == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "尚未设置管理员密码，请使用初始化向导或 API Token"})
		return
	}
	if !auth.VerifyPassword(body.Password, st.PasswordSalt, st.PasswordHash) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "密码错误"})
		return
	}
	auth.SetSessionCookie(w, st.SessionSecret, r.TLS != nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auth_mode": st.AuthMode})
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request) {
	auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleVerify(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSetupDetect(w http.ResponseWriter, r *http.Request) {
	st := s.store.Snapshot()
	if st.SetupCompleted && !auth.IsAuthorized(r, st, s.cfg.Auth.AdminToken) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "需要管理权限"})
		return
	}
	ep := s.dae.Endpoint()
	candidates := dae.DetectCandidates(r.Context(), ep.APIURL, ep.HostHeader, ep.APISecret)
	writeJSON(w, http.StatusOK, map[string]any{"candidates": candidates})
}

func (s *Server) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	st := s.store.Snapshot()
	if st.SetupCompleted {
		writeJSON(w, http.StatusConflict, map[string]any{"detail": "初始化向导已完成，请在设置页修改配置"})
		return
	}
	var body struct {
		AuthMode            string                       `json:"auth_mode"`
		Password            string                       `json:"password"`
		APIURL              string                       `json:"api_url"`
		HostHeader          string                       `json:"host_header"`
		APISecret           string                       `json:"api_secret"`
		ConfigMode          string                       `json:"config_mode"`
		InitialSubscription *subscriptions.CreateRequest `json:"initial_subscription"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "Invalid JSON"})
		return
	}
	if s.subs != nil && body.InitialSubscription != nil &&
		(strings.TrimSpace(body.InitialSubscription.URL) != "" || strings.TrimSpace(body.InitialSubscription.RawURIs) != "") {
		ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
		pub, err := s.subs.Create(ctx, *body.InitialSubscription)
		cancel()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "初始订阅添加失败: " + err.Error()})
			return
		}
		s.store.RecordAudit("subscriptions.create", pub.ID, "ok", auth.ClientIP(r), map[string]any{
			"name":       pub.Name,
			"type":       pub.Type,
			"format":     pub.FormatDetected,
			"node_count": pub.NodeCount,
			"origin":     "setup_wizard",
		})
	}
	if s.subs != nil && strings.TrimSpace(body.ConfigMode) != "" {
		_ = s.subs.SetConfigMode(strings.TrimSpace(body.ConfigMode))
	}
	mode := body.AuthMode
	if mode != "lan_open" {
		mode = "password"
	}
	var salt, hash string
	if mode == "password" {
		if err := auth.ValidateNewPassword(body.Password); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "密码至少需要 4 位字符"})
			return
		}
		var err error
		salt, hash, err = auth.HashPassword(body.Password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "密码加密失败"})
			return
		}
	}
	err := s.store.Update(func(cur *state.AppState) error {
		cur.SetupCompleted = true
		cur.AuthMode = mode
		if mode == "password" {
			cur.PasswordSalt = salt
			cur.PasswordHash = hash
		}
		if strings.TrimSpace(body.APIURL) != "" {
			cur.DaeAPIURL = strings.TrimRight(strings.TrimSpace(body.APIURL), "/")
			cur.DaeHostHeader = strings.TrimSpace(body.HostHeader)
			if strings.TrimSpace(body.APISecret) != "" {
				cur.DaeAPISecret = strings.TrimSpace(body.APISecret)
			}
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error()})
		return
	}
	updated := s.store.Snapshot()
	if updated.DaeAPIURL != "" {
		sec := s.cfg.Dae.APISecret
		if updated.DaeAPISecret != "" {
			sec = updated.DaeAPISecret
		}
		s.dae.UpdateEndpoint(updated.DaeAPIURL, updated.DaeHostHeader, sec)
	}
	if mode == "password" {
		auth.SetSessionCookie(w, updated.SessionSecret, r.TLS != nil)
	}
	s.store.RecordAudit("setup.complete", mode, "ok", auth.ClientIP(r), map[string]any{"auth_mode": mode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auth_mode": mode})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	st := s.store.Snapshot()
	ep := s.dae.Endpoint()
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_mode":           st.AuthMode,
		"password_configured": st.PasswordHash != "",
		"dae_api_url":         ep.APIURL,
		"dae_host_header":     ep.HostHeader,
		"device_aliases":      s.devices.MergedAliases(),
		"telemetry_enabled":   s.telemetry.IsAvailable(),
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AuthMode      *string            `json:"auth_mode"`
		NewPassword   *string            `json:"new_password"`
		DaeAPIURL     *string            `json:"dae_api_url"`
		DaeHostHeader *string            `json:"dae_host_header"`
		DaeAPISecret  *string            `json:"dae_api_secret"`
		DeviceAliases *map[string]string `json:"device_aliases"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "Invalid JSON"})
		return
	}

	var newSalt, newHash string
	if body.NewPassword != nil && strings.TrimSpace(*body.NewPassword) != "" {
		if err := auth.ValidateNewPassword(*body.NewPassword); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "新密码至少需要 4 位字符"})
			return
		}
		var err error
		newSalt, newHash, err = auth.HashPassword(*body.NewPassword)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "密码加密失败"})
			return
		}
	}

	err := s.store.Update(func(cur *state.AppState) error {
		if body.AuthMode != nil {
			if *body.AuthMode == "password" && newHash == "" && cur.PasswordHash == "" {
				return errors.New("切换到密码模式前请先设置密码")
			}
			if *body.AuthMode == "password" || *body.AuthMode == "lan_open" {
				cur.AuthMode = *body.AuthMode
			}
		}
		if newHash != "" {
			cur.SessionSecret = rand.Text()
			cur.PasswordSalt = newSalt
			cur.PasswordHash = newHash
		}
		if body.DaeAPIURL != nil && strings.TrimSpace(*body.DaeAPIURL) != "" {
			cur.DaeAPIURL = strings.TrimRight(strings.TrimSpace(*body.DaeAPIURL), "/")
		}
		if body.DaeHostHeader != nil {
			cur.DaeHostHeader = strings.TrimSpace(*body.DaeHostHeader)
		}
		if body.DaeAPISecret != nil {
			cur.DaeAPISecret = strings.TrimSpace(*body.DaeAPISecret)
		}
		if body.DeviceAliases != nil {
			cleaned := map[string]string{}
			for ip, name := range *body.DeviceAliases {
				nip := devices.NormalizeIP(ip)
				nm := strings.TrimSpace(name)
				if nip != "" && nm != "" {
					cleaned[nip] = nm
				}
			}
			cur.DeviceAliases = cleaned
		}
		cur.SetupCompleted = true
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}

	st := s.store.Snapshot()
	if body.DaeAPIURL != nil || body.DaeHostHeader != nil || body.DaeAPISecret != nil {
		apiURL := s.cfg.Dae.APIURL
		if st.DaeAPIURL != "" {
			apiURL = st.DaeAPIURL
		}
		hostHdr := s.cfg.Dae.HostHeader
		if body.DaeHostHeader != nil {
			hostHdr = st.DaeHostHeader
		} else if st.DaeHostHeader != "" {
			hostHdr = st.DaeHostHeader
		}
		sec := s.cfg.Dae.APISecret
		if st.DaeAPISecret != "" {
			sec = st.DaeAPISecret
		}
		s.dae.UpdateEndpoint(apiURL, hostHdr, sec)
		s.tickMu.Lock()
		s.tickFrame = nil
		s.tickMu.Unlock()
	}
	if body.DeviceAliases != nil {
		s.devices.SetUIAliases(st.DeviceAliases)
	}
	if newHash != "" && st.AuthMode == "password" {
		auth.SetSessionCookie(w, st.SessionSecret, r.TLS != nil)
	}
	s.store.RecordAudit("settings.update", st.AuthMode, "ok", auth.ClientIP(r), map[string]any{
		"password_changed": newHash != "",
		"endpoint_changed": body.DaeAPIURL != nil,
		"aliases_changed":  body.DeviceAliases != nil,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 100, 1, 500)
	writeJSON(w, http.StatusOK, map[string]any{"entries": s.store.ListAudit(limit)})
}

func (s *Server) enrichGroupsBasic(groups []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		sel, _ := g["selection"].(map[string]any)
		pol, _ := g["policy"].(map[string]any)
		tcpID, _ := sel["tcp_member_id"].(string)
		udpID, _ := sel["udp_member_id"].(string)
		policy := pol["native"]
		if policy == nil || policy == "" {
			policy = pol["kind"]
		}
		out = append(out, map[string]any{
			"id":           g["id"],
			"name":         g["name"],
			"policy":       policy,
			"member_count": config.ToInt64(g["member_count"], 0),
			"selection": map[string]any{
				"tcp_member_id":   nilIfEmpty(tcpID),
				"tcp_member_name": s.dae.ResolveMemberName(tcpID),
				"tcp_health":      s.dae.CachedTCPHealth(tcpID),
				"udp_member_id":   nilIfEmpty(udpID),
				"udp_member_name": s.dae.ResolveMemberName(udpID),
			},
		})
	}
	return out
}

func (s *Server) computeRankings(conns map[string]any) map[string]any {
	exitC := map[string]int{}
	domC := map[string]int{}
	devC := map[string]int{}
	for _, proto := range []string{"tcp", "udp"} {
		list, _ := conns[proto].([]any)
		for _, item := range list {
			c, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if chain, ok := c["chain"].([]any); ok && len(chain) > 0 {
				if last, ok := chain[len(chain)-1].(string); ok {
					exitC[s.dae.ResolveMemberName(last)]++
				}
			} else if ob, ok := c["outbound"].(string); ok && ob != "" {
				exitC[ob]++
			}
			if dom, ok := c["domain"].(string); ok && dom != "" {
				domC[dom]++
			}
			src, _ := c["src"].(string)
			_, devName := s.devices.Resolve(src)
			devC[devName]++
		}
	}
	top := func(m map[string]int) []map[string]any {
		type kv struct {
			k string
			v int
		}
		arr := make([]kv, 0, len(m))
		for k, v := range m {
			arr = append(arr, kv{k, v})
		}
		sort.Slice(arr, func(i, j int) bool {
			if arr[i].v != arr[j].v {
				return arr[i].v > arr[j].v
			}
			return arr[i].k < arr[j].k
		})
		if len(arr) > 8 {
			arr = arr[:8]
		}
		out := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			out = append(out, map[string]any{"name": item.k, "count": item.v})
		}
		return out
	}
	return map[string]any{
		"top_exits":   top(exitC),
		"top_domains": top(domC),
		"top_devices": top(devC),
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	go s.devices.MaybeRefresh()
	ctx := r.Context()
	ver, err := s.dae.GetVersion(ctx)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"connected":         false,
			"error":             err.Error(),
			"telemetry_enabled": s.telemetry.IsAvailable(),
			"groups":            []any{},
			"outbounds":         []any{},
			"rankings":          map[string]any{"top_exits": []any{}, "top_domains": []any{}, "top_devices": []any{}},
		})
		return
	}
	var (
		rtRaw, obRaw, dirRaw, connsRaw, memRaw map[string]any
		groupsRaw                              []map[string]any
		wg                                     sync.WaitGroup
		firstErr                               error
		errMu                                  sync.Mutex
	)
	setErr := func(e error) {
		if e == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
	}
	wg.Add(6)
	go func() { defer wg.Done(); var e error; rtRaw, e = s.dae.GetRuntime(ctx); setErr(e) }()
	go func() { defer wg.Done(); var e error; groupsRaw, e = s.dae.GetGroups(ctx); setErr(e) }()
	go func() { defer wg.Done(); var e error; obRaw, e = s.dae.GetOutbounds(ctx); setErr(e) }()
	go func() { defer wg.Done(); var e error; dirRaw, e = s.dae.GetDirectStats(ctx); setErr(e) }()
	go func() { defer wg.Done(); var e error; connsRaw, e = s.dae.GetConnections(ctx, 500); setErr(e) }()
	go func() { defer wg.Done(); var e error; memRaw, e = s.dae.GetMemoryHistory(ctx, 300, 5); setErr(e) }()
	wg.Wait()
	if firstErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"connected":         false,
			"error":             firstErr.Error(),
			"telemetry_enabled": s.telemetry.IsAvailable(),
			"groups":            []any{},
			"outbounds":         []any{},
			"rankings":          map[string]any{"top_exits": []any{}, "top_domains": []any{}, "top_devices": []any{}},
		})
		return
	}
	_, _, _ = s.dae.GetAllNodes(ctx, false)

	outbounds := normalizeOutbounds(obRaw)
	mem := latestMemory(memRaw)
	var daeVer any
	if eng, ok := ver["engine"].(map[string]any); ok {
		daeVer = eng["version"]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connected":   true,
		"dae_version": daeVer,
		"api":         ver["api"],
		"runtime":     dae.NormalizeRuntime(rtRaw),
		"memory":      mem,
		"direct_stats": map[string]any{
			"enabled":    dirRaw["enabled"] == true,
			"attached":   dirRaw["attached"] == true,
			"up_bytes":   config.ToInt64(dirRaw["up_bytes"], 0),
			"down_bytes": config.ToInt64(dirRaw["down_bytes"], 0),
			"last_error": dirRaw["last_error"],
		},
		"groups":            s.enrichGroupsBasic(groupsRaw),
		"outbounds":         outbounds,
		"rankings":          s.computeRankings(connsRaw),
		"known_devices":     s.devices.KnownDevices(),
		"telemetry_enabled": s.telemetry.IsAvailable(),
	})
}

func normalizeOutbounds(obRaw map[string]any) []map[string]any {
	out := []map[string]any{}
	if list, ok := obRaw["outbounds"].([]any); ok {
		for _, item := range list {
			o, ok := item.(map[string]any)
			if !ok {
				continue
			}
			out = append(out, map[string]any{
				"name":               o["name"],
				"kind":               o["kind"],
				"active_connections": config.ToInt64(o["active_connections"], 0),
				"total_connections":  config.ToInt64(o["total_connections"], 0),
				"upload_bytes":       config.ToInt64(o["upload_bytes"], 0),
				"download_bytes":     config.ToInt64(o["download_bytes"], 0),
				"errors":             config.ToInt64(o["errors"], 0),
			})
		}
	}
	return out
}

func latestMemory(memRaw map[string]any) map[string]any {
	if list, ok := memRaw["samples"].([]any); ok && len(list) > 0 {
		if m, ok := list[len(list)-1].(map[string]any); ok {
			return map[string]any{
				"rss_bytes":         config.ToInt64(m["rss_bytes"], 0),
				"kernel_ebpf_bytes": config.ToInt64(m["kernel_ebpf_bytes"], 0),
				"sampled_at":        m["sampled_at"],
			}
		}
	}
	return map[string]any{"rss_bytes": 0, "kernel_ebpf_bytes": 0}
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	caps, err := s.dae.GetCapabilities(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "capabilities": nil})
		return
	}
	ver, _ := s.dae.GetVersion(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"connected": true, "version": ver, "capabilities": caps})
}

func (s *Server) handleTrafficHistory(w http.ResponseWriter, r *http.Request) {
	win := queryInt(r, "window_seconds", 1800, 60, 3600)
	mp := queryInt(r, "max_points", 180, 10, 180)
	raw, err := s.dae.GetTrafficHistory(r.Context(), win, mp)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "samples": []any{}})
		return
	}
	samples := []map[string]any{}
	if list, ok := raw["samples"].([]any); ok {
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				samples = append(samples, map[string]any{
					"at":           m["sampled_at"],
					"upload_bps":   config.ToInt64(m["upload_bytes_per_second"], 0),
					"download_bps": config.ToInt64(m["download_bytes_per_second"], 0),
					"connections":  m["connections"],
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connected":             true,
		"window_seconds":        raw["window_seconds"],
		"sampled_every_seconds": raw["sampled_every_seconds"],
		"samples":               samples,
	})
}

func (s *Server) handleMemoryHistory(w http.ResponseWriter, r *http.Request) {
	win := queryInt(r, "window_seconds", 1800, 60, 3600)
	mp := queryInt(r, "max_points", 180, 10, 180)
	raw, err := s.dae.GetMemoryHistory(r.Context(), win, mp)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "samples": []any{}})
		return
	}
	samples := []map[string]any{}
	if list, ok := raw["samples"].([]any); ok {
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				samples = append(samples, map[string]any{
					"at":                m["sampled_at"],
					"rss_bytes":         config.ToInt64(m["rss_bytes"], 0),
					"kernel_ebpf_bytes": config.ToInt64(m["kernel_ebpf_bytes"], 0),
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connected":             true,
		"window_seconds":        raw["window_seconds"],
		"sampled_every_seconds": raw["sampled_every_seconds"],
		"samples":               samples,
	})
}

// One immutable frame per sampling interval, with no background work when idle.
func (s *Server) sharedTick() []byte {
	requested := time.Now()
	s.tickMu.Lock()
	defer s.tickMu.Unlock()
	if s.tickFrame == nil || requested.Sub(s.tickAt) >= 2*time.Second {
		s.tickAt = time.Now()
		s.tickFrame = s.collectTick()
	}
	return s.tickFrame
}

func (s *Server) collectTick() []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rtRaw, err := s.dae.GetRuntime(ctx)
	if err != nil {
		b, _ := json.Marshal(map[string]any{"connected": false, "error": err.Error()})
		return []byte(fmt.Sprintf("event: offline\ndata: %s\n\n", b))
	}
	groupsRaw, _ := s.dae.GetGroups(ctx)
	obRaw, _ := s.dae.GetOutbounds(ctx)
	memRaw, _ := s.dae.GetMemoryHistory(ctx, 180, 2)
	payload := map[string]any{
		"connected": true,
		"runtime":   dae.NormalizeRuntime(rtRaw),
		"groups":    s.enrichGroupsBasic(groupsRaw),
		"outbounds": normalizeOutbounds(obRaw),
		"memory":    latestMemory(memRaw),
	}
	b, _ := json.Marshal(payload)
	return []byte(fmt.Sprintf("event: tick\ndata: %s\n\n", b))
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	s.writersMu.Lock()
	if s.writersClosed {
		s.writersMu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error_code": "ERR_WRITERS_DRAINED"})
		return
	}
	if s.sseCancel == nil {
		var ctx context.Context
		ctx, s.sseCancel = context.WithCancel(context.Background())
		s.sseLoopCtx = ctx
	}
	sseCtx := s.sseLoopCtx
	s.sseWg.Add(1)
	s.writersMu.Unlock()
	defer s.sseWg.Done()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stopLink := context.AfterFunc(sseCtx, cancel)
	defer stopLink()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	sendTick := func() bool {
		if ctx.Err() != nil || !s.canRead(r, s.store.Snapshot()) {
			return false
		}
		_, err := w.Write(s.sharedTick())
		if err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !sendTick() {
		return
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !sendTick() {
				return
			}
		}
	}
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	groups, err := s.dae.GetGroups(ctx)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "groups": []any{}})
		return
	}
	nodes, obs, _ := s.dae.GetAllNodes(ctx, false)
	byID := make(map[string]map[string]any, len(nodes))
	for _, n := range nodes {
		if id, ok := n["id"].(string); ok {
			byID[id] = n
		}
	}
	out := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		sel, _ := g["selection"].(map[string]any)
		pol, _ := g["policy"].(map[string]any)
		tcpID, _ := sel["tcp_member_id"].(string)
		udpID, _ := sel["udp_member_id"].(string)
		tcpNode := byID[tcpID]
		udpNode := byID[udpID]
		tcpName := s.dae.ResolveMemberName(tcpID)
		if n, ok := tcpNode["name"].(string); ok && n != "" {
			tcpName = n
		}
		udpName := s.dae.ResolveMemberName(udpID)
		if n, ok := udpNode["name"].(string); ok && n != "" {
			udpName = n
		}
		policy := pol["native"]
		if policy == nil || policy == "" {
			policy = pol["kind"]
		}
		out = append(out, map[string]any{
			"id":           g["id"],
			"name":         g["name"],
			"policy":       policy,
			"member_count": config.ToInt64(g["member_count"], 0),
			"selection": map[string]any{
				"tcp_member_id":   nilIfEmpty(tcpID),
				"tcp_member_name": tcpName,
				"tcp_health":      dae.SummarizeNodeHealth(tcpNode["health"])["tcp4"],
				"udp_member_id":   nilIfEmpty(udpID),
				"udp_member_name": udpName,
				"udp_health":      dae.SummarizeNodeHealth(udpNode["health"])["udp4"],
			},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"connected": true, "observed_at": obs, "groups": out})
}

func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	detail, err := s.dae.GetGroup(r.Context(), id)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	nodes, _, _ := s.dae.GetAllNodes(r.Context(), false)
	byID := make(map[string]map[string]any, len(nodes))
	for _, n := range nodes {
		if nid, ok := n["id"].(string); ok {
			byID[nid] = n
		}
	}
	members := []map[string]any{}
	if ml, ok := detail["members"].([]any); ok {
		for _, item := range ml {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			mid, _ := m["id"].(string)
			n := byID[mid]
			name, _ := m["name"].(string)
			if name == "" {
				if nn, ok := n["name"].(string); ok && nn != "" {
					name = nn
				} else {
					name = mid
				}
			}
			kind, _ := m["kind"].(string)
			if kind == "" {
				kind = "node"
			}
			members = append(members, map[string]any{
				"id":       mid,
				"name":     name,
				"kind":     kind,
				"protocol": n["protocol"],
				"health":   dae.SummarizeNodeHealth(n["health"]),
			})
		}
	}
	pol, _ := detail["policy"].(map[string]any)
	policy := pol["native"]
	if policy == nil || policy == "" {
		policy = pol["kind"]
	}
	rt, _ := detail["runtime"].(map[string]any)
	sel, _ := rt["selection"].(map[string]any)
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      detail["id"],
		"name":    detail["name"],
		"policy":  policy,
		"members": members,
		"selection": map[string]any{
			"tcp": sel["tcp"],
			"udp": sel["udp"],
		},
	})
}

func (s *Server) handleSetSelection(w http.ResponseWriter, r *http.Request) {
	groupID := r.PathValue("id")
	var body struct {
		MemberID string `json:"member_id"`
		Network  string `json:"network"`
	}
	if err := decodeJSON(r, &body); err != nil || strings.TrimSpace(body.MemberID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "member_id is required"})
		return
	}
	net := body.Network
	if net != "tcp" && net != "udp" {
		net = "both"
	}
	res, err := s.dae.SetGroupSelection(r.Context(), groupID, body.MemberID, net)
	name := s.dae.ResolveMemberName(body.MemberID)
	if err != nil {
		s.store.RecordAudit("group.selection", fmt.Sprintf("%s -> %s (%s)", groupID, body.MemberID, net), "error", auth.ClientIP(r), map[string]any{"message": err.Error()})
		writeAPIError(w, err)
		return
	}
	s.store.RecordAudit("group.selection", fmt.Sprintf("%s -> %s (%s)", groupID, name, net), "ok", auth.ClientIP(r), map[string]any{"group_id": groupID, "member_id": body.MemberID, "network": net})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "member_name": name, "result": res})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("refresh") == "true"
	groupID := r.URL.Query().Get("group_id")
	nodes, obs, err := s.dae.GetAllNodes(r.Context(), force)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "nodes": []any{}, "total": 0})
		return
	}
	out := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		if groupID != "" {
			matched := false
			if gids, ok := n["group_ids"].([]any); ok {
				for _, g := range gids {
					if fmt.Sprint(g) == groupID {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, map[string]any{
			"id":        n["id"],
			"name":      n["name"],
			"protocol":  n["protocol"],
			"group_ids": n["group_ids"],
			"health":    dae.SummarizeNodeHealth(n["health"]),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"connected": true, "observed_at": obs, "total": len(out), "nodes": out})
}

func (s *Server) handleCreateProbe(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetType string   `json:"target_type"`
		TargetID   string   `json:"target_id"`
		Kind       string   `json:"kind"`
		Transport  []string `json:"transport"`
		IPVersion  string   `json:"ip_version"`
		Warmth     string   `json:"warmth"`
	}
	if err := decodeJSON(r, &body); err != nil || body.TargetID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "Invalid probe request"})
		return
	}
	target := map[string]any{"type": "node", "node_id": body.TargetID}
	if body.TargetType == "group" {
		target = map[string]any{"type": "group", "group_id": body.TargetID}
	}
	kind := body.Kind
	if kind != "http" && kind != "dns" {
		kind = "tcp_connect"
	}
	tr := []string{}
	for _, t := range body.Transport {
		if t == "tcp" || t == "udp" {
			tr = append(tr, t)
		}
	}
	if len(tr) == 0 {
		tr = []string{"tcp"}
	}
	ipv := body.IPVersion
	if ipv != "ipv6" && ipv != "any" {
		ipv = "ipv4"
	}
	warmth := body.Warmth
	if warmth != "warm" {
		warmth = "cold"
	}
	res, err := s.dae.CreateProbe(r.Context(), map[string]any{
		"target":     target,
		"kind":       kind,
		"transport":  tr,
		"ip_version": ipv,
		"warmth":     warmth,
	})
	if err != nil {
		s.store.RecordAudit("probe.run", body.TargetType+":"+body.TargetID, "error", auth.ClientIP(r), map[string]any{"message": err.Error()})
		writeAPIError(w, err)
		return
	}
	s.store.RecordAudit("probe.run", body.TargetType+":"+body.TargetID, "ok", auth.ClientIP(r), map[string]any{"kind": kind, "ip_version": ipv})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleGetOperation(w http.ResponseWriter, r *http.Request) {
	res, err := s.dae.GetOperation(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListConnections(w http.ResponseWriter, r *http.Request) {
	go s.devices.MaybeRefresh()
	limit := queryInt(r, "limit", 500, 10, 1000)
	_, _ = s.dae.GetGroups(r.Context())
	_, _, _ = s.dae.GetAllNodes(r.Context(), false)
	raw, err := s.dae.GetConnections(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "connections": []any{}, "truncated": false})
		return
	}
	items := []map[string]any{}
	for _, proto := range []string{"tcp", "udp"} {
		list, _ := raw[proto].([]any)
		for _, elem := range list {
			c, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			src, _ := c["src"].(string)
			srcIP, devName := s.devices.Resolve(src)
			items = append(items, map[string]any{
				"id":              c["id"],
				"network":         proto,
				"state":           c["state"],
				"src":             src,
				"src_ip":          srcIP,
				"device_name":     devName,
				"dst":             c["dst"],
				"domain":          c["domain"],
				"outbound":        c["outbound"],
				"chain":           s.dae.ResolveChain(c["chain"]),
				"rule_expression": c["rule_expression"],
				"started_at":      c["started_at"],
				"upload_bytes":    config.ToInt64(c["upload_bytes"], 0),
				"download_bytes":  config.ToInt64(c["download_bytes"], 0),
				"upload_bps":      config.ToInt64(c["upload_bytes_per_second"], 0),
				"download_bps":    config.ToInt64(c["download_bytes_per_second"], 0),
			})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		ti := items[i]["upload_bytes"].(int64) + items[i]["download_bytes"].(int64)
		tj := items[j]["upload_bytes"].(int64) + items[j]["download_bytes"].(int64)
		return ti > tj
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"connected":   true,
		"observed_at": raw["observed_at"],
		"truncated":   raw["truncated"] == true,
		"total":       len(items),
		"connections": items,
	})
}

func (s *Server) handleCloseConnection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, err := s.dae.CloseConnection(r.Context(), id)
	if err != nil {
		s.store.RecordAudit("connection.close", id, "error", auth.ClientIP(r), map[string]any{"message": err.Error()})
		writeAPIError(w, err)
		return
	}
	s.store.RecordAudit("connection.close", id, "ok", auth.ClientIP(r), nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleCloseConnectionsBulk(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ConnType string `json:"conn_type"`
		Src      string `json:"src"`
		CloseAll bool   `json:"close_all"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "Invalid JSON"})
		return
	}
	if body.ConnType == "" && body.Src == "" && !body.CloseAll {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "Specify conn_type, src, or close_all=true"})
		return
	}
	res, err := s.dae.CloseConnectionsBulk(r.Context(), body.ConnType, body.Src, body.CloseAll)
	target := fmt.Sprintf("type=%s src=%s all=%v", body.ConnType, body.Src, body.CloseAll)
	if err != nil {
		s.store.RecordAudit("connection.close_bulk", target, "error", auth.ClientIP(r), map[string]any{"message": err.Error()})
		writeAPIError(w, err)
		return
	}
	s.store.RecordAudit("connection.close_bulk", target, "ok", auth.ClientIP(r), res)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleListFlows(w http.ResponseWriter, r *http.Request) {
	go s.devices.MaybeRefresh()
	limit := queryInt(r, "limit", 200, 10, 1000)
	_, _ = s.dae.GetGroups(r.Context())
	_, _, _ = s.dae.GetAllNodes(r.Context(), false)
	raw, err := s.dae.GetFlows(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "flows": []any{}})
		return
	}
	items := []map[string]any{}
	if list, ok := raw["flows"].([]any); ok {
		for _, elem := range list {
			f, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			inp, _ := f["input"].(map[string]any)
			src, _ := inp["src"].(string)
			srcIP, devName := s.devices.Resolve(src)
			items = append(items, map[string]any{
				"id":              f["id"],
				"network":         f["network"],
				"state":           f["state"],
				"src":             src,
				"src_ip":          srcIP,
				"device_name":     devName,
				"dst":             inp["dst"],
				"domain":          inp["domain"],
				"outbound":        f["outbound"],
				"chain":           s.dae.ResolveChain(f["chain"]),
				"rule_expression": f["rule_expression"],
				"started_at":      f["started_at"],
				"ended_at":        f["ended_at"],
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connected":       true,
		"observed_at":     raw["observed_at"],
		"coverage":        raw["coverage"],
		"dropped_records": config.ToInt64(raw["dropped_records"], 0),
		"flows":           items,
	})
}

func (s *Server) handleLogsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	s.writersMu.Lock()
	if s.writersClosed {
		s.writersMu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error_code": "ERR_WRITERS_DRAINED"})
		return
	}
	if s.sseCancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.sseCancel = cancel
		s.sseLoopCtx = ctx
	}
	sseCtx := s.sseLoopCtx
	s.sseWg.Add(1)
	s.writersMu.Unlock()
	defer s.sseWg.Done()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stopLink := context.AfterFunc(sseCtx, cancel)
	defer stopLink()
	err := s.dae.ProxySSE(ctx, "/logs", func(line string) {
		if ctx.Err() != nil || !s.canRead(r, s.store.Snapshot()) {
			cancel()
			return
		}
		fmt.Fprintf(w, "%s\n", line)
		if line == "" {
			flusher.Flush()
		}
	})
	if err != nil && ctx.Err() == nil {
		b, _ := json.Marshal(map[string]any{"error": err.Error()})
		fmt.Fprintf(w, "event: offline\ndata: %s\n\n", b)
		flusher.Flush()
	}
}

func (s *Server) handleDNSLog(w http.ResponseWriter, r *http.Request) {
	go s.devices.MaybeRefresh()
	limit := queryInt(r, "limit", 200, 10, 1000)
	raw, err := s.dae.GetDNSLog(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "records": []any{}, "total": 0})
		return
	}
	records := []map[string]any{}
	if list, ok := raw["records"].([]any); ok {
		for _, elem := range list {
			rec, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			src, _ := rec["src"].(string)
			srcIP, devName := s.devices.Resolve(src)
			q, _ := rec["question"].(map[string]any)
			ans := []map[string]any{}
			if al, ok := rec["answers"].([]any); ok {
				if len(al) > 6 {
					al = al[:6]
				}
				for _, ai := range al {
					if a, ok := ai.(map[string]any); ok {
						ans = append(ans, map[string]any{"type": a["type"], "ttl": a["ttl"], "data": a["data"]})
					}
				}
			}
			records = append(records, map[string]any{
				"id":          rec["id"],
				"observed_at": rec["observed_at"],
				"src":         src,
				"src_ip":      srcIP,
				"device_name": devName,
				"domain":      q["name"],
				"type":        q["type"],
				"status":      rec["status"],
				"cached":      rec["cached"] == true,
				"upstream":    rec["upstream"],
				"elapsed_ms":  rec["elapsed_ms"],
				"answers":     ans,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connected":   true,
		"observed_at": raw["observed_at"],
		"total":       raw["total"],
		"records":     records,
	})
}

func (s *Server) handleDNSCache(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 200, 10, 1000)
	raw, err := s.dae.GetDNSCache(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "entries": []any{}, "total": 0})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connected":   true,
		"observed_at": raw["observed_at"],
		"total":       raw["total"],
		"usage":       raw["usage"],
		"entries":     raw["entries"],
	})
}

func (s *Server) handleFlushDNSCache(w http.ResponseWriter, r *http.Request) {
	res, err := s.dae.FlushDNSCache(r.Context())
	if err != nil {
		s.store.RecordAudit("dns.cache.flush", "all", "error", auth.ClientIP(r), map[string]any{"message": err.Error()})
		writeAPIError(w, err)
		return
	}
	s.store.RecordAudit("dns.cache.flush", "all", "ok", auth.ClientIP(r), res)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleDNSRules(w http.ResponseWriter, r *http.Request) {
	raw, err := s.dae.GetDNSRules(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "request": []any{}, "response": []any{}})
		return
	}
	raw["connected"] = true
	writeJSON(w, http.StatusOK, raw)
}

func (s *Server) handleDNSQuery(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain    string `json:"domain"`
		CacheMode string `json:"cache_mode"`
	}
	if err := decodeJSON(r, &body); err != nil || strings.TrimSpace(body.Domain) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "domain is required"})
		return
	}
	res, err := s.dae.QueryDNS(r.Context(), body.Domain, body.CacheMode)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	res["ok"] = true
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	raw, err := s.dae.GetRules(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"connected": false, "error": err.Error(), "rules": []any{}})
		return
	}
	raw["connected"] = true
	writeJSON(w, http.StatusOK, raw)
}

func (s *Server) handleRoutingTrace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Network string `json:"network"`
		Domain  string `json:"domain"`
		DstIP   string `json:"dst_ip"`
		DstPort int    `json:"dst_port"`
		SrcIP   string `json:"src_ip"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "Invalid JSON"})
		return
	}
	if strings.TrimSpace(body.Domain) == "" && strings.TrimSpace(body.DstIP) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "Provide domain or dst_ip"})
		return
	}
	net := "tcp"
	if body.Network == "udp" {
		net = "udp"
	}
	inp := map[string]any{"network": net}
	if d := strings.TrimSpace(body.Domain); d != "" {
		inp["domain"] = d
	}
	if ip := strings.TrimSpace(body.DstIP); ip != "" {
		inp["dst_ip"] = ip
	}
	if body.DstPort >= 1 && body.DstPort <= 65535 {
		inp["dst_port"] = body.DstPort
	}
	if src := strings.TrimSpace(body.SrcIP); src != "" {
		inp["src_ip"] = src
	}
	res, err := s.dae.TraceRouting(r.Context(), inp)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	res["ok"] = true
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTelemetrySummary(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.telemetry.GetSummary(s.dae.ResolveMemberName))
}

func (s *Server) handleTelemetryProbes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.telemetry.GetProbes())
}

func (s *Server) handleTelemetryConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled         bool `json:"enabled"`
		IntervalMinutes int  `json:"interval_minutes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "请求参数格式错误"})
		return
	}
	rc, err := s.telemetry.SetRuntimeConfig(r.Context(), body.Enabled, body.IntervalMinutes)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error()})
		return
	}
	s.store.RecordAudit("telemetry.config", "builtin", "ok", auth.ClientIP(r), map[string]any{
		"enabled":          rc.Enabled,
		"interval_minutes": rc.IntervalMinutes,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"config":  rc,
		"summary": s.telemetry.GetSummary(s.dae.ResolveMemberName),
	})
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	res := s.telemetry.TriggerRefresh(r.Context())
	status := "error"
	if res["ok"] == true {
		status = "ok"
	}
	s.store.RecordAudit("telemetry.refresh", "home-network", status, auth.ClientIP(r), res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusNotFound, map[string]any{"detail": "Not found"})
		return
	}
	if s.distFS == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"detail": "Frontend assets not embedded"})
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean != "" && clean != "." {
		if info, err := fs.Stat(s.distFS, clean); err == nil && !info.IsDir() {
			if info.Mode().IsRegular() {
				switch path.Ext(clean) {
				case ".webmanifest":
					w.Header().Set("Content-Type", "application/manifest+json")
				case ".svg":
					w.Header().Set("Content-Type", "image/svg+xml")
				case ".js":
					w.Header().Set("Content-Type", "text/javascript")
				case ".css":
					w.Header().Set("Content-Type", "text/css")
				}
			}
			http.FileServer(http.FS(s.distFS)).ServeHTTP(w, r)
			return
		}
	}
	index, err := fs.ReadFile(s.distFS, "index.html")
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"detail": "index.html missing"})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(index)
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func runtimeClient(cfg *config.Config, snap state.AppState) *dae.Client {
	apiURL := cfg.Dae.APIURL
	if snap.DaeAPIURL != "" {
		apiURL = snap.DaeAPIURL
	}
	hostHdr := cfg.Dae.HostHeader
	if snap.DaeHostHeader != "" {
		hostHdr = snap.DaeHostHeader
	}
	secret := cfg.Dae.APISecret
	if snap.DaeAPISecret != "" {
		secret = snap.DaeAPISecret
	}

	return dae.NewClient(apiURL, hostHdr, secret, cfg.Dae.TimeoutSeconds, cfg.Dae.NodeCacheTTLSeconds)
}
