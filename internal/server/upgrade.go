package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sevenhi/daepulse/internal/auth"
	"github.com/sevenhi/daepulse/internal/upgrade"
)

// UpgradeExecutionEnabled is defined per build target in execution_*.go.
const upgradePath = "/api/system/upgrade"

// platformExecutionEnabled mirrors compile-time UpgradeExecutionEnabled; it is a
// package variable solely so unit tests on amd64 hosts can exercise the arm64
// enablement-gate branch deterministically (never overridden in production).
var platformExecutionEnabled = UpgradeExecutionEnabled

type upgradeBackup struct {
	ID      string    `json:"backup_id"`
	Version string    `json:"version"`
	Created time.Time `json:"created_at"`
	Prefix  string    `json:"sha256_prefix"`
}
type upgradeStatus struct {
	Trusted bool            `json:"trust_anchor_configured"`
	Enabled bool            `json:"execution_enabled"`
	Phase   string          `json:"phase"`
	Job     string          `json:"job_id"`
	From    string          `json:"from_version"`
	To      string          `json:"to_version"`
	Code    string          `json:"error_code"`
	Backups []upgradeBackup `json:"available_backups"`
	Hint    string          `json:"manual_recovery_hint,omitempty"`
}
type upgradeController interface {
	status(job string) upgradeStatus
}

// legacyUpgradeController is the test/VM in-process admission seam.
type legacyUpgradeController interface {
	accept(job, action, target string, parts map[string][]byte) bool
}

// productionAdmissionController is implemented by prodServerController and
// delegates to internal/upgrade machine.admit with full proof/gate/lock flow.
type productionAdmissionController interface {
	acceptProduction(w http.ResponseWriter, r *http.Request, job, action, target, session string, parts map[string][]byte, checkEnablement func() error) upgrade.ProdAdmitResult
}

// productionReserveController optionally lets production admission invoke the
// operations.json reservation inside its exclusive vault lock after the in-lock
// D6 check and before any vault write (zero-write D6 drift fail-closed).
type productionReserveController interface {
	acceptProductionWithReserve(w http.ResponseWriter, r *http.Request, job, action, target, session string, parts map[string][]byte, checkEnablement func() error, reserve func() (bool, error)) upgrade.ProdAdmitResult
}
type confirmation struct {
	session                      [32]byte
	action, target, version, job string
	expires                      time.Time
}
type upgradeAPI struct {
	journal          *operationStore
	enabled, trusted bool
	controller       upgradeController
	busy             atomic.Bool
	mu               sync.Mutex
	tokens           map[string]confirmation
	clock            func() time.Time
	// checkEnablement validates the root-only local enablement credential before
	// any upgrade write is admitted. Nil uses the default production check on
	// /etc/daepulse/upgrade/enablement.json (path overrideable via
	// localEnablementPaths for package tests).
	checkEnablement func() error
}

// localEnablementPaths can be overridden by package tests to point into t.TempDir().
// Production values are empty -> upgrade.CheckLocalEnablement production paths.
var localEnablementPaths struct {
	cred, upgrader, initScript string
	uid, gid                   uint32
}

func (a *upgradeAPI) verifyLocalEnablement() error {
	if a.checkEnablement != nil {
		return a.checkEnablement()
	}
	cred := localEnablementPaths.cred
	upg := localEnablementPaths.upgrader
	initS := localEnablementPaths.initScript
	if cred == "" {
		cred = upgrade.ProductionEnablementPath
	}
	if upg == "" {
		upg = upgrade.EnablementTargetUpgraderPath
	}
	if initS == "" {
		initS = upgrade.EnablementTargetInitPath
	}
	_, err := upgrade.CheckLocalEnablement(cred, upg, initS, localEnablementPaths.uid, localEnablementPaths.gid)
	return err
}

// Per-route write deadlines for the four upgrade write endpoints.
const (
	deadlinePrepareToken = 15 * time.Second
	deadlineUpgrade      = 60 * time.Second
	deadlineOffline      = 180 * time.Second
	deadlineRollback     = 30 * time.Second
	deadlineStatus       = 15 * time.Second
)

func upgradeRouteDeadline(action string) time.Duration {
	switch action {
	case "prepare-token":
		return deadlinePrepareToken
	case "upgrade":
		return deadlineUpgrade
	case "offline":
		return deadlineOffline
	case "rollback":
		return deadlineRollback
	default:
		return deadlineStatus
	}
}

// withUpgradeRouteDeadline sets a per-route context deadline and write deadline
// via http.ResponseController (ResponseRecorder/custom writers without deadline
// support simply return http.ErrNotSupported, which is ignored).
func withUpgradeRouteDeadline(w http.ResponseWriter, r *http.Request, action string, fn func(http.ResponseWriter, *http.Request)) {
	d := upgradeRouteDeadline(action)
	ctx, cancel := context.WithTimeout(r.Context(), d)
	defer cancel()
	rc := http.NewResponseController(w)
	now := time.Now()
	if err := rc.SetWriteDeadline(now.Add(d)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		// Ignore writer limitations; context deadline still applies.
		_ = err
	}
	if err := rc.SetReadDeadline(now.Add(d)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		_ = err
	}
	defer func() {
		_ = rc.SetWriteDeadline(time.Time{})
		_ = rc.SetReadDeadline(time.Time{})
	}()
	fn(w, r.WithContext(ctx))
}

type upgradeAuthContextKey struct{}

func upgradeRequestAuthenticated(r *http.Request) bool {
	ok, _ := r.Context().Value(upgradeAuthContextKey{}).(bool)
	return ok
}

func (s *Server) mountUpgrade(m *http.ServeMux, a *upgradeAPI) {
	for _, action := range []string{"status", "prepare-token", "upgrade", "offline", "rollback"} {
		method := "POST"
		if action == "status" {
			method = "GET"
		}
		m.HandleFunc(method+" "+upgradePath+"/"+action, func(w http.ResponseWriter, r *http.Request) {
			// LAN-open access alone cannot authorize upgrade operations.
			st := s.store.Snapshot()
			st.AuthMode = ""
			if !auth.IsAuthorized(r, st, s.cfg.Auth.AdminToken) {
				upgradeError(w, 401, "ERR_ADMIN_REQUIRED")
				return
			}
			actionCopy := action
			// Record the successful panel authentication in the request context
			// so production admission receives the truthful auth result instead
			// of assuming it.
			authCtx := context.WithValue(r.Context(), upgradeAuthContextKey{}, true)
			withUpgradeRouteDeadline(w, r.WithContext(authCtx), actionCopy, func(w http.ResponseWriter, r *http.Request) {
				a.serve(w, r, actionCopy)
			})
		})
	}
}
func upgradeError(w http.ResponseWriter, n int, code string) {
	writeJSON(w, n, map[string]string{"error_code": code})
}
func nonce() string { var buf [16]byte; rand.Read(buf[:]); return hex.EncodeToString(buf[:]) }

var digestPattern = regexp.MustCompile("^[a-f0-9]{64}$")
var opaqueID = regexp.MustCompile("^[a-f0-9]{32}$")
var displayVersion = regexp.MustCompile("^[0-9]+[.][0-9]+[.][0-9]+$")
var prefixPattern = regexp.MustCompile("^[a-f0-9]{8,12}$")

func (a *upgradeAPI) snapshot(job string) upgradeStatus {
	s := upgradeStatus{Phase: "idle", From: Version}
	if a.controller != nil {
		s = a.controller.status("")
		if a.journal != nil {
			o, err := a.journal.observe(s)
			if err != nil {
				s = upgradeStatus{Phase: "unknown"}
			} else {
				if job == "" || o.Phases[o.Last] == "failed_manual_required" {
					job = o.Last
				}
				if phase, ok := o.Phases[job]; ok {
					if job != s.Job {
						s = upgradeStatus{From: Version}
					}
					s.Job = job
					s.Phase = phase
				} else if job != "" {
					s = upgradeStatus{Phase: "unknown", Job: job}
				}
			}
		}
	}
	s.Enabled = a.enabled && a.controller != nil
	s.Trusted = a.trusted
	s.Hint = ""
	switch s.Phase {
	case "failed_manual_required":
		s.Hint = "请停止重试，联系管理员核验备份和面板健康后手动恢复。"
	case "idle", "preparing", "prepared", "armed", "switching", "verifying", "rolling_back", "rollback_verifying", "boot_recovering", "completed", "rolled_back", "aborted_executor_exited", "aborted_arm_failed", "aborted_lock_timeout", "aborted_parent_not_stopped", "aborted_recovered", "aborted_rejected":
	default:
		s.Phase = "unknown"
	}
	if !opaqueID.MatchString(s.Job) {
		s.Job = ""
	}
	if !displayVersion.MatchString(s.From) {
		s.From = ""
	}
	if !displayVersion.MatchString(s.To) {
		s.To = ""
	}
	switch s.Code {
	case "ERR_VERIFICATION_FAILED", "ERR_ROLLBACK_FAILED", "ERR_MANUAL_REQUIRED":
	default:
		s.Code = ""
	}
	clean := []upgradeBackup{}
	for _, b := range s.Backups {
		if opaqueID.MatchString(b.ID) && displayVersion.MatchString(b.Version) && prefixPattern.MatchString(b.Prefix) {
			clean = append(clean, b)
		}
	}
	s.Backups = clean
	return s
}
func sameOrigin(r *http.Request) bool {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if r.Header.Get("X-Upgrade-Request") != "1" {
		return false
	}
	found := false
	for _, key := range []string{"Origin", "Referer"} {
		values := r.Header.Values(key)
		if len(values) == 0 {
			continue
		}
		if len(values) != 1 {
			return false
		}
		u, e := url.Parse(values[0])
		if e != nil || u.Scheme != scheme || !strings.EqualFold(u.Host, r.Host) || u.User != nil || key == "Origin" && values[0] != scheme+"://"+r.Host {
			return false
		}
		found = true
	}
	return found
}
func (a *upgradeAPI) serve(w http.ResponseWriter, r *http.Request, action string) {
	if err := r.Context().Err(); err != nil {
		upgradeError(w, 503, "ERR_OPERATION_TIMEOUT")
		return
	}
	if action == "status" {
		// GET/status is strictly read-only with respect to manual locks: never
		// automatically clears failed_manual_required locks. Only the local root
		// CLI with an explicit expected --job may clear a targeted lock.
		writeJSON(w, 200, a.snapshot(r.URL.Query().Get("job_id")))
		return
	}
	if !a.enabled {
		upgradeError(w, 503, "ERR_UPGRADE_EXECUTION_DISABLED")
		return
	}
	// Local enablement gate: capability enabled on this build still requires a
	// valid root-only enablement credential matching live upgrader+init SHA-256.
	// Auth already passed above (401 for anonymous); failures here are 503 with
	// zero disk writes and zero task creation. Checked BEFORE controller==nil /
	// trust-anchor / manual-lock short-circuits so arm64 without credential always
	// answers ERR_LOCAL_ENABLEMENT_REQUIRED rather than controller-disabled.
	if platformExecutionEnabled {
		if err := a.verifyLocalEnablement(); err != nil {
			upgradeError(w, 503, "ERR_LOCAL_ENABLEMENT_REQUIRED")
			return
		}
	}
	if a.controller == nil {
		upgradeError(w, 503, "ERR_UPGRADE_EXECUTION_DISABLED")
		return
	}
	if !a.trusted {
		upgradeError(w, 503, "ERR_TRUST_ANCHOR_UNCONFIGURED")
		return
	}
	if !sameOrigin(r) {
		upgradeError(w, 403, "ERR_ORIGIN")
		return
	}
	job := r.Header.Get("X-Operation-ID")
	if !opaqueID.MatchString(job) || len(r.Header.Values("X-Operation-ID")) != 1 {
		upgradeError(w, 400, "ERR_OPERATION_ID")
		return
	}
	// Never auto-clear manual locks from web/authenticated HTTP paths; manual
	// recovery locks stay sticky until a local root CLI targeted clear.
	view := a.snapshot("")
	if view.Phase == "failed_manual_required" || view.Phase == "unknown" || a.journal == nil {
		// Production admission contract maps mutex conflict/manual lock to 409;
		// legacy VM/in-process controllers keep their historical 423 seam.
		_, isProdAdmission := a.controller.(productionAdmissionController)
		if isProdAdmission && platformExecutionEnabled {
			upgradeError(w, 409, "ERR_MANUAL_REQUIRED")
		} else {
			upgradeError(w, 423, "ERR_MANUAL_REQUIRED")
		}
		return
	}
	now := time.Now()
	if a.clock != nil {
		now = a.clock()
	}
	cookie := ""
	if c, e := r.Cookie(auth.CookieName); e == nil {
		cookie = c.Value
	}
	session := sha256.Sum256([]byte(r.Header.Get("Authorization") + "\x00" + cookie))
	target := r.Header.Get("X-Upgrade-Target")
	if action == "prepare-token" {
		op := r.Header.Get("X-Upgrade-Action")
		if !((op == "upgrade" || op == "offline") && digestPattern.MatchString(target) || op == "rollback" && opaqueID.MatchString(target)) {
			upgradeError(w, 400, "ERR_TARGET")
			return
		}
		if view.Phase != "idle" && !finished(view.Phase) || a.snapshot(job).Phase != "unknown" {
			upgradeError(w, 409, "ERR_BUSY")
			return
		}
		token := nonce()
		a.mu.Lock()
		if a.tokens == nil {
			a.tokens = map[string]confirmation{}
		}
		for k, c := range a.tokens {
			if !now.Before(c.expires) {
				delete(a.tokens, k)
			} else if c.job == job {
				a.mu.Unlock()
				upgradeError(w, 409, "ERR_DUPLICATE")
				return
			}
		}
		a.tokens[token] = confirmation{session, op, target, Version, job, now.Add(5 * time.Minute)}
		a.mu.Unlock()
		writeJSON(w, 200, map[string]string{"confirm_token": token, "job_id": job})
		return
	}
	token := r.Header.Get("X-Confirm-Token")
	a.mu.Lock()
	c, ok := a.tokens[token]
	delete(a.tokens, token)
	a.mu.Unlock()
	if !ok || c.job != job || c.session != session || c.action != action || c.target != target || c.version != Version || !now.Before(c.expires) {
		upgradeError(w, 403, "ERR_CONFIRMATION")
		return
	}
	if !a.busy.CompareAndSwap(false, true) {
		upgradeError(w, 409, "ERR_BUSY")
		return
	}
	defer a.busy.Store(false)
	_, isProdAdmission := a.controller.(productionAdmissionController)
	// Production admission defers the operations.json preparing reservation
	// into the seller's exclusive vault lock AFTER the in-lock D6 recheck and
	// before ANY persistent write; non-production paths reserve immediately.
	deferProdReserve := isProdAdmission && platformExecutionEnabled
	var reserveJournal func() (bool, error)
	if deferProdReserve {
		reserveJournal = func() (bool, error) {
			if a.journal == nil {
				return false, errors.New("upgrade journal unavailable")
			}
			return a.journal.reserveErr(job)
		}
	} else {
		if ok, rerr := a.journal.reserveErr(job); rerr != nil {
			upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
			return
		} else if !ok {
			upgradeError(w, 409, "ERR_BUSY")
			return
		}
	}
	// abortPreparing unifies cleanup of `preparing` reserved placeholders on
	// reject / failure paths in a SINGLE WithOpsLock transaction (including
	// single-lock compensation of stranded preparing on write failure — NO
	// second lock acquisition). ANY persistence error returns non-nil and maps
	// strictly to HTTP 503 (never 409/400).
	abortPreparing := func(terminalPhase string) error {
		return a.journal.finishPreparing(job, terminalPhase)
	}
	var parts map[string][]byte
	if action == "offline" {
		var status int
		parts, status = readBundle(w, r)
		if status != 0 {
			if cerr := abortPreparing("aborted_recovered"); cerr != nil {
				upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
				return
			}
			upgradeError(w, status, "ERR_BUNDLE")
			return
		}
		digestBytes := sha256.Sum256(parts["binary"])
		if hex.EncodeToString(digestBytes[:]) != target {
			if cerr := abortPreparing("aborted_recovered"); cerr != nil {
				upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
				return
			}
			upgradeError(w, 400, "ERR_DIGEST")
			return
		}
	}
	if pc, ok := a.controller.(productionAdmissionController); ok {
		// Production admission owns the 202 response (including full body
		// write/flush and post-flush grace tightening). Never write a second
		// response here.
		if platformExecutionEnabled {
			var res upgrade.ProdAdmitResult
			if rc, ok := a.controller.(productionReserveController); ok && reserveJournal != nil {
				res = rc.acceptProductionWithReserve(w, r, c.job, action, target, hex.EncodeToString(session[:]), parts, a.verifyLocalEnablement, reserveJournal)
			} else {
				if reserveJournal != nil {
					if ok, rerr := reserveJournal(); rerr != nil {
						upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
						return
					} else if !ok {
						upgradeError(w, 409, "ERR_BUSY")
						return
					}
				}
				res = pc.acceptProduction(w, r, c.job, action, target, hex.EncodeToString(session[:]), parts, a.verifyLocalEnablement)
			}
			if res.Status == 202 || res.Committed {
				return
			}
			if res.LeavePreparing {
				if cerr := abortPreparing("failed_manual_required"); cerr != nil {
					upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
					return
				}
			} else {
				if cerr := abortPreparing("aborted_rejected"); cerr != nil {
					upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
					return
				}
			}
			if res.ErrorCode == "" {
				res.ErrorCode = "ERR_BUSY"
			}
			upgradeError(w, res.Status, res.ErrorCode)
			return
		}
		// platformExecutionEnabled is false only on non-arm64/test builds; keep
		// the admission seam disabled there so visible transitional tests can
		// still exercise journal rejection.
		if cerr := abortPreparing("aborted_rejected"); cerr != nil {
			upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
			return
		}
		upgradeError(w, 409, "ERR_BUSY")
		return
	}
	if lc, ok := a.controller.(legacyUpgradeController); ok {
		if !lc.accept(c.job, action, target, parts) {
			if cerr := abortPreparing("aborted_rejected"); cerr != nil {
				upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
				return
			}
			upgradeError(w, 409, "ERR_BUSY")
			return
		}
		writeJSON(w, 202, map[string]string{"job_id": c.job})
		return
	}
	if cerr := abortPreparing("aborted_rejected"); cerr != nil {
		upgradeError(w, 503, "ERR_OPERATION_UNKNOWN")
		return
	}
	upgradeError(w, 503, "ERR_UPGRADE_EXECUTION_DISABLED")
}

// manualFailureClearer is implemented by controllers that support local manual
// failure clearing (e.g. ProdMachineController).
type manualFailureClearer interface {
	ClearManualFailureForJob(expectedJob string) error
}

// clearManualFailure performs controller manual-failure clearing and then, in
// the same logical operation, unlocks the persisted operations journal manual
// lock (failed_manual_required -> aborted_recovered keeping ID anti-replay) so
// new requests can enter acceptance after clear and stay aligned across restart.
func (a *upgradeAPI) clearManualFailure(expectedJob ...string) error {
	if len(expectedJob) != 1 || !opaqueID.MatchString(expectedJob[0]) {
		return errors.New("manual failure clear requires exactly one explicit 32-hex expected job id")
	}
	if a.controller == nil || a.journal == nil {
		return errors.New("manual failure clear unavailable")
	}
	cl, ok := a.controller.(manualFailureClearer)
	if !ok {
		return errors.New("controller does not support ClearManualFailure")
	}
	if err := cl.ClearManualFailureForJob(expectedJob[0]); err != nil {
		return err
	}
	if err := a.journal.clearManualLock(expectedJob...); err != nil {
		return fmt.Errorf("controller manual failure cleared but journal unlock failed: %w", err)
	}
	return nil
}

const overhead = 256 << 10
const bundleLimit = 64<<20 + 64<<10 + 4<<10 + 8<<10 + overhead

type countedBody struct {
	io.Reader
	n int64
}

func (c *countedBody) Read(p []byte) (int, error) {
	n, e := c.Reader.Read(p)
	c.n += int64(n)
	return n, e
}
func readBundle(w http.ResponseWriter, r *http.Request) (map[string][]byte, int) {
	if r.ContentLength > bundleLimit {
		return nil, 413
	}
	mt, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || mt != "multipart/form-data" || params["boundary"] == "" || r.Header.Get("Content-Encoding") != "" {
		return nil, 400
	}
	body := &countedBody{Reader: http.MaxBytesReader(w, r.Body, bundleLimit)}
	reader := multipart.NewReader(body, params["boundary"])
	limits := map[string]int64{
		"binary": 64 << 20, "manifest": 64 << 10, "signature": 4 << 10,
		"recovery_auth": 64 << 10, "recovery_auth_sig": 4 << 10,
	}
	parts := map[string][]byte{}
	var payload int64
	failure := func(err error) (map[string][]byte, int) {
		var large *http.MaxBytesError
		if errors.As(err, &large) || errors.Is(err, multipart.ErrMessageTooLarge) || body.n-payload > overhead {
			return nil, 413
		}
		return nil, 400
	}
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return failure(err)
		}
		name := part.FormName()
		limit := limits[name]
		if limit == 0 || parts[name] != nil || part.Header.Get("Content-Encoding") != "" || part.Header.Get("Content-Transfer-Encoding") != "" {
			return nil, 400
		}
		data, err := io.ReadAll(io.LimitReader(part, limit+1))
		size := int64(len(data))
		payload += size
		if size > limit || body.n-payload > overhead+4096 {
			return nil, 413
		}
		if err != nil || size == 0 {
			return failure(err)
		}
		parts[name] = data
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return failure(err)
	}
	if body.n-payload > overhead {
		return nil, 413
	}
	// Offline bundles MUST include the complete paired set: signed recovery
	// authorization + its signature are required alongside binary/manifest/
	// signature; missing either half (legacy 3-part bundle) is 400 ERR_BUNDLE.
	if len(parts) != 5 {
		return nil, 400
	}
	for _, req := range []string{"binary", "manifest", "signature", "recovery_auth", "recovery_auth_sig"} {
		if len(parts[req]) == 0 {
			return nil, 400
		}
	}
	return parts, 0
}
