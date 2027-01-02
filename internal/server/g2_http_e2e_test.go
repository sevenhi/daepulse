//go:build linux && !daepulse_vm_harness

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/upgrade"
)

type g2HTTPCall struct {
	job, action, target, session, origin string
	parts                                map[string][]byte
	originOK                             bool
	authenticated                        bool
}

type g2HTTPProdController struct {
	mu              sync.Mutex
	view            upgradeStatus
	calls           []g2HTTPCall
	reserveCalls    int
	reserveErr      error
	acceptStatus    int
	acceptCode      string
	acceptCommitted bool
}

func (c *g2HTTPProdController) status(string) upgradeStatus { return c.view }

func (c *g2HTTPProdController) record(job, action, target, session string, parts map[string][]byte, r *http.Request, reserve func() (bool, error)) upgrade.ProdAdmitResult {
	c.mu.Lock()
	c.calls = append(c.calls, g2HTTPCall{
		job: job, action: action, target: target, session: session,
		origin: r.Header.Get("Origin"), parts: parts,
		originOK: sameOrigin(r), authenticated: r.Header.Get("Authorization") != "",
	})
	c.mu.Unlock()
	if reserve != nil {
		c.mu.Lock()
		c.reserveCalls++
		c.mu.Unlock()
		ok, err := reserve()
		if err != nil {
			return upgrade.ProdAdmitResult{Status: 503, ErrorCode: "ERR_OPERATION_UNKNOWN"}
		}
		if !ok {
			return upgrade.ProdAdmitResult{Status: 409, ErrorCode: "ERR_BUSY"}
		}
	}
	return upgrade.ProdAdmitResult{Status: 202, Committed: true}
}

func (c *g2HTTPProdController) acceptProduction(w http.ResponseWriter, r *http.Request, job, action, target, session string, parts map[string][]byte, checkEnablement func() error) upgrade.ProdAdmitResult {
	return c.acceptProductionWithReserve(w, r, job, action, target, session, parts, checkEnablement, nil)
}

func (c *g2HTTPProdController) acceptProductionWithReserve(w http.ResponseWriter, r *http.Request, job, action, target, session string, parts map[string][]byte, checkEnablement func() error, reserve func() (bool, error)) upgrade.ProdAdmitResult {
	res := c.record(job, action, target, session, parts, r, reserve)
	if res.Status == 202 {
		body, _ := json.Marshal(map[string]string{"job_id": job, "executor_id": strings.Repeat("1", 32)})
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(202)
		_, _ = w.Write(body)
	}
	return res
}

func g2NewOpsDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "ops")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	st, err := InitFirstInstallOpsAt(dir, uint32(os.Geteuid()), 1)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	return dir
}

type g2HTTPEnv struct {
	t      *testing.T
	admin  string
	mux    *http.ServeMux
	api    *upgradeAPI
	ctrl   *g2HTTPProdController
	server *Server
}

func newG2HTTPEnv(t *testing.T) *g2HTTPEnv {
	t.Helper()
	savedCap := platformExecutionEnabled
	platformExecutionEnabled = true
	t.Cleanup(func() { platformExecutionEnabled = savedCap })
	savedDir := productionOpsTestDir
	productionOpsTestDir = g2NewOpsDir(t)
	t.Cleanup(func() { productionOpsTestDir = savedDir })

	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.AdminToken = "test-admin-g2-e2e"
	st, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, st, nil)
	t.Cleanup(func() { s.Close() })
	ctrl := &g2HTTPProdController{view: upgradeStatus{Phase: "idle", From: Version}}
	a := buildProductionUpgradeAPI()
	a.enabled = true
	a.trusted = true
	a.checkEnablement = func() error { return nil }
	a.controller = ctrl
	mux := http.NewServeMux()
	s.mountUpgrade(mux, a)
	return &g2HTTPEnv{t: t, admin: "Bearer " + cfg.Auth.AdminToken, mux: mux, api: a, ctrl: ctrl, server: s}
}

func (e *g2HTTPEnv) request(action, job string, headers map[string]string, body []byte, contentType string, withAuth, withOrigin bool) *httptest.ResponseRecorder {
	e.t.Helper()
	method := http.MethodPost
	if action == "status" {
		method = http.MethodGet
	}
	var rd *bytes.Reader
	if body == nil {
		rd = bytes.NewReader(nil)
	} else {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(method, "https://panel.test"+upgradePath+"/"+action, rd)
	if withAuth {
		r.Header.Set("Authorization", e.admin)
	}
	if withOrigin {
		r.Header.Set("Origin", "https://panel.test")
		r.Header.Set("X-Upgrade-Request", "1")
	}
	if job != "" {
		r.Header.Set("X-Operation-ID", job)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, r)
	return w
}

func (e *g2HTTPEnv) prepareToken(action, job, op, target string) string {
	e.t.Helper()
	headers := map[string]string{
		"X-Upgrade-Action": op,
		"X-Upgrade-Target": target,
	}
	w := e.request("prepare-token", job, headers, nil, "", true, true)
	if w.Code != 200 {
		e.t.Fatalf("prepare-token action=%s job=%s got %d: %s", op, job, w.Code, w.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		e.t.Fatal(err)
	}
	if body["confirm_token"] == "" || body["job_id"] != job {
		e.t.Fatalf("unexpected prepare-token body: %v", body)
	}
	return body["confirm_token"]
}

func g2BundleBody(t *testing.T, parts [][2][]byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		fw, err := mw.CreateFormFile(string(p[0]), string(p[0]))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(p[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

func TestG2HTTPProductionWiringOnlineOfflineRollbackTo202(t *testing.T) {
	expectedSession := func(admin string) string {
		sum := sha256.Sum256([]byte(admin + "\x00"))
		return hex.EncodeToString(sum[:])
	}
	checkCall := func(t *testing.T, env *g2HTTPEnv, wantAction, wantJob, wantTarget string) g2HTTPCall {
		t.Helper()
		env.ctrl.mu.Lock()
		defer env.ctrl.mu.Unlock()
		if len(env.ctrl.calls) != 1 {
			t.Fatalf("controller calls = %d, want 1", len(env.ctrl.calls))
		}
		c := env.ctrl.calls[0]
		if c.action != wantAction || c.job != wantJob || c.target != wantTarget {
			t.Fatalf("controller call = %+v, want action=%s job=%s target=%s", c, wantAction, wantJob, wantTarget)
		}
		if len(c.session) != 64 || c.session != expectedSession(env.admin) {
			t.Fatalf("session = %q (len %d), want server 64-hex session", c.session, len(c.session))
		}
		if !opaqueID.MatchString(c.job) || len(c.job) != 32 {
			t.Fatalf("job = %q not 32-hex", c.job)
		}
		if !c.originOK || !c.authenticated || c.origin != "https://panel.test" {
			t.Fatalf("controller did not receive truthful auth/origin: %+v", c)
		}
		if env.ctrl.reserveCalls != 1 {
			t.Fatalf("reserve calls = %d, want 1", env.ctrl.reserveCalls)
		}
		// Journal must have reserved this job as preparing inside production admission.
		st, err := OpenOpsStoreAt(productionOpsTestDir, uint32(os.Geteuid()))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := st.Load()
		st.Close()
		if err != nil || doc.Phases[wantJob] != "preparing" {
			t.Fatalf("operations journal after 202 = %+v err=%v", doc, err)
		}
		return c
	}

	t.Run("online", func(t *testing.T) {
		env := newG2HTTPEnv(t)
		job := strings.Repeat("1", 32)
		target := strings.Repeat("a", 64)
		token := env.prepareToken("upgrade", job, "upgrade", target)
		headers := map[string]string{
			"X-Upgrade-Action": "upgrade",
			"X-Upgrade-Target": target,
			"X-Confirm-Token":  token,
		}
		w := env.request("upgrade", job, headers, nil, "", true, true)
		if w.Code != 202 || !strings.Contains(w.Body.String(), job) {
			t.Fatalf("online 202 expected, got %d: %s", w.Code, w.Body.String())
		}
		c := checkCall(t, env, "upgrade", job, target)
		if c.parts != nil {
			t.Fatalf("online path must not carry offline parts: %v", c.parts)
		}
	})

	t.Run("offline", func(t *testing.T) {
		env := newG2HTTPEnv(t)
		job := strings.Repeat("2", 32)
		binary := []byte("ELF-PANEL-BINARY-\x00\x01\x02")
		parts := [][2][]byte{
			{[]byte("binary"), binary},
			{[]byte("manifest"), []byte(`{"tag":"v0.4.1"}`)},
			{[]byte("signature"), []byte("sig")},
			{[]byte("recovery_auth"), []byte("rec-auth")},
			{[]byte("recovery_auth_sig"), []byte("rec-sig")},
		}
		sum := sha256.Sum256(binary)
		target := hex.EncodeToString(sum[:])
		token := env.prepareToken("offline", job, "offline", target)
		body, contentType := g2BundleBody(t, parts)
		headers := map[string]string{
			"X-Upgrade-Action": "offline",
			"X-Upgrade-Target": target,
			"X-Confirm-Token":  token,
		}
		w := env.request("offline", job, headers, body, contentType, true, true)
		if w.Code != 202 || !strings.Contains(w.Body.String(), job) {
			t.Fatalf("offline 202 expected, got %d: %s", w.Code, w.Body.String())
		}
		c := checkCall(t, env, "offline", job, target)
		if len(c.parts) != 5 {
			t.Fatalf("offline parts count = %d, want 5", len(c.parts))
		}
		for _, p := range parts {
			if !bytes.Equal(c.parts[string(p[0])], p[1]) {
				t.Fatalf("offline part %s mismatch: %q", p[0], c.parts[string(p[0])])
			}
		}
	})

	t.Run("manual_rollback", func(t *testing.T) {
		env := newG2HTTPEnv(t)
		job := strings.Repeat("3", 32)
		backupJob := strings.Repeat("4", 32)
		token := env.prepareToken("rollback", job, "rollback", backupJob)
		headers := map[string]string{
			"X-Upgrade-Action": "rollback",
			"X-Upgrade-Target": backupJob,
			"X-Confirm-Token":  token,
		}
		w := env.request("rollback", job, headers, nil, "", true, true)
		if w.Code != 202 || !strings.Contains(w.Body.String(), job) {
			t.Fatalf("rollback 202 expected, got %d: %s", w.Code, w.Body.String())
		}
		c := checkCall(t, env, "rollback", job, backupJob)
		if c.parts != nil {
			t.Fatalf("rollback must not carry offline parts: %v", c.parts)
		}
	})
}

func TestG2HTTPTruthfulAuthAndOriginRejection(t *testing.T) {
	env := newG2HTTPEnv(t)
	job := strings.Repeat("5", 32)
	target := strings.Repeat("b", 64)
	token := env.prepareToken("upgrade", job, "upgrade", target)
	headers := map[string]string{
		"X-Upgrade-Action": "upgrade",
		"X-Upgrade-Target": target,
		"X-Confirm-Token":  token,
	}

	// Authentication failure: 401 and controller never invoked.
	w := env.request("upgrade", job, headers, nil, "", false, true)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "ERR_ADMIN_REQUIRED") {
		t.Fatalf("unauth = %d %s", w.Code, w.Body.String())
	}
	// Same-origin failure: 403 and controller never invoked; token remains
	// unconsumed because rejection is before confirmation/ticket handling.
	w = env.request("upgrade", job, headers, nil, "", true, false)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "ERR_ORIGIN") {
		t.Fatalf("bad origin = %d %s", w.Code, w.Body.String())
	}
	w = env.request("upgrade", job, map[string]string{
		"X-Upgrade-Action":  "upgrade",
		"X-Upgrade-Target":  target,
		"X-Confirm-Token":   token,
		"Origin":            "https://evil.invalid",
		"X-Upgrade-Request": "1",
	}, nil, "", true, false)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "ERR_ORIGIN") {
		t.Fatalf("wrong origin = %d %s", w.Code, w.Body.String())
	}
	env.ctrl.mu.Lock()
	calls, reserves := len(env.ctrl.calls), env.ctrl.reserveCalls
	env.ctrl.mu.Unlock()
	if calls != 0 || reserves != 0 {
		t.Fatalf("controller invoked on rejected auth/origin: calls=%d reserves=%d", calls, reserves)
	}
	// Local enablement failure is also 503 before controller.
	env.api.checkEnablement = func() error { return os.ErrNotExist }
	w = env.request("prepare-token", strings.Repeat("6", 32), map[string]string{
		"X-Upgrade-Action": "upgrade",
		"X-Upgrade-Target": strings.Repeat("c", 64),
	}, nil, "", true, true)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "ERR_LOCAL_ENABLEMENT_REQUIRED") {
		t.Fatalf("enablement failure = %d %s", w.Code, w.Body.String())
	}
}

func TestG2HTTPOfflineMissingRecoveryPair400ERRBundle(t *testing.T) {
	for _, tc := range []struct {
		name  string
		parts [][2][]byte
	}{
		{"legacy_three_parts", [][2][]byte{
			{[]byte("binary"), []byte("BIN")},
			{[]byte("manifest"), []byte("MAN")},
			{[]byte("signature"), []byte("SIG")},
		}},
		{"missing_recovery_sig", [][2][]byte{
			{[]byte("binary"), []byte("BIN")},
			{[]byte("manifest"), []byte("MAN")},
			{[]byte("signature"), []byte("SIG")},
			{[]byte("recovery_auth"), []byte("A")},
		}},
		{"missing_recovery_auth", [][2][]byte{
			{[]byte("binary"), []byte("BIN")},
			{[]byte("manifest"), []byte("MAN")},
			{[]byte("signature"), []byte("SIG")},
			{[]byte("recovery_auth_sig"), []byte("AS")},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newG2HTTPEnv(t)
			job := strings.Repeat("7", 32)
			sum := sha256.Sum256([]byte("BIN"))
			target := hex.EncodeToString(sum[:])
			token := env.prepareToken("offline", job, "offline", target)
			body, ct := g2BundleBody(t, tc.parts)
			w := env.request("offline", job, map[string]string{
				"X-Upgrade-Action": "offline",
				"X-Upgrade-Target": target,
				"X-Confirm-Token":  token,
			}, body, ct, true, true)
			if w.Code != 400 || !strings.Contains(w.Body.String(), "ERR_BUNDLE") {
				t.Fatalf("%s got %d: %s", tc.name, w.Code, w.Body.String())
			}
			env.ctrl.mu.Lock()
			calls, reserves := len(env.ctrl.calls), env.ctrl.reserveCalls
			env.ctrl.mu.Unlock()
			if calls != 0 || reserves != 0 {
				t.Fatalf("%s invoked controller despite malformed bundle: calls=%d reserves=%d", tc.name, calls, reserves)
			}
		})
	}
}

func TestG2ClearManualLockTargetedPreservesOtherManual(t *testing.T) {
	dir, uid := setupItem4OpsDir(t)
	prodOpen := func() (*ProductionOpsStore, error) { return OpenOpsStoreAt(dir, uid) }
	s := &operationStore{prodOpen: prodOpen}
	job1 := strings.Repeat("8", 32)
	job2 := strings.Repeat("9", 32)
	seed := func() {
		t.Helper()
		if _, err := s.update(func(o *operations) bool {
			o.Phases[job1] = "failed_manual_required"
			o.Phases[job2] = "failed_manual_required"
			o.Last = job1
			return true
		}); err != nil {
			t.Fatal(err)
		}
	}
	seed()
	if err := s.clearManualLock(strings.Repeat("a", 32)); err == nil {
		t.Fatal("wrong expected job must fail")
	}
	seed()
	if err := s.clearManualLock(job1); err != nil {
		t.Fatalf("targeted clear failed: %v", err)
	}
	st, err := OpenOpsStoreAt(dir, uid)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := st.Load()
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	if doc.Phases[job1] != "aborted_recovered" || doc.Phases[job2] != "failed_manual_required" {
		t.Fatalf("targeted clear did not preserve other manual lock: %v", doc.Phases)
	}
	obs, err := (&operationStore{prodOpen: prodOpen}).observe(upgradeStatus{Phase: "idle"})
	if err != nil || !obs.locked() {
		t.Fatalf("remaining manual lock must stay locked: %+v err=%v", obs, err)
	}
}

// Mirror of the upgrade vault's canonical idle record (same JSON field order)
// used only to prepare a clean-idle fixture for the real production controller.
type g2VaultProcess struct {
	Boot       string
	PID, Ticks int64
}
type g2VaultFileID struct{ Dev, Ino uint64 }
type g2VaultExecutor struct {
	Proc g2VaultProcess
	UUID string
}
type g2VaultBaseline struct {
	Dae    g2VaultProcess
	Config [4]string
	Listen string
}
type g2VaultProof struct {
	Raw, Sig             []byte
	Version, SHA, Commit string
}
type g2VaultRecord struct {
	Started                            g2VaultProcess
	Restore                            g2VaultFileID
	Checksum                           string
	Phase, Resume                      string
	Job, Nonce, Action                 string
	ManualJob                          string `json:"manual_job,omitempty"`
	Worker                             g2VaultExecutor
	History                            []string
	Attempts                           int
	Parent                             g2VaultProcess
	Until, StopAfter, BootUntil        time.Time
	Base                               g2VaultBaseline
	Old, Next                          g2VaultProof
	Original, Stage, Ack, Backup, Live g2VaultFileID
}

func g2WriteCleanIdleVault(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(filepath.Dir(dir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	rec := g2VaultRecord{Phase: "idle"}
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	rec.Checksum = hex.EncodeToString(sum[:])
	stateRaw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "upgrade-state.json")
	if err := os.WriteFile(statePath, stateRaw, 0600); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(statePath, &st); err != nil {
		t.Fatal(err)
	}
	idRaw, err := json.Marshal(g2VaultFileID{Dev: uint64(st.Dev), Ino: st.Ino})
	if err != nil {
		t.Fatal(err)
	}
	wh := sha256.Sum256(append(idRaw, stateRaw...))
	lockPath := filepath.Join(dir, "upgrade.lock")
	if err := os.WriteFile(lockPath, []byte(hex.EncodeToString(wh[:])), 0600); err != nil {
		t.Fatal(err)
	}
}

// TestG2HTTPRealProductionWiringReachesAdmitProduction exercises the real
// production wiring returned by buildProductionUpgradeAPI. No stand-in
// controller is installed: HTTP prepare-token and upgrade go through
// prodServerController.acceptProductionWithReserve ->
// upgrade.NewProdMachineController -> ProdMachineController.AdmitProduction.
// With no signed floor material staged, the real admission rejects 409
// ERR_BUSY (never a fabricated 202), proving the request reached the real
// production admission path.
func TestG2HTTPRealProductionWiringReachesAdmitProduction(t *testing.T) {
	savedCap := platformExecutionEnabled
	savedPaths := prodVaultCleanIdlePaths
	savedOps := productionOpsTestDir
	savedLocal := localEnablementPaths
	t.Cleanup(func() {
		platformExecutionEnabled = savedCap
		prodVaultCleanIdlePaths = savedPaths
		productionOpsTestDir = savedOps
		localEnablementPaths = savedLocal
	})
	platformExecutionEnabled = true
	productionOpsTestDir = g2NewOpsDir(t)
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	vaultDir := filepath.Join(base, "vault")
	g2WriteCleanIdleVault(t, vaultDir)
	prodVaultCleanIdlePaths = func() upgrade.ProductionPaths {
		return upgrade.ProductionPaths{
			VaultDir:         vaultDir,
			Enablement:       filepath.Join(base, "enablement.json"),
			PanelBin:         filepath.Join(base, "bin", "daepulse"),
			Upgrader:         filepath.Join(base, "daepulse-upgrader"),
			InitScript:       filepath.Join(base, "daepulse-upgrader.init"),
			MaterialDir:      filepath.Join(base, "material"),
			FloorMaterialDir: filepath.Join(base, "material-0.4.0"),
		}
	}
	if stv, serr := upgrade.NewProdMachineController(prodVaultCleanIdlePaths()).SnapshotRO(); serr != nil || stv.Phase != "idle" {
		t.Fatalf("clean idle vault fixture unreadable by real controller: status=%+v err=%v", stv, serr)
	}

	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.AdminToken = "test-admin-g2-e2e"
	st, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, st, nil)
	t.Cleanup(func() { s.Close() })
	a := buildProductionUpgradeAPI()
	if _, ok := a.controller.(prodServerController); !ok {
		t.Fatalf("production wiring controller = %T, want prodServerController", a.controller)
	}
	a.enabled = true
	a.trusted = true
	a.checkEnablement = func() error { return nil }
	mux := http.NewServeMux()
	s.mountUpgrade(mux, a)

	admin := "Bearer " + cfg.Auth.AdminToken
	job := strings.Repeat("a", 32)
	target := strings.Repeat("b", 64)
	send := func(action string, headers map[string]string) *httptest.ResponseRecorder {
		method := http.MethodPost
		r := httptest.NewRequest(method, "https://panel.test"+upgradePath+"/"+action, nil)
		r.Header.Set("Authorization", admin)
		r.Header.Set("Origin", "https://panel.test")
		r.Header.Set("X-Upgrade-Request", "1")
		r.Header.Set("X-Operation-ID", job)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	wp := send("prepare-token", map[string]string{
		"X-Upgrade-Action": "upgrade",
		"X-Upgrade-Target": target,
	})
	if wp.Code != 200 {
		t.Fatalf("real production prepare-token status=%d body=%s", wp.Code, wp.Body.String())
	}
	var prep map[string]string
	if err := json.Unmarshal(wp.Body.Bytes(), &prep); err != nil || prep["confirm_token"] == "" {
		t.Fatalf("real production prepare-token body=%s err=%v", wp.Body.String(), err)
	}
	w := send("upgrade", map[string]string{
		"X-Upgrade-Action": "upgrade",
		"X-Upgrade-Target": target,
		"X-Confirm-Token":  prep["confirm_token"],
	})
	if w.Code == 202 || w.Code != 409 || !strings.Contains(w.Body.String(), "ERR_BUSY") {
		t.Fatalf("real production admission without material must reject 409 ERR_BUSY (never stand-in 202): got %d %s", w.Code, w.Body.String())
	}
	// The real path did not fabricate or leave a preparing transaction.
	ops, err := OpenOpsStoreAt(productionOpsTestDir, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ops.Load()
	ops.Close()
	if err != nil {
		t.Fatal(err)
	}
	if ph := doc.Phases[job]; ph == "preparing" {
		t.Fatalf("rejected real admission left preparing phase: %v", doc.Phases)
	}
	// Vault remains the untouched clean-idle fixture.
	if _, err := os.Stat(filepath.Join(vaultDir, "failed-"+strings.Repeat("2", 32))); !os.IsNotExist(err) {
		t.Fatalf("rejected real admission created unexpected seal: %v", err)
	}
}
