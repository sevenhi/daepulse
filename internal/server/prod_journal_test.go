//go:build linux && !daepulse_vm_harness

package server

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
)

// TestProdJournalAcceptFalseChain covers the A2-2 transitional boundary:
// prodServerController.accept=false with production journal (ProductionOpsStore):
//   - HTTP 409 (never 202)
//   - aborted_rejected persisted in operations.json retaining ID (anti-replay)
//   - busy released (no stuck preparing/locked state)
//   - replay of the same X-Operation-ID rejected (409 on reserve / 403 token)
//   - simulated journal save failure -> HTTP 503 with NO leftover preparing
func TestProdJournalAcceptFalseChain(t *testing.T) {
	tmpRoot := t.TempDir()
	_ = os.Chmod(tmpRoot, 0700)
	dir := filepath.Join(tmpRoot, "ops")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	st, err := InitFirstInstallOpsAt(dir, uid, 1)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	savedTestDir := productionOpsTestDir
	productionOpsTestDir = dir
	defer func() { productionOpsTestDir = savedTestDir }()

	cfg := config.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Auth.AdminToken = "{{SECRET_omr4ebsr}}}"
	stateDB, err := state.Open(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, stateDB, nil)
	defer s.Close()

	// Build API via production wiring, then isolate controller status to idle
	// (vault absent) and enable local-enablement gate via injected checker.
	a := buildProductionUpgradeAPI()
	if a.journal == nil || a.journal.prodOpen == nil {
		t.Fatal("production API did not wire production journal")
	}
	a.enabled = true
	a.trusted = true
	savedCap := platformExecutionEnabled
	platformExecutionEnabled = false
	defer func() { platformExecutionEnabled = savedCap }()
	a.controller = idleStatusController{prodServerController{}}
	mux := http.NewServeMux()
	s.mountUpgrade(mux, a)

	admin := "Bearer " + cfg.Auth.AdminToken
	target := strings.Repeat("a", 64)
	sendReq := func(path, job, token string, extra map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://panel.test"+upgradePath+"/"+path, nil)
		r.Header.Set("Authorization", admin)
		r.Header.Set("Origin", "https://panel.test")
		r.Header.Set("X-Upgrade-Request", "1")
		r.Header.Set("X-Operation-ID", job)
		r.Header.Set("X-Upgrade-Action", "upgrade")
		r.Header.Set("X-Upgrade-Target", target)
		if token != "" {
			r.Header.Set("X-Confirm-Token", token)
		}
		for k, v := range extra {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	prepareAndRunAllowReject := func(job string) *httptest.ResponseRecorder {
		p := sendReq("prepare-token", job, "", nil)
		if p.Code != 200 {
			return p // rejected before token issuance (e.g. anti-replay 409)
		}
		var body map[string]string
		if err := json.Unmarshal(p.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return sendReq("upgrade", job, body["confirm_token"], nil)
	}
	prepareAndRun := func(job string) *httptest.ResponseRecorder {
		p := sendReq("prepare-token", job, "", nil)
		if p.Code != 200 {
			t.Fatalf("prepare-token for job %s got %d: %s", job, p.Code, p.Body.String())
		}
		var body map[string]string
		if err := json.Unmarshal(p.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return sendReq("upgrade", job, body["confirm_token"], nil)
	}

	job1 := "11111111111111111111111111111111"
	w1 := prepareAndRun(job1)
	if w1.Code != 409 || strings.Contains(w1.Body.String(), "202") {
		t.Fatalf("accept=false must return 409, got %d: %s", w1.Code, w1.Body.String())
	}
	doc, err := func() (OpsDocument, error) {
		s, err := OpenOpsStoreAt(dir, uid)
		if err != nil {
			return OpsDocument{}, err
		}
		defer s.Close()
		return s.Load()
	}()
	if err != nil {
		t.Fatalf("load operations.json: %v", err)
	}
	if doc.Phases[job1] != "aborted_rejected" {
		t.Fatalf("expected aborted_rejected persisted for %s, got %v", job1, doc.Phases)
	}
	// Busy released: a DIFFERENT new operation ID can reach prepare-token 200
	// (and also be rejected 409 by accept=false).
	job2 := "22222222222222222222222222222222"
	if w2 := prepareAndRun(job2); w2.Code != 409 {
		t.Fatalf("busy was NOT released after aborted_rejected: second job got %d: %s", w2.Code, w2.Body.String())
	}
	// Replay of same job1 ID: refused (409 from reserve/prepare-token anti-replay
	// or 403 token mismatch, NEVER 200/202), and job1 remains aborted_rejected.
	if wr := prepareAndRunAllowReject(job1); wr.Code != 409 && wr.Code != 403 {
		t.Fatalf("replayed job ID not rejected with 409/403: got %d %s", wr.Code, wr.Body.String())
	}

	// Simulated journal save failure DURING the accept=false -> aborted_rejected
	// observe write: reserve's `preparing` write succeeds, then observe's write
	// fails ONCE -> handler must return 503 and NOT leave stuck `preparing`.
	hookCalls := 0
	a.journal.prodSaveHook = func() error {
		hookCalls++
		if hookCalls == 1 {
			return syscall.EIO // fail ONLY the aborted_rejected persist; cleanup retry succeeds
		}
		return nil
	}
	job3 := "33333333333333333333333333333333"
	w3 := prepareAndRun(job3)
	if w3.Code != 503 {
		t.Fatalf("journal save failure must return 503, got %d: %s", w3.Code, w3.Body.String())
	}
	docAfter, derr := func() (OpsDocument, error) {
		s, err := OpenOpsStoreAt(dir, uid)
		if err != nil {
			return OpsDocument{}, err
		}
		defer s.Close()
		return s.Load()
	}()
	if derr != nil {
		t.Fatalf("reload after failure: %v", derr)
	}
	for id, ph := range docAfter.Phases {
		if ph == "preparing" {
			t.Fatalf("leftover stuck preparing for %s after 503: %v", id, docAfter.Phases)
		}
	}
	if docAfter.Phases[job3] == "failed_manual_required" || docAfter.Phases[job3] == "" && false {
		t.Fatalf("unexpected phase for job3: %s", docAfter.Phases[job3])
	}
	// And subsequent new operations still succeed through to accept=false 409
	// (proving busy was released and journal is healthy).
	a.journal.prodSaveHook = nil
	job4 := "44444444444444444444444444444444"
	if w4 := prepareAndRun(job4); w4.Code != 409 {
		t.Fatalf("journal busy/preparing stuck after 503 failure: job4 got %d %s", w4.Code, w4.Body.String())
	}
	_ = hex.EncodeToString
}

type idleStatusController struct{ prodServerController }

func (idleStatusController) status(string) upgradeStatus {
	return upgradeStatus{Phase: "idle", From: Version}
}
