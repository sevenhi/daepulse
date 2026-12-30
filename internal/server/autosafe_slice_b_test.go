package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/studio"
)

func newSliceBServer(t *testing.T) (*Server, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = dir
	cfg.Auth.AdminToken = "sliceb-admin-token"
	cfg.Auth.ViewerToken = "sliceb-viewer-token"
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, nil)
	t.Cleanup(srv.Close)
	return srv, cfg
}

func sliceBHTTP(t *testing.T, h http.Handler, method, path, token, body string) (int, string) {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}

func sliceBSecretURL() string {
	return "https://" + "secret-user:" + "pw" + "@" + "secret.example/sub?token=SECRET_SUB_TOKEN"
}

func sliceBSecretURI() string {
	return "anytls://" + "secret-user:" + "pw" + "@" + "192.0.2.9:443#SECRET_NODE_NAME"
}

func sliceBBuiltinPolicySeed() quality.Policy {
	p := quality.DefaultPolicy(config.QualityConfig{Enabled: true})
	p.Enabled = true
	p.PublishMode = "auto_safe"
	p.Timezone = "Asia/Shanghai"
	p.ScheduleMode = "interval"
	p.ScheduleIntervalH = 6
	p.ScheduleAnchorHHMM = "02:30"
	p.BlackoutWindows = []string{}
	p.EvidenceTier = quality.EvidenceTierBuiltinReachability
	p.EvidenceTierConfirmed = true
	p.SubStoreURL = sliceBSecretURL()
	return p
}

func TestSliceBReadinessEndpointAuthRedactionAndZeroSideEffects(t *testing.T) {
	srv, cfg := newSliceBServer(t)
	h := srv.Handler()

	// Unauthenticated must be 401; authorized admin and viewer may read.
	if code, _ := sliceBHTTP(t, h, http.MethodGet, "/api/studio/auto-safe/readiness", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated readiness expected 401, got %d", code)
	}
	if code, body := sliceBHTTP(t, h, http.MethodGet, "/api/studio/auto-safe/readiness", cfg.Auth.ViewerToken, ""); code != http.StatusOK {
		t.Fatalf("viewer readiness expected 200, got %d (%s)", code, body)
	}

	polSeed := sliceBBuiltinPolicySeed()
	if err := srv.quality.Store().SavePolicy(polSeed); err != nil {
		t.Fatal(err)
	}
	pol := srv.quality.Store().Policy()
	binding := srv.quality.Store().Binding(quality.FeedNode{SourceID: "src-secret", URI: sliceBSecretURI(), Proto: "anytls", Server: "192.0.2.9", Port: 443, Raw: map[string]any{"type": "anytls", "server": "192.0.2.9", "port": 443}})
	if binding == "" {
		t.Fatal("empty test binding")
	}
	token := srv.quality.Store().HistoryBinding()
	run := quality.QualityRun{ID: "sliceb-readiness-run", Status: "succeeded", Trigger: "schedule"}
	tier, def, tag := quality.BusinessProvenance(pol, binding)
	now := time.Now()
	var windows []quality.BusinessWindow
	for _, at := range []time.Time{now.Add(-2 * time.Hour), now.Add(-time.Hour), now} {
		windows = append(windows, quality.BusinessWindow{
			At: at.Unix(), Status: "ok", Target: "OpenAI", FirstMS: 900,
			Schema: quality.BusinessWindowSchema, EvidenceTier: tier, ProbeRules: quality.ProbeRulesForTier(tier),
			WindowDefinition: def, BindingTag: tag,
		})
	}
	report := &quality.BuiltinReachabilityReport{
		Services: map[string]quality.BuiltinServiceResult{
			"ChatGPT":    {Name: "ChatGPT", Reachable: true, StatusCode: 200, MS: 100, Reason: "ok"},
			"OpenAI":     {Name: "OpenAI", Reachable: true, StatusCode: 401, MS: 100, Reason: "ok"},
			"Gemini":     {Name: "Gemini", Reachable: true, StatusCode: 200, MS: 100, Reason: "ok"},
			"Cloud Code": {Name: "Cloud Code", Reachable: true, StatusCode: 404, MS: 100, Reason: "ok"},
			"Claude":     {Name: "Claude", Reachable: true, StatusCode: 200, MS: 100, Reason: "ok"},
		},
		AllReachable: true, StreamDone: false, CheckedAt: now.Format(time.RFC3339), Capability: quality.BuiltinReachabilityCapabilityNote,
	}
	sc := quality.NodeScore{
		Name: "SECRET_NODE_NAME", RunID: run.ID, Proto: "anytls", Binding: binding, HistoryBinding: token,
		EvidenceTier: quality.EvidenceTierBuiltinReachability, CurrentBusinessObserved: true,
		LastCheckedAt: now.Format(time.RFC3339), Alive: true, CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", ExitHash: "SECRET_EXIT_HASH",
		Identity: "SECRET_IDENTITY", AIReady: true, StreamReady: true, AIStreak: 3, AIRepeat: "passed",
		BuiltinReachability: report, Checks: map[string]bool{"ChatGPT": true, "OpenAI": true, "Gemini": true, "Cloud Code": true, "Claude": true},
		GroupScores: map[string]float64{"ai_service": 95},
		Business:    quality.BusinessHistory{"ai_service": windows},
	}
	sc.RefreshEvidenceWithPolicy(now, pol)
	if err := srv.quality.Store().SaveRun(run, 5); err != nil {
		t.Fatal(err)
	}
	if err := srv.quality.Store().SaveScores(map[string]quality.NodeScore{sc.Name: sc}); err != nil {
		t.Fatal(err)
	}

	revBefore := srv.quality.Store().Revision()
	stateBefore, verBefore := srv.studio.State().Snapshot()

	code, body := sliceBHTTP(t, h, http.MethodGet, "/api/studio/auto-safe/readiness", cfg.Auth.AdminToken, "")
	if code != http.StatusOK {
		t.Fatalf("admin readiness expected 200, got %d (%s)", code, body)
	}
	var got studio.AutoSafeReadiness
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decode readiness: %v (%s)", err, body)
	}
	if !got.ReadOnly || !got.SummaryOnly || got.AuthorizesPublish {
		t.Fatalf("readiness flags wrong: %+v", got)
	}
	if !strings.Contains(got.Notice, "不等于自动发布授权") {
		t.Fatalf("readiness notice must deny authorization: %q", got.Notice)
	}
	if len(got.Items) != 8 {
		t.Fatalf("readiness items=%d want 8", len(got.Items))
	}
	if got.EvidenceTier != quality.EvidenceTierBuiltinReachability || !got.EvidenceTierConfirmed || !strings.Contains(got.EvidenceCapabilityNote, "StreamDone 恒为 false") {
		t.Fatalf("readiness tier disclosure wrong: %+v", got)
	}
	foundMonitorNA := false
	foundBlackoutRecheck := false
	for _, it := range got.Items {
		if it.ID == "monitor_status" && it.Status == "not_applicable" {
			foundMonitorNA = true
		}
		if it.ID == "publish_blackout" && it.Status == "pending_commit_recheck" {
			foundBlackoutRecheck = true
		}
	}
	if !foundMonitorNA || !foundBlackoutRecheck {
		t.Fatalf("expected builtin monitor not_applicable and blackout pending_commit_recheck: %+v", got.Items)
	}
	for _, forbidden := range []string{
		"SECRET_NODE_NAME", "SECRET_EXIT_HASH", "SECRET_IDENTITY", "secret-user", "pw",
		"secret.example", "SECRET_SUB_TOKEN", "http://", "https://", "192.0.2.9", "anytls://", binding, token,
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("readiness response leaked %q: %s", forbidden, body)
		}
	}

	revAfter := srv.quality.Store().Revision()
	stateAfter, verAfter := srv.studio.State().Snapshot()
	if revBefore != revAfter {
		t.Fatalf("readiness must not mutate quality store revision: before=%+v after=%+v", revBefore, revAfter)
	}
	if verBefore != verAfter || stateBefore.AutoPaused != stateAfter.AutoPaused || stateBefore.PublishDeferredReason != stateAfter.PublishDeferredReason {
		t.Fatalf("readiness must not mutate studio state: before=%+v/%d after=%+v/%d", stateBefore, verBefore, stateAfter, verAfter)
	}
	storedPol := srv.quality.Store().Policy()
	if storedPol.EvidenceTier != quality.EvidenceTierBuiltinReachability || !storedPol.EvidenceTierConfirmed || storedPol.PublishMode != "auto_safe" {
		t.Fatalf("readiness must not mutate policy: %+v", storedPol)
	}
}

func TestSliceBPolicyPutExplicitBuiltinConfirmationAndNoSilentDowngrade(t *testing.T) {
	srv, cfg := newSliceBServer(t)
	h := srv.Handler()
	admin := cfg.Auth.AdminToken

	mon := quality.DefaultPolicy(config.QualityConfig{Enabled: true})
	mon.Enabled = true
	mon.PublishMode = "auto_safe"
	mon.Timezone = "Asia/Shanghai"
	mon.EvidenceTier = quality.EvidenceTierMonitorStreaming
	mon.EvidenceTierConfirmed = false
	if err := srv.quality.Store().SavePolicy(mon); err != nil {
		t.Fatal(err)
	}
	if err := srv.studio.State().Update(func(st *studio.StudioState) {
		st.AutoPaused = true
		st.AutoPauseReason = "manual-hold"
	}); err != nil {
		t.Fatal(err)
	}

	// Viewer cannot write policy.
	if code, _ := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", cfg.Auth.ViewerToken, `{"evidence_tier":"builtin_reachability","confirm_builtin_reachability":true}`); code != http.StatusUnauthorized {
		t.Fatalf("viewer PUT policy expected 401, got %d", code)
	}
	// Downgrading an existing auto_safe policy to builtin without explicit
	// confirmation must be rejected and leave everything unchanged.
	if code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, builtinPatch(t, srv.quality.Store().Policy(), `{"evidence_tier":"builtin_reachability"}`)); code != http.StatusBadRequest {
		t.Fatalf("builtin without confirm expected 400, got %d (%s)", code, body)
	}
	if code, _ := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, builtinPatch(t, srv.quality.Store().Policy(), `{"evidence_tier":"builtin_reachability","confirm_builtin_reachability":false}`)); code != http.StatusBadRequest {
		t.Fatalf("builtin with confirm=false expected 400, got %d", code)
	}
	if code, _ := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, `{"evidence_tier":"unknown_tier"}`); code != http.StatusBadRequest {
		t.Fatalf("unknown tier expected 400, got %d", code)
	}
	stored := srv.quality.Store().Policy()
	if stored.EvidenceTier != quality.EvidenceTierMonitorStreaming || stored.EvidenceTierConfirmed || stored.PublishMode != "auto_safe" {
		t.Fatalf("rejected PUTs must not change policy: %+v", stored)
	}
	st := srv.studio.State().Get()
	if !st.AutoPaused || st.AutoPauseReason != "manual-hold" {
		t.Fatalf("policy PUT must never clear AutoPaused: %+v", st)
	}

	// Explicit admin confirmation selects builtin without auto-switching mode
	// or clearing AutoPaused.
	code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, builtinPatch(t, srv.quality.Store().Policy(), `{"evidence_tier":"builtin_reachability","confirm_builtin_reachability":true}`))
	if code != http.StatusOK {
		t.Fatalf("confirmed builtin PUT expected 200, got %d (%s)", code, body)
	}
	stored = srv.quality.Store().Policy()
	if stored.EvidenceTier != quality.EvidenceTierBuiltinReachability || !stored.EvidenceTierConfirmed || stored.PublishMode != "auto_safe" {
		t.Fatalf("confirmed builtin policy not persisted: %+v", stored)
	}
	var pub quality.PublicPolicy
	if err := json.Unmarshal([]byte(body), &pub); err != nil {
		t.Fatal(err)
	}
	if !pub.EvidenceTierConfirmed || !strings.Contains(pub.EvidenceCapabilityNote, "StreamDone 恒为 false") {
		t.Fatalf("response must expose confirmation and honest note: %+v", pub)
	}
	if st := srv.studio.State().Get(); !st.AutoPaused || st.AutoPauseReason != "manual-hold" {
		t.Fatalf("confirmed policy PUT must not clear AutoPaused: %+v", st)
	}

	// Ordinary form backfill/update on an already-confirmed builtin policy must
	// keep builtin + confirmation (never silently downgrade).
	if code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, `{"schedule_mode":"interval","schedule_interval_h":6,"schedule_anchor_hhmm":"02:30","timezone":"Asia/Shanghai"}`); code != http.StatusOK {
		t.Fatalf("ordinary update expected 200, got %d (%s)", code, body)
	}
	stored = srv.quality.Store().Policy()
	if stored.EvidenceTier != quality.EvidenceTierBuiltinReachability || !stored.EvidenceTierConfirmed {
		t.Fatalf("ordinary update must preserve builtin confirmation: %+v", stored)
	}

	// Explicit switch back to monitor clears confirmation.
	if code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, `{"evidence_tier":"monitor_streaming"}`); code != http.StatusOK {
		t.Fatalf("monitor switch expected 200, got %d (%s)", code, body)
	}
	stored = srv.quality.Store().Policy()
	if stored.EvidenceTier != quality.EvidenceTierMonitorStreaming || stored.EvidenceTierConfirmed {
		t.Fatalf("monitor switch must clear confirmation: %+v", stored)
	}

	// Legacy missing evidence_tier with manual mode: enabling auto_safe must
	// keep monitor_streaming semantics, not backfill/downgrade to builtin.
	legacy := quality.DefaultPolicy(config.QualityConfig{Enabled: true})
	legacy.Enabled = true
	legacy.PublishMode = "manual"
	legacy.Timezone = "Asia/Shanghai"
	legacy.EvidenceTier = ""
	legacy.EvidenceTierConfirmed = false
	if err := srv.quality.Store().SavePolicy(legacy); err != nil {
		t.Fatal(err)
	}
	if code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, `{"publish_mode":"auto_safe","enabled":true}`); code != http.StatusOK {
		t.Fatalf("legacy auto_safe enable expected 200, got %d (%s)", code, body)
	}
	stored = srv.quality.Store().Policy()
	tier, _ := quality.ResolveEvidenceTier(stored)
	if stored.EvidenceTier != "" || stored.EvidenceTierConfirmed || tier != quality.EvidenceTierMonitorStreaming || stored.PublishMode != "auto_safe" {
		t.Fatalf("legacy missing tier must remain strict monitor_streaming: %+v tier=%q", stored, tier)
	}

	// Legacy unconfirmed builtin in manual mode: ordinary update must not
	// backfill confirmation; enabling auto_safe requires explicit confirmation.
	unconfirmed := quality.DefaultPolicy(config.QualityConfig{Enabled: true})
	unconfirmed.Enabled = true
	unconfirmed.PublishMode = "manual"
	unconfirmed.Timezone = "Asia/Shanghai"
	unconfirmed.EvidenceTier = quality.EvidenceTierBuiltinReachability
	unconfirmed.EvidenceTierConfirmed = false
	if err := srv.quality.Store().SavePolicy(unconfirmed); err != nil {
		t.Fatal(err)
	}
	if code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, `{"schedule_mode":"interval","schedule_interval_h":6}`); code != http.StatusOK {
		t.Fatalf("ordinary unconfirmed builtin update expected 200, got %d (%s)", code, body)
	}
	stored = srv.quality.Store().Policy()
	if stored.EvidenceTier != quality.EvidenceTierBuiltinReachability || stored.EvidenceTierConfirmed || stored.PublishMode != "manual" {
		t.Fatalf("ordinary update must not backfill confirmation or switch mode: %+v", stored)
	}
	if code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, builtinPatch(t, srv.quality.Store().Policy(), `{"publish_mode":"auto_safe"}`)); code != http.StatusBadRequest {
		t.Fatalf("enabling auto_safe on unconfirmed builtin without confirm expected 400, got %d (%s)", code, body)
	}
	stored = srv.quality.Store().Policy()
	if stored.PublishMode != "manual" || stored.EvidenceTierConfirmed {
		t.Fatalf("rejected auto_safe enable must leave policy unchanged: %+v", stored)
	}
	if code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, builtinPatch(t, srv.quality.Store().Policy(), `{"publish_mode":"auto_safe","confirm_builtin_reachability":true}`)); code != http.StatusOK {
		t.Fatalf("enabling auto_safe with explicit confirm expected 200, got %d (%s)", code, body)
	}
	stored = srv.quality.Store().Policy()
	if stored.PublishMode != "auto_safe" || !stored.EvidenceTierConfirmed || stored.EvidenceTier != quality.EvidenceTierBuiltinReachability {
		t.Fatalf("confirmed auto_safe enable wrong: %+v", stored)
	}
	if st := srv.studio.State().Get(); !st.AutoPaused || st.AutoPauseReason != "manual-hold" {
		t.Fatalf("all policy updates must keep AutoPaused untouched: %+v", st)
	}
}

func TestSliceBPolicyPutAtomicConcurrentSaveVsRevokeNeverResurrects(t *testing.T) {
	srv, cfg := newSliceBServer(t)
	h := srv.Handler()
	admin := cfg.Auth.AdminToken

	scenarios := []struct {
		name            string
		payload         string
		wantScheduleInt int
		wantAnchor      string
		wantEnabled     bool
	}{
		{
			name:            "schedule_save_vs_revoke",
			payload:         `{"schedule_mode":"interval","schedule_interval_h":12,"schedule_anchor_hhmm":"04:00","timezone":"Asia/Shanghai"}`,
			wantScheduleInt: 12,
			wantAnchor:      "04:00",
			wantEnabled:     true,
		},
		{
			name:            "disable_save_vs_revoke",
			payload:         `{"enabled":false}`,
			wantScheduleInt: 6,
			wantAnchor:      "02:30",
			wantEnabled:     false,
		},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			for round := 0; round < 8; round++ {
				seed := sliceBBuiltinPolicySeed()
				seed.Enabled = true
				seed.PublishMode = "auto_safe"
				seed.EvidenceTier = quality.EvidenceTierBuiltinReachability
				seed.EvidenceTierConfirmed = true
				seed.ScheduleMode = "interval"
				seed.ScheduleIntervalH = 6
				seed.ScheduleAnchorHHMM = "02:30"
				seed.Timezone = "Asia/Shanghai"
				seed.BlackoutWindows = []string{}
				if err := srv.quality.Store().SavePolicy(seed); err != nil {
					t.Fatal(err)
				}
				start := make(chan struct{})
				type result struct {
					code int
					body string
				}
				results := make(chan result, 2)
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, sc.payload)
					results <- result{code: code, body: body}
				}()
				go func() {
					defer wg.Done()
					<-start
					code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin,
						`{"evidence_tier":"monitor_streaming","publish_mode":"manual"}`)
					results <- result{code: code, body: body}
				}()
				close(start)
				wg.Wait()
				close(results)
				for res := range results {
					if res.code != http.StatusOK {
						t.Fatalf("round %d concurrent PUT expected 200, got %d (%s)", round, res.code, res.body)
					}
				}
				got := srv.quality.Store().Policy()
				if got.EvidenceTier != quality.EvidenceTierMonitorStreaming || got.EvidenceTierConfirmed || got.PublishMode != "manual" {
					t.Fatalf("round %d stale save resurrected revoked tier/confirmation/publish_mode: %+v", round, got)
				}
				if got.ScheduleIntervalH != sc.wantScheduleInt || got.ScheduleAnchorHHMM != sc.wantAnchor {
					t.Fatalf("round %d schedule fields lost: %+v", round, got)
				}
				if got.Enabled != sc.wantEnabled {
					t.Fatalf("round %d enabled=%v want %v: %+v", round, got.Enabled, sc.wantEnabled, got)
				}
			}
		})
	}
}

func TestSliceBScheduleOnlyPutPreservesUnknownTierAndStaysBlocked(t *testing.T) {
	srv, cfg := newSliceBServer(t)
	h := srv.Handler()
	admin := cfg.Auth.AdminToken

	pol := srv.quality.Store().Policy()
	pol.Enabled = true
	pol.PublishMode = "auto_safe"
	pol.ScheduleMode = "weekly"
	pol.Timezone = "Asia/Shanghai"
	pol.BlackoutWindows = []string{}
	pol.EvidenceTier = "future_unknown_tier"
	pol.EvidenceTierConfirmed = false
	if err := srv.quality.Store().SavePolicy(pol); err != nil {
		t.Fatal(err)
	}
	// Schedule-only save omits evidence_tier (as the UI now does when untouched).
	code, body := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, `{"schedule_mode":"interval","schedule_interval_h":6,"schedule_anchor_hhmm":"02:30","timezone":"Asia/Shanghai"}`)
	if code != http.StatusOK {
		t.Fatalf("schedule-only PUT with stored unknown tier expected 200, got %d (%s)", code, body)
	}
	stored := srv.quality.Store().Policy()
	if stored.EvidenceTier != "future_unknown_tier" {
		t.Fatalf("schedule-only PUT must preserve raw unknown evidence_tier, got %q", stored.EvidenceTier)
	}
	if stored.ScheduleMode != "interval" || stored.ScheduleIntervalH != 6 || stored.ScheduleAnchorHHMM != "02:30" {
		t.Fatalf("schedule-only fields not applied: %+v", stored)
	}
	code, body = sliceBHTTP(t, h, http.MethodGet, "/api/quality/policy", admin, "")
	if code != http.StatusOK {
		t.Fatalf("policy GET expected 200, got %d (%s)", code, body)
	}
	var pub quality.PublicPolicy
	if err := json.Unmarshal([]byte(body), &pub); err != nil {
		t.Fatalf("decode public policy: %v (%s)", err, body)
	}
	if pub.EvidenceTier != "future_unknown_tier" {
		t.Fatalf("public policy must preserve raw unknown tier, got %q", pub.EvidenceTier)
	}
	if !strings.Contains(pub.EvidenceCapabilityNote, "未知 evidence_tier") || strings.Contains(pub.EvidenceCapabilityNote, "monitor_streaming") && strings.Contains(pub.EvidenceCapabilityNote, "必需") {
		t.Fatalf("unknown tier capability note must be fail-closed without silent monitor downgrade: %q", pub.EvidenceCapabilityNote)
	}
	// Explicit unknown tier selection is still rejected.
	if code, _ := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", admin, `{"evidence_tier":"future_unknown_tier"}`); code != http.StatusBadRequest {
		t.Fatalf("explicit unknown tier PUT expected 400, got %d", code)
	}
	// Readiness reports unknown tier and unknown monitor dependency independently.
	code, body = sliceBHTTP(t, h, http.MethodGet, "/api/studio/auto-safe/readiness", admin, "")
	if code != http.StatusOK {
		t.Fatalf("readiness expected 200, got %d (%s)", code, body)
	}
	if strings.Contains(body, "future_unknown_tier") {
		t.Fatalf("readiness must not echo raw unknown tier: %s", body)
	}
	var got studio.AutoSafeReadiness
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decode readiness: %v (%s)", err, body)
	}
	if got.EvidenceTier != "unknown" || got.RawEvidenceTier != "unknown" || got.EvidenceCapabilityNote == "" {
		t.Fatalf("readiness unknown tier enums wrong: %+v", got)
	}
	var evidenceBlock, monitorUnknown bool
	for _, it := range got.Items {
		if it.ID == "evidence_tier" && it.Status == "block" {
			evidenceBlock = true
		}
		if it.ID == "monitor_status" && it.Status == "unknown" {
			monitorUnknown = true
		}
	}
	if !evidenceBlock || !monitorUnknown {
		t.Fatalf("unknown tier must keep auto-publish blocked and monitor unknown: %+v", got.Items)
	}
}

func TestStandaloneConfirmationPreconditions(t *testing.T) {
	srv, cfg := newSliceBServer(t)
	store := srv.quality.Store()
	h := srv.Handler()
	for _, mode := range []string{"manual", "auto_safe"} {
		t.Run(mode, func(t *testing.T) {
			seed := sliceBBuiltinPolicySeed()
			seed.Timezone = ""
			seed.PublishMode = mode
			seed.EvidenceTierConfirmed = false
			if err := store.SavePolicy(seed); err != nil {
				t.Fatal(err)
			}
			patch, err := json.Marshal(map[string]any{"expected_auth_revision": store.Policy().AuthRevision, "expected_evidence_tier": seed.EvidenceTier, "expected_evidence_generation": srv.quality.PublicPolicy().EvidenceGeneration, "confirm_builtin_reachability": true})
			if err != nil {
				t.Fatal(err)
			}
			confirm := func() int {
				code, _ := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", cfg.Auth.AdminToken, string(patch))
				return code
			}
			if code := confirm(); code != 200 {
				t.Fatal(code)
			}
			if p := store.Policy(); !p.EvidenceTierConfirmed || p.Timezone != "" || p.PublishMode != mode {
				t.Fatal("confirmation changed unrelated fields")
			}
			locked, release := make(chan struct{}), make(chan struct{})
			revoked := make(chan error, 1)
			go func() {
				_, err := store.UpdatePolicy(func(p *quality.Policy) error {
					close(locked)
					<-release
					p.EvidenceTier = quality.EvidenceTierMonitorStreaming
					p.EvidenceTierConfirmed = false
					p.PublishMode = "manual"
					return nil
				})
				revoked <- err
			}()
			<-locked
			result := make(chan int, 1)
			go func() { result <- confirm() }()
			close(release)
			if err := <-revoked; err != nil {
				t.Fatal(err)
			}
			if code := <-result; code != 409 {
				t.Fatal(code)
			}
			if p := store.Policy(); p.EvidenceTier != quality.EvidenceTierMonitorStreaming || p.EvidenceTierConfirmed || p.PublishMode != "manual" {
				t.Fatal("revocation overwritten")
			}
			if err := store.SavePolicy(seed); err != nil {
				t.Fatal(err)
			}
			if code := confirm(); code != 409 || store.Policy().EvidenceTierConfirmed {
				t.Fatal("stale generation accepted", code)
			}
		})
	}
}

func builtinPatch(t *testing.T, baseline quality.Policy, raw string) string {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	fields["expected_auth_revision"] = baseline.AuthRevision
	fields["expected_evidence_tier"] = baseline.EvidenceTier
	fields["expected_evidence_generation"] = baseline.EvidenceGeneration
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestBuiltinAuthorizationRequiresFreshPreconditions(t *testing.T) {
	for _, mode := range []bool{false, true} {
		name := "tier"
		if mode {
			name = "tier_with_mode"
		}
		t.Run(name, func(t *testing.T) {
			srv, cfg := newSliceBServer(t)
			store := srv.quality.Store()
			h := srv.Handler()
			seed := sliceBBuiltinPolicySeed()
			seed.EvidenceTierConfirmed = false
			seed.PublishMode = "manual"
			if err := store.SavePolicy(seed); err != nil {
				t.Fatal(err)
			}
			raw := `{"evidence_tier":"builtin_reachability","confirm_builtin_reachability":true,"schedule_interval_h":19}`
			if mode {
				raw = `{"evidence_tier":"builtin_reachability","publish_mode":"auto_safe","confirm_builtin_reachability":true,"schedule_interval_h":19}`
			}
			put := func(body string, want int) {
				t.Helper()
				rev := store.Revision()
				before := store.Policy()
				code, _ := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", cfg.Auth.AdminToken, body)
				if code != want {
					t.Fatalf("status %d want %d", code, want)
				}
				if want != 200 && (store.Revision() != rev || !reflect.DeepEqual(before, store.Policy())) {
					t.Fatal("rejected request wrote policy")
				}
			}
			initial := store.Policy()
			delayed := builtinPatch(t, initial, raw)
			wrongTier := initial
			wrongTier.EvidenceTier = quality.EvidenceTierMonitorStreaming
			put(builtinPatch(t, wrongTier, raw), 409)
			put(raw, 409)
			put(`{"publish_mode":"auto_safe","confirm_builtin_reachability":true}`, 409)
			put(`{"publish_mode":"auto_safe"}`, 409)
			put(`{"evidence_tier":"builtin_reachability","expected_evidence_tier":"builtin_reachability","confirm_builtin_reachability":true}`, 409)
			put(`{"evidence_tier":"builtin_reachability","expected_evidence_generation":1,"confirm_builtin_reachability":true}`, 409)
			put(`{"evidence_tier":"monitor_streaming","publish_mode":"manual"}`, 200)
			put(raw, 409)
			put(delayed, 409)
			put(delayed, 409)
			put(builtinPatch(t, store.Policy(), raw), 200)
			restored := store.Policy()
			if !restored.EvidenceTierConfirmed || restored.EvidenceGeneration == initial.EvidenceGeneration || restored.ScheduleIntervalH != 19 {
				t.Fatal("fresh authorization lost")
			}
			put(delayed, 409)
			put(raw, 409)
			put(builtinPatch(t, restored, `{"publish_mode":"auto_safe","confirm_builtin_reachability":true}`), 200)
			if p := store.Policy(); p.PublishMode != "auto_safe" || !p.EvidenceTierConfirmed {
				t.Fatal("fresh mode enable failed")
			}
		})
	}
}

func TestBuiltinModeReplayAfterManualRestoration(t *testing.T) {
	srv, cfg := newSliceBServer(t)
	h := srv.Handler()
	store := srv.quality.Store()
	seed := sliceBBuiltinPolicySeed()
	seed.PublishMode = "manual"
	seed.EvidenceTierConfirmed = true
	if err := store.SavePolicy(seed); err != nil {
		t.Fatal(err)
	}
	initial := store.Policy()
	_, _, tag := quality.BusinessProvenance(initial, "sample")
	path := filepath.Join(cfg.Storage.DataDir, "quality", "policy.json")
	disk := func() string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	put := func(body string, want int) {
		t.Helper()
		before, rev := disk(), store.Revision()
		code, _ := sliceBHTTP(t, h, http.MethodPut, "/api/quality/policy", cfg.Auth.AdminToken, body)
		if code != want {
			t.Fatalf("status %d want %d", code, want)
		}
		if want == 409 && (before != disk() || rev != store.Revision()) {
			t.Fatal("conflict wrote policy")
		}
	}
	const enable = `{"publish_mode":"auto_safe","confirm_builtin_reachability":true}`
	original := builtinPatch(t, initial, enable)
	for _, action := range []string{enable, `{"confirm_builtin_reachability":true}`, `{"evidence_tier":"builtin_reachability","confirm_builtin_reachability":true}`} {
		for _, key := range []string{"expected_auth_revision", "expected_evidence_generation", "expected_evidence_tier"} {
			var fields map[string]any
			if err := json.Unmarshal([]byte(builtinPatch(t, initial, action)), &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, key)
			b, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			put(string(b), 409)
		}
	}
	put(original, 200)
	put(builtinPatch(t, store.Policy(), `{"publish_mode":"manual"}`), 200)
	restored := store.Policy()
	if restored.AuthRevision != initial.AuthRevision+2 || restored.PublishMode != "manual" || restored.EvidenceGeneration != initial.EvidenceGeneration {
		t.Fatal("incorrect counters")
	}
	put(original, 409)
	reopened, err := quality.OpenStore(cfg.Storage.DataDir, cfg.Quality)
	if err != nil {
		t.Fatal(err)
	}
	if p := reopened.Policy(); p.AuthRevision != restored.AuthRevision || p.PublishMode != "manual" {
		t.Fatal("revision not durable")
	}
	code, body := sliceBHTTP(t, h, http.MethodGet, "/api/quality/policy", cfg.Auth.AdminToken, "")
	var refreshed quality.Policy
	if code != 200 || json.Unmarshal([]byte(body), &refreshed) != nil || refreshed.AuthRevision != restored.AuthRevision {
		t.Fatal("refresh missing authorization")
	}
	put(builtinPatch(t, refreshed, enable), 200)
	final := store.Policy()
	_, _, after := quality.BusinessProvenance(final, "sample")
	if final.PublishMode != "auto_safe" || final.AuthRevision != restored.AuthRevision+1 || tag != after || initial.EvidenceGeneration != final.EvidenceGeneration {
		t.Fatal("mode change invalidated history")
	}
}
