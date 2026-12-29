package studio

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

type synthDeployer struct {
	mu        sync.Mutex
	live      string
	sha       string
	readErr   error
	state     string
	publishes []DeployPayload
}

func (d *synthDeployer) Inspect(context.Context) RollbackInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.state
	if st == "" {
		st = "SYNCED"
	}
	return RollbackInfo{Mode: "local", State: st, DeployEnabled: true, LiveSHA: d.sha}
}

func (d *synthDeployer) ReadLiveConfig(context.Context) (string, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.readErr != nil {
		return "", "", d.readErr
	}
	return d.live, d.sha, nil
}

func (d *synthDeployer) setLive(live, sha string) {
	d.mu.Lock()
	d.live, d.sha = live, sha
	d.mu.Unlock()
}

func (d *synthDeployer) VerifyConnectivity(context.Context) ([]StepResult, bool) {
	return []StepResult{{Name: "synthetic", Status: "ok"}}, true
}

func (d *synthDeployer) Publish(_ context.Context, payload DeployPayload) (PublishResult, error) {
	d.mu.Lock()
	d.publishes = append(d.publishes, payload)
	d.mu.Unlock()
	return PublishResult{OK: true, Mode: "local", Trigger: payload.Trigger, NewLiveSHA: "synth-new-sha", At: time.Now().Format(time.RFC3339)}, nil
}

func (d *synthDeployer) Rollback(context.Context) (PublishResult, error) {
	return PublishResult{OK: true, Mode: "local"}, nil
}

func synthTrojanURI(cred, host, port, sni, extra, frag string) string {
	u := "trojan://" + cred + "@" + host + ":" + port + "?sni=" + sni
	if extra != "" {
		u += "&" + extra
	}
	return u + "#" + frag
}

func synthNodeConfig(lines ...string) string {
	return "node {\n" + strings.Join(lines, "\n") + "\n}\n"
}

type synthEnv struct {
	dir  string
	sm   *subscriptions.Manager
	qm   *quality.Manager
	svc  *Service
	dep  *synthDeployer
	raw  string
	src  *subscriptions.PublicSource
	snap subscriptions.Snapshot
}

func newSynthEnv(t *testing.T, live, raw string, withSidecar bool, autoSafe bool) *synthEnv {
	t.Helper()
	dir := t.TempDir()
	sm, err := subscriptions.NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	src, err := sm.Create(context.Background(), subscriptions.CreateRequest{Type: subscriptions.SourceTypeManual, RawURIs: raw})
	if err != nil {
		t.Fatal(err)
	}
	qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol := qm.Store().Policy()
	pol.Enabled = true
	pol.PublishMode = "manual"
	if autoSafe {
		pol.PublishMode = "auto_safe"
	}
	if err := qm.Store().SavePolicy(pol); err != nil {
		t.Fatal(err)
	}
	snap := sm.CachedSnapshot()
	qm.ObserveSourceSnapshot(snap)
	dep := &synthDeployer{live: live, sha: "synth-live-sha-1"}
	svc := NewService(config.StudioConfig{DeployMode: "local"}, sm, qm, nil, dir)
	svc.SetDeployer(dep)
	if withSidecar {
		if err := qm.Store().SaveRun(quality.QualityRun{ID: "run-synth-1", Status: "succeeded"}, 20); err != nil {
			t.Fatal(err)
		}
		if !qm.RecordTrojanSidecar("run-synth-1", snap) {
			t.Fatal("synthetic sidecar not recorded")
		}
	}
	return &synthEnv{dir: dir, sm: sm, qm: qm, svc: svc, dep: dep, raw: raw, src: src, snap: snap}
}

func TestTrojanStrictExtractionBoundariesAndConflicts(t *testing.T) {
	uriQ := synthTrojanURI("SYNTH_CRED_Q", "192.0.2.10", "443", "q.example.invalid", "", "frag-q")
	uriU := synthTrojanURI("SYNTH_CRED_U", "192.0.2.11", "443", "u.example.invalid", "", "frag-comment")
	live := synthNodeConfig(
		"  QUOTED: '"+uriQ+"' # quoted fragment is preserved; trailing comment ignored",
		"  UNQUOTED: "+uriU,
		"  QUOTED_COMMENT: '"+synthTrojanURI("SYNTH_CRED_C", "192.0.2.12", "443", "c.example.invalid", "", "frag-c")+"' # c comment",
	)
	got, err := extractLiveTrojanStrict(live)
	if err != nil {
		t.Fatalf("strict extract: %v", err)
	}
	if len(got.Entries) != 3 || got.AliasCounts["QUOTED"] != 1 || got.AliasCounts["UNQUOTED"] != 1 {
		t.Fatalf("unexpected entries: %+v", got.Entries)
	}
	findName := func(fields []TrojanField) string {
		for _, f := range fields {
			if f.Key == "name" {
				s, _ := f.Value.(string)
				return s
			}
		}
		return ""
	}
	if findName(got.Entries[0].Fields) != "frag-q" {
		t.Fatalf("quoted URI fragment was truncated: %q", findName(got.Entries[0].Fields))
	}
	if findName(got.Entries[1].Fields) != "" {
		t.Fatalf("unquoted # must start an EOL comment: %q", findName(got.Entries[1].Fields))
	}
	if findName(got.Entries[2].Fields) != "frag-c" {
		t.Fatalf("quoted URI with trailing comment lost fragment: %q", findName(got.Entries[2].Fields))
	}

	// Consistency guard: legacy skip parameters must agree with parser semantics.
	conflicts := []string{
		synthTrojanURI("SYNTH_CRED_BAD1", "192.0.2.13", "443", "bad1.example.invalid", "allowinsecure=1", "BAD1"),
		synthTrojanURI("SYNTH_CRED_BAD2", "192.0.2.14", "443", "bad2.example.invalid", "skip-cert-verify=true", "BAD2"),
		synthTrojanURI("SYNTH_CRED_BAD3", "192.0.2.15", "443", "bad3.example.invalid", "insecure=true", "BAD3"),
	}
	for _, u := range conflicts {
		if _, err := extractLiveTrojanStrict(synthNodeConfig("  A: '" + u + "'")); err != errTrojanLiveConflict {
			t.Fatalf("conflict URI not rejected: %s -> %v", u, err)
		}
	}
	goodInsecure := synthTrojanURI("SYNTH_CRED_OK1", "192.0.2.16", "443", "ok1.example.invalid", "allowInsecure=1", "OK1")
	goodExplicit := synthTrojanURI("SYNTH_CRED_OK2", "192.0.2.17", "443", "ok2.example.invalid", "cert_mode=insecure", "OK2")
	okLive := synthNodeConfig("  A: '"+goodInsecure+"'", "  B: '"+goodExplicit+"'")
	okExt, err := extractLiveTrojanStrict(okLive)
	if err != nil || len(okExt.Entries) != 2 {
		t.Fatalf("consistent insecure URIs rejected: %v entries=%d", err, len(okExt.Entries))
	}
	for _, e := range okExt.Entries {
		if e.CertMode != TrojanCertModeInsecure || !e.InsecureTLS {
			t.Fatalf("insecure projection wrong: %+v", e)
		}
	}

	// Whole-batch Trojan fail-closed cases.
	validAny := "anytls://SYNTH_PW@192.0.2.18:443?sni=any.example.invalid#ANY"
	badLine := "trojan://bad cred@192.0.2.19:443?sni=bad.example.invalid#BAD"
	if _, err := extractLiveTrojanStrict(synthNodeConfig("  ANY: '"+validAny+"'", "  BAD: '"+badLine+"'")); err != errTrojanLiveURI {
		t.Fatalf("malformed line must reject whole batch, got %v", err)
	}
	if _, err := extractLiveTrojanStrict(synthNodeConfig("  A: '"+uriQ+"'") + synthNodeConfig("  B: '"+uriU+"'")); err != errTrojanLiveBlockCount {
		t.Fatalf("two node blocks must reject, got %v", err)
	}
	if _, err := extractLiveTrojanStrict("include \"other.dae\"\n" + synthNodeConfig("  A: '"+uriQ+"'")); err != errTrojanLiveExternalRef {
		t.Fatalf("external include must reject, got %v", err)
	}
	if _, err := extractLiveTrojanStrict("subscription { url: 'https://example.invalid/sub' }\n" + synthNodeConfig("  A: '"+uriQ+"'")); err != errTrojanLiveExternalRef {
		t.Fatalf("external subscription must reject, got %v", err)
	}

	// An incomplete source snapshot rejects the whole Trojan batch fail-closed.
	incompleteSnap := subscriptions.Snapshot{
		EnabledRawNodes:        []subscriptions.ParsedNode{{Name: "SRC_INC", Proto: "trojan", OriginalURI: uriQ}},
		Generation:             9,
		TrojanSourceIncomplete: true,
	}
	if proof, _, _, err := buildTrojanProofFromSnapshot(synthNodeConfig("  Q: '"+uriQ+"'"), incompleteSnap); err != errTrojanSourceIncomplete || len(proof) != 0 {
		t.Fatalf("incomplete source must reject whole Trojan batch: proof=%v err=%v", proof, err)
	}

	// Duplicate live/source aliases and duplicate identities.
	uriDup := synthTrojanURI("SYNTH_CRED_DUP", "192.0.2.20", "443", "dup.example.invalid", "", "DUP")
	liveDup := synthNodeConfig("  DUP: '"+uriDup+"'", "  DUP: '"+uriDup+"'")
	srcOne := subscriptions.Snapshot{EnabledRawNodes: []subscriptions.ParsedNode{{Name: "SRC_ONE", Proto: "trojan", OriginalURI: uriDup}}}
	proof, ts, _, err := buildTrojanProofFromSnapshot(liveDup, srcOne)
	if err != nil {
		t.Fatalf("duplicate live snapshot build: %v", err)
	}
	if len(proof) != 0 || len(ts.Pairs) != 0 || ts.CountsA.Ambig == 0 {
		t.Fatalf("duplicate live identity must be AMBIG and unproven: proof=%v pairs=%d counts=%+v", len(proof), len(ts.Pairs), ts.CountsA)
	}
	uriDup2 := synthTrojanURI("SYNTH_CRED_DUP2", "192.0.2.21", "443", "dup2.example.invalid", "", "DUP2")
	liveDupAlias := synthNodeConfig("  DUP: '"+uriDup+"'", "  DUP: '"+uriDup2+"'")
	srcBoth := subscriptions.Snapshot{EnabledRawNodes: []subscriptions.ParsedNode{
		{Name: "SRC_ONE", Proto: "trojan", OriginalURI: uriDup},
		{Name: "SRC_TWO", Proto: "trojan", OriginalURI: uriDup2},
	}}
	if proof, _, _, err := buildTrojanProofFromSnapshot(liveDupAlias, srcBoth); err != nil || len(proof) != 0 {
		t.Fatalf("duplicate live alias must not be proven: proof=%v err=%v", proof, err)
	}
	badSrcAlias := subscriptions.Snapshot{EnabledRawNodes: []subscriptions.ParsedNode{
		{Name: "DUP_SRC", Proto: "trojan", OriginalURI: uriDup},
		{Name: "DUP_SRC", Proto: "trojan", OriginalURI: uriDup2},
	}}
	if _, err := extractSourceTrojanStrict(badSrcAlias); err != errTrojanSourceAlias {
		t.Fatalf("duplicate source alias must be rejected, got %v", err)
	}
	badSrcIdentity := subscriptions.Snapshot{EnabledRawNodes: []subscriptions.ParsedNode{
		{Name: "SRC_A", Proto: "trojan", OriginalURI: uriDup},
		{Name: "SRC_B", Proto: "trojan", OriginalURI: uriDup},
	}}
	liveOne := synthNodeConfig("  LIVE: '" + uriDup + "'")
	proof, ts, _, err = buildTrojanProofFromSnapshot(liveOne, badSrcIdentity)
	if err != nil || len(proof) != 0 || len(ts.Pairs) != 0 || ts.CountsB.Ambig == 0 {
		t.Fatalf("duplicate source identity must be AMBIG: proof=%v pairs=%d countsB=%+v err=%v", proof, len(ts.Pairs), ts.CountsB, err)
	}
}

func TestTrojanRestartNoInheritance(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	uri := synthTrojanURI("SYNTH_CRED_RESTART", "192.0.2.30", "443", "restart.example.invalid", "", "RESTART")
	sm1, err := subscriptions.NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sm1.Create(ctx, subscriptions.CreateRequest{Type: subscriptions.SourceTypeManual, RawURIs: uri}); err != nil {
		t.Fatal(err)
	}
	qm1, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap1 := sm1.CachedSnapshot()
	qm1.ObserveSourceSnapshot(snap1)
	now := time.Now()
	pn := snap1.MergedNodes[0]
	feed := quality.FeedNode{SourceID: pn.SourceID, Proto: pn.Proto, URI: pn.OriginalURI, Server: pn.Server, Port: pn.Port, Raw: pn.ClashMap}
	binding := qm1.Store().Binding(feed)
	oldAt := now.Add(-73 * time.Hour)
	oldScore := quality.NodeScore{
		Name: pn.Name, Binding: binding, RunID: "run-old", Proto: "trojan",
		LastCheckedAt: oldAt.Format(time.RFC3339), Alive: true, AIReady: true,
		AIRepeat: "passed", AIStreak: 3, ExitHash: "synth-exit", CountryCF: "US",
		CountryIPInfo: "US", ASN: "AS64500", P95MS: 500, BusinessReady: true,
		Business: quality.BusinessHistory{"ai_service": {{At: oldAt.Unix(), Status: "ok", Target: "Claude", FirstMS: 500}}},
		CertMode: TrojanCertModeInsecure, InsecureTLS: true,
	}
	if err := qm1.Store().SaveScores(map[string]quality.NodeScore{pn.Name: oldScore}); err != nil {
		t.Fatal(err)
	}
	if err := qm1.Store().SaveRun(quality.QualityRun{ID: "run-old", Status: "succeeded"}, 20); err != nil {
		t.Fatal(err)
	}
	if !qm1.RecordTrojanSidecar("run-old", snap1) {
		t.Fatal("expected pre-restart in-memory sidecar")
	}

	// Restart: no sidecar survives, no cert fields survive, 72h+ business is rejected.
	qm2, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := qm2.LatestTrojanSidecar(); ok {
		t.Fatal("sidecar must not persist across restart")
	}
	loaded, ok := qm2.Store().ScoresMap()[pn.Name]
	if !ok {
		t.Fatal("persisted score not recovered")
	}
	if len(loaded.Business["ai_service"]) != 1 || loaded.Binding != binding {
		t.Fatalf("disk score not recovered intact: business=%d binding_match=%v", len(loaded.Business["ai_service"]), loaded.Binding == binding)
	}
	if loaded.CertMode != "" || loaded.InsecureTLS {
		t.Fatalf("cert fields must not persist: %q %v", loaded.CertMode, loaded.InsecureTLS)
	}
	loaded.RefreshEvidence(now)
	if loaded.BusinessReady {
		t.Fatal("73h old business window must not be ready")
	}

	sm2, err := subscriptions.NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	live := synthNodeConfig(
		"  SYNTH_OLD: '"+synthTrojanURI("SYNTH_CRED_OLD", "192.0.2.31", "443", "old.example.invalid", "allowInsecure=1", "OLD")+"'",
		"  SYNTH_CAND: '"+synthTrojanURI("SYNTH_CRED_CAND", "192.0.2.32", "443", "cand.example.invalid", "allowInsecure=1", "CAND")+"'",
	)
	svc := NewService(config.StudioConfig{DeployMode: "local"}, sm2, qm2, nil, dir)
	dep := &synthDeployer{live: live, sha: "restart-live-sha"}
	svc.SetDeployer(dep)
	st := svc.trojanCertState(live)
	if st.ProofReady {
		t.Fatal("restart must not inherit Trojan proof")
	}
	rec := quality.GroupRecommendation{Group: "ai_service", Added: []string{"SYNTH_CAND"}, Removed: []string{"SYNTH_OLD"}}
	if blocked, reason := autoSafeBlocked([]quality.GroupRecommendation{rec}, st, nil); !blocked || !strings.Contains(reason, "人工复核") {
		t.Fatalf("restart guard must block: blocked=%v reason=%q", blocked, reason)
	}
	if blocked, reason := svc.autoSafeLiveGuard(ctx, []quality.GroupRecommendation{rec}); !blocked || !strings.Contains(reason, "人工复核") {
		t.Fatalf("service guard must block after restart: blocked=%v reason=%q", blocked, reason)
	}
	if svc.state.Get().AutoPaused {
		t.Fatal("guard block must not trip AutoPaused")
	}
}

func TestTrojanCrossModeGenerationInvalidation(t *testing.T) {
	cases := []struct {
		name     string
		oldExtra string
		newExtra string
		mode     string
	}{
		{"strict-to-insecure", "", "allowInsecure=1", TrojanCertModeStrict},
		{"pin-to-insecure", "cert_pin=SYNTH_PIN_A", "allowInsecure=1", TrojanCertModePin},
		{"insecure-to-strict", "allowInsecure=1", "", TrojanCertModeInsecure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			liveURI := synthTrojanURI("SYNTH_CRED_X", "192.0.2.40", "443", "x.example.invalid", tc.oldExtra, "LIVE_X")
			srcOld := synthTrojanURI("SYNTH_CRED_X", "192.0.2.40", "443", "x.example.invalid", tc.oldExtra, "SRC_X")
			live := synthNodeConfig("  LIVE_X: '" + liveURI + "'")
			env := newSynthEnv(t, live, srcOld, true, true)
			st := env.svc.trojanCertState(live)
			if !st.ProofReady || st.Proof["LIVE_X"] != tc.mode {
				t.Fatalf("proof not ready: ready=%v proof=%v", st.ProofReady, st.Proof)
			}
			if _, ok := env.qm.LatestTrojanSidecar(); !ok {
				t.Fatal("expected live sidecar before mutation")
			}
			beforeCalls := env.svc.TrojanInvalidationCount()
			beforeGen := env.sm.Generation()
			srcNew := synthTrojanURI("SYNTH_CRED_X", "192.0.2.40", "443", "x.example.invalid", tc.newExtra, "SRC_X")
			if _, err := env.sm.Update(context.Background(), env.src.ID, subscriptions.UpdateRequest{RawURIs: &srcNew}); err != nil {
				t.Fatal(err)
			}
			if env.sm.Generation() <= beforeGen {
				t.Fatal("source mutation must advance generation")
			}
			st2 := env.svc.trojanCertState(live)
			if env.svc.TrojanInvalidationCount() != beforeCalls+1 {
				t.Fatalf("invalidation callback count=%d want %d", env.svc.TrojanInvalidationCount(), beforeCalls+1)
			}
			stale := env.svc.LastTrojanStaleBindings()
			if len(stale) == 0 {
				t.Fatal("cross-mode switch must invalidate old Trojan bindings")
			}
			if st2.ProofReady {
				t.Fatal("cross-mode source must not retain proof")
			}
			if _, ok := env.qm.LatestTrojanSidecar(); ok {
				t.Fatal("old-generation sidecar must be gone")
			}
		})
	}
}

func TestAutoSafeHardDowngradeGuard(t *testing.T) {
	ctx := context.Background()
	insecureOld := synthTrojanURI("SYNTH_CRED_OLD", "192.0.2.50", "443", "old.example.invalid", "allowInsecure=1", "OLD")
	strictOld := synthTrojanURI("SYNTH_CRED_OLD", "192.0.2.50", "443", "old.example.invalid", "", "OLD")
	insecureCand := synthTrojanURI("SYNTH_CRED_CAND", "192.0.2.51", "443", "cand.example.invalid", "allowInsecure=1", "CAND")
	strictCand := synthTrojanURI("SYNTH_CRED_CAND", "192.0.2.51", "443", "cand.example.invalid", "", "CAND")
	anyOld := "anytls://SYNTH_PW@192.0.2.52:443?sni=any.example.invalid#OLD"

	t.Run("strict-live-blocks-insecure", func(t *testing.T) {
		live := synthNodeConfig("  OLD: '"+strictOld+"'", "  CAND: '"+insecureCand+"'")
		env := newSynthEnv(t, live, strictOld+"\n"+insecureCand, true, true)
		st := env.svc.trojanCertState(live)
		if !st.ProofReady || st.Proof["OLD"] != TrojanCertModeStrict || st.Proof["CAND"] != TrojanCertModeInsecure {
			t.Fatalf("unexpected proof: ready=%v %v", st.ProofReady, st.Proof)
		}
		rec := []quality.GroupRecommendation{{Group: "ai_service", Added: []string{"CAND"}, Removed: []string{"OLD"}}}
		if blocked, reason := autoSafeBlocked(rec, st, nil); !blocked || reason != autoSafeCertGuardReason {
			t.Fatalf("strict live must block insecure: blocked=%v reason=%q", blocked, reason)
		}
		if blocked, _ := env.svc.autoSafeLiveGuard(ctx, rec); !blocked {
			t.Fatal("layer 2/3 fresh live guard must block")
		}
		if env.svc.state.Get().AutoPaused {
			t.Fatal("AutoPaused must not be tripped")
		}
	})

	t.Run("other-protocol-live-blocks-insecure", func(t *testing.T) {
		live := synthNodeConfig("  OLD: '"+anyOld+"'", "  CAND: '"+insecureCand+"'")
		env := newSynthEnv(t, live, insecureCand, true, true)
		st := env.svc.trojanCertState(live)
		if st.AliasProto["OLD"] != "anytls" || st.Proof["CAND"] != TrojanCertModeInsecure {
			t.Fatalf("unexpected live parse/proof: proto=%q proof=%v", st.AliasProto["OLD"], st.Proof)
		}
		rec := []quality.GroupRecommendation{{Group: "ai_service", Added: []string{"CAND"}, Removed: []string{"OLD"}}}
		if blocked, _ := autoSafeBlocked(rec, st, nil); !blocked {
			t.Fatal("other protocol live must block insecure switch")
		}
		if blocked, _ := env.svc.autoSafeLiveGuard(ctx, rec); !blocked {
			t.Fatal("fresh guard must block other protocol live")
		}
		if env.svc.state.Get().AutoPaused {
			t.Fatal("AutoPaused must not be tripped")
		}
	})

	t.Run("unknown-unproven-live-blocks-insecure", func(t *testing.T) {
		live := synthNodeConfig("  OLD: '"+strictOld+"'", "  CAND: '"+insecureCand+"'")
		env := newSynthEnv(t, live, strictOld+"\n"+insecureCand, false, true)
		st := env.svc.trojanCertState(live)
		if st.ProofReady {
			t.Fatal("without sidecar proof must not be ready")
		}
		rec := []quality.GroupRecommendation{{Group: "ai_service", Added: []string{"CAND"}, Removed: []string{"OLD"}}}
		if blocked, _ := autoSafeBlocked(rec, st, nil); !blocked {
			t.Fatal("unknown/unproven live must block insecure switch")
		}
		if blocked, _ := env.svc.autoSafeLiveGuard(ctx, rec); !blocked {
			t.Fatal("fresh guard must block unproven live")
		}
	})

	t.Run("proven-insecure-live-allows-insecure", func(t *testing.T) {
		live := synthNodeConfig("  OLD: '"+insecureOld+"'", "  CAND: '"+insecureCand+"'")
		env := newSynthEnv(t, live, insecureOld+"\n"+insecureCand, true, true)
		st := env.svc.trojanCertState(live)
		if !st.ProofReady || st.Proof["OLD"] != TrojanCertModeInsecure || st.Proof["CAND"] != TrojanCertModeInsecure {
			t.Fatalf("insecure proof missing: ready=%v %v", st.ProofReady, st.Proof)
		}
		rec := []quality.GroupRecommendation{{Group: "ai_service", Added: []string{"CAND"}, Removed: []string{"OLD"}}}
		if blocked, reason := autoSafeBlocked(rec, st, nil); blocked {
			t.Fatalf("proven insecure replacement must allow: %s", reason)
		}
		if blocked, reason := env.svc.autoSafeLiveGuard(ctx, rec); blocked {
			t.Fatalf("fresh guard rejected proven insecure: %s", reason)
		}
		// Preview DTO exposes risk metadata.
		raw, err := json.Marshal(struct {
			Report CandidateReport
			Row    ReviewRow
		}{CandidateReport{CertMode: TrojanCertModeInsecure, InsecureTLS: true}, ReviewRow{Name: "CAND", CertMode: TrojanCertModeInsecure, InsecureTLS: true}})
		if err != nil || !strings.Contains(string(raw), "cert_mode") || !strings.Contains(string(raw), "insecure_tls") {
			t.Fatalf("preview DTO missing cert metadata: %s err=%v", raw, err)
		}
	})

	t.Run("strict-candidate-is-not-a-downgrade", func(t *testing.T) {
		live := synthNodeConfig("  OLD: '"+insecureOld+"'", "  CAND: '"+strictCand+"'")
		env := newSynthEnv(t, live, insecureOld+"\n"+strictCand, true, true)
		st := env.svc.trojanCertState(live)
		rec := []quality.GroupRecommendation{{Group: "ai_service", Added: []string{"CAND"}, Removed: []string{"OLD"}}}
		if blocked, reason := autoSafeBlocked(rec, st, nil); blocked {
			t.Fatalf("strict candidate must not be blocked: %s", reason)
		}
	})

	t.Run("manual-publish-reviewed-allows-insecure-config", func(t *testing.T) {
		dir := t.TempDir()
		qm, err := quality.NewManager(dir, config.QualityConfig{Enabled: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		pol := qm.Store().Policy()
		pol.PublishMode = "manual"
		if err := qm.Store().SavePolicy(pol); err != nil {
			t.Fatal(err)
		}
		dep := &synthDeployer{live: "", sha: "manual-live-sha"}
		svc := NewService(config.StudioConfig{DeployMode: "local"}, nil, qm, nil, dir)
		svc.SetDeployer(dep)
		rep := svc.Rebuild(ctx)
		if _, err := svc.PublishReviewed(ctx, rep.Revision); err != nil {
			t.Fatalf("manual PublishReviewed must remain available: %v", err)
		}
		if len(dep.publishes) != 1 {
			t.Fatalf("manual publish not called: %d", len(dep.publishes))
		}
	})
}

func TestTrojanDiskAndOutputHygiene(t *testing.T) {
	uriOld := synthTrojanURI("SYNTH_CRED_SECRET_OLD", "192.0.2.60", "443", "secret-old.example.invalid", "cert_pin=SYNTH_PIN_SECRET", "OLD")
	uriCand := synthTrojanURI("SYNTH_CRED_SECRET_CAND", "192.0.2.61", "443", "secret-cand.example.invalid", "", "CAND")
	live := synthNodeConfig("  OLD: '"+uriOld+"'", "  CAND: '"+uriCand+"'")
	env := newSynthEnv(t, live, uriOld+"\n"+uriCand, true, true)
	st := env.svc.trojanCertState(live)
	if !st.ProofReady {
		t.Fatal("expected proof for hygiene fixture")
	}
	// Attach a memory-only payload that must never touch disk.
	side, _ := env.qm.LatestTrojanSidecar()
	if !env.qm.SetTrojanSidecarPayload(side.RunID, "SYNTH_SIDECAR_PAYLOAD_SECRET") {
		t.Fatal("payload attach failed")
	}
	now := time.Now()
	score := quality.NodeScore{
		Name: "SYNTH_SCORE", Proto: "trojan", Alive: true, Binding: "synth-binding",
		CertMode: TrojanCertModeInsecure, InsecureTLS: true, LastCheckedAt: now.Format(time.RFC3339),
	}
	if err := env.qm.Store().SaveScores(map[string]quality.NodeScore{score.Name: score}); err != nil {
		t.Fatal(err)
	}
	if err := env.qm.Store().SaveRun(quality.QualityRun{ID: "run-hygiene", Status: "succeeded", Nodes: []quality.NodeScore{score}}, 20); err != nil {
		t.Fatal(err)
	}
	// NodeScore JSON must remain persistence-clean.
	nraw, _ := json.Marshal(score)
	if strings.Contains(string(nraw), "cert_mode") || strings.Contains(string(nraw), "insecure_tls") {
		t.Fatalf("NodeScore JSON must not serialize cert fields: %s", nraw)
	}

	secrets := []string{
		"SYNTH_CRED_SECRET_OLD", "SYNTH_CRED_SECRET_CAND", "SYNTH_PIN_SECRET",
		"SYNTH_SIDECAR_PAYLOAD_SECRET", "cert_mode", "insecure_tls", "trojan://",
	}
	_ = filepath.Walk(env.dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if strings.Contains(filepath.ToSlash(path), "/subscriptions/") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		for _, secret := range secrets {
			if strings.Contains(string(raw), secret) {
				t.Errorf("non-subscription disk file %s leaked %q", path, secret)
			}
		}
		return nil
	})

	// Output DTOs and accepted L3 formatting must never include credentials/pins.
	if raw, _ := json.Marshal(quality.NodeScore{Name: "N", CertMode: TrojanCertModeInsecure, InsecureTLS: true}); strings.Contains(string(raw), "cert_mode") {
		t.Fatalf("NodeScore response leaked cert fields: %s", raw)
	}
	repRaw, _ := json.Marshal(CandidateReport{CertMode: TrojanCertModeInsecure, InsecureTLS: true, StarterPreview: RedactConfigForPreview(live)})
	for _, secret := range []string{"SYNTH_CRED_SECRET", "SYNTH_PIN_SECRET", "192.0.2.6", "trojan://"} {
		if strings.Contains(string(repRaw), secret) {
			t.Fatalf("CandidateReport JSON leaked %q: %s", secret, repRaw)
		}
	}
	if _, err := extractLiveTrojanStrict(synthNodeConfig("  BAD: 'trojan://SYNTH_CRED_SECRET_OLD@192.0.2.60:notaport?sni=x.example.invalid'")); err == nil {
		t.Fatal("malformed URI unexpectedly accepted")
	} else if strings.Contains(err.Error(), "SYNTH_CRED_SECRET") || strings.Contains(err.Error(), "192.0.2.60") {
		t.Fatalf("extraction error leaked sensitive value: %v", err)
	}
}
