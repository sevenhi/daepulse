package studio

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

const defaultCooldownHours = 6

type Service struct {
	readiness  *readinessInputs
	household  Household
	autoMu     sync.Mutex
	commitMu   sync.Mutex
	histCertMu sync.Mutex
	histCert   map[string]string
	now        func() time.Time
	autoNow    func() time.Time
	mu         sync.RWMutex
	cfg        config.StudioConfig
	subs       *subscriptions.Manager
	quality    *quality.Manager
	dae        *dae.Client
	deployer   Deployer
	state      *StateStore
	rules      *RulesStore
	geo        *GeoDataManager
	last       *CandidateReport
	// Memory-only Trojan invalidation diagnostics (never persisted).
	lastTrojanStale     []TrojanStaleBinding
	trojanInvalidations int
}

func NewService(cfg config.StudioConfig, subs *subscriptions.Manager, qm *quality.Manager, daeCli *dae.Client, dataDir ...string) *Service {
	dd := ""
	if len(dataDir) > 0 {
		dd = dataDir[0]
	}
	dep := NewDeployer(cfg, WithDataDir(dd), WithDAEClient(daeCli))
	rs := OpenRulesStore(dd)
	svc := &Service{
		cfg:      cfg,
		subs:     subs,
		quality:  qm,
		dae:      daeCli,
		deployer: dep,
		state:    OpenStateStore(dd),
		rules:    rs,
		geo:      NewGeoDataManager(cfg, rs, qm, dep),
	}
	if qm != nil {
		qm.SetTrojanSidecarInvalidator(func(prev []quality.TrojanSidecar, next subscriptions.Snapshot) {
			svc.handleTrojanSidecarInvalidation(prev, next)
		})
	}
	return svc
}

func (s *Service) handleTrojanSidecarInvalidation(prev []quality.TrojanSidecar, next subscriptions.Snapshot) {
	var payload *trojanSidecarPayload
	for _, sc := range prev {
		if p, ok := sc.Payload.(*trojanSidecarPayload); ok && p != nil {
			payload = p
		}
	}
	var stale []TrojanStaleBinding
	if payload != nil && len(payload.Bindings) > 0 {
		srcExt, err := extractSourceTrojanStrict(next)
		var nextInputs []TrojanNodeInput
		if err == nil {
			nextInputs = srcExt.Inputs
		}
		var nextSnap TrojanSnapshot
		if ts, serr := BuildTrojanSnapshot(payload.LiveInputs, nextInputs); serr == nil {
			nextSnap = ts
		}
		stale = InvalidateTrojanBindings(payload.Bindings, nextSnap)
	}
	s.mu.Lock()
	s.lastTrojanStale = stale
	s.trojanInvalidations++
	s.mu.Unlock()
}

// LastTrojanStaleBindings returns the latest in-memory invalidation result.
func (s *Service) LastTrojanStaleBindings() []TrojanStaleBinding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]TrojanStaleBinding(nil), s.lastTrojanStale...)
}

// TrojanInvalidationCount reports how many source-generation invalidation
// callbacks have fired in this process.
func (s *Service) TrojanInvalidationCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.trojanInvalidations
}

func (s *Service) SetDeployer(d Deployer) {
	s.mu.Lock()
	s.deployer = d
	s.mu.Unlock()
}

func (s *Service) SetSecretSync(fn SecretSyncFunc) {
	s.mu.Lock()
	if cd, ok := s.deployer.(*commandDeployer); ok {
		cd.secretSync = fn
	}
	s.mu.Unlock()
}

func (s *Service) State() *StateStore   { return s.state }
func (s *Service) Rules() *RulesStore   { return s.rules }
func (s *Service) Geo() *GeoDataManager { return s.geo }

func (s *Service) Start() {
	if s.geo != nil {
		s.geo.Start()
	}
}

func (s *Service) Stop() {
	if s.geo != nil {
		s.geo.Stop()
	}
}

// AvailableLiveNodes returns deduplicated node alias names from live config and subscriptions (zero URIs).
func (s *Service) AvailableLiveNodes(ctx context.Context) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		n := strings.TrimSpace(name)
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	s.mu.RLock()
	dep := s.deployer
	s.mu.RUnlock()
	if s.cfg.DeployMode == "local" {
		if liveText, _, err := dep.ReadLiveConfig(ctx); err == nil && liveText != "" {
			for _, a := range ExtractNodeAliases(liveText) {
				add(a)
			}
		}
	}
	if len(out) == 0 && s.subs != nil {
		if mn, err := s.subs.CachedNodes(); err == nil {
			for _, n := range mn {
				add(n.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (s *Service) InvalidateCache() {
	s.mu.Lock()
	s.last = nil
	s.readiness = nil
	s.mu.Unlock()
}

func (s *Service) Candidate(ctx context.Context) CandidateReport {
	s.mu.RLock()
	cached := s.last
	s.mu.RUnlock()
	if cached != nil {
		generated, err := time.Parse(time.RFC3339, cached.GeneratedAt)
		if age := time.Since(generated); err != nil || age < 0 || age >= time.Minute {
			return s.Rebuild(ctx)
		}
		// Always refresh live runtime flags like AutoPaused / LastDeploy
		st := s.state.Get()
		cp := *cached
		cp.AutoPaused = st.AutoPaused
		cp.AutoPauseReason = st.AutoPauseReason
		cp.LastAutoPublishAt = st.LastAutoPublishAt
		cp.LastDeploy = st.LastDeploy
		return cp
	}
	return s.Rebuild(ctx)
}

func (s *Service) Rebuild(ctx context.Context) CandidateReport {
	report, _ := s.build(ctx)
	return report
}

// A publish must use the payload from its own validation, never another concurrent rebuild.
func (s *Service) build(ctx context.Context) (CandidateReport, DeployPayload) {
	configMode := subscriptions.ConfigModeFreshManaged
	if s.subs != nil {
		subMode := s.subs.Summary().ConfigMode
		if subMode == subscriptions.ConfigModeExistingLayered || (subMode == subscriptions.ConfigModeAuto && s.cfg.DeployMode == "local" && fileExists(s.cfg.ConfigPath)) {
			configMode = subscriptions.ConfigModeExistingLayered
		} else if subMode == subscriptions.ConfigModeAuto && s.hasLiveGroups(ctx) {
			configMode = subscriptions.ConfigModeExistingLayered
		}
	} else if s.hasLiveGroups(ctx) {
		configMode = subscriptions.ConfigModeExistingLayered
	}

	var pinnedAI []string
	var recs []quality.GroupRecommendation
	publishMode := "manual"
	if s.quality != nil {
		pol := s.quality.PublicPolicy()
		pinnedAI = pol.PinnedAINodes
		if pol.PublishMode == "auto_safe" {
			publishMode = "auto_safe"
		}

	}
	if recs == nil {
		recs = []quality.GroupRecommendation{}
	}

	var nodes []subscriptions.ParsedNode
	if s.subs != nil {
		if mn, err := s.subs.CachedNodes(); err == nil {
			nodes = mn
		}
	}

	s.mu.RLock()
	dep := s.deployer
	s.mu.RUnlock()
	rb := dep.Inspect(ctx)

	var fullConfig, redactedPreview, expectedSHA string
	var groupDiffs []GroupDiff
	var livePatchedBase string
	var review *AIReview

	if configMode == subscriptions.ConfigModeExistingLayered && s.cfg.DeployMode == "local" {
		if liveText, sha, err := dep.ReadLiveConfig(ctx); err == nil && liveText != "" {
			expectedSHA = sha
			livePatchedBase = liveText
			fullConfig = liveText
			if s.quality != nil {
				now := s.currentTime()
				certState := s.trojanCertState(liveText)
				scores := verifiedScores(s.quality.Store(), liveText, nodes, now)
				// Compare prior in-memory cert provenance before attaching the
				// current proof mode; enrich would otherwise hide a cert change.
				s.bindHistoryCert(scores, certState)
				enrichScoresCert(scores, certState)
				review = &AIReview{}
				fullConfig, groupDiffs, recs = s.managedCandidate(liveText, scores, review)
				// Older results may only populate the historical retest list.
				if len(scores) == 0 {
					history := mappedScores(s.quality.Store(), liveText, nodes, now, 8*24*time.Hour, true)
					if len(history) > 0 {
						past := reviewAI(history, s.quality.LiveGroupMembers()["ai_service"], s.quality.Store().Policy(), s.household)
						past.Historical = true
						review = &past
					}
				}
				review.Total = len(nodes)
			}
			redactedPreview = RedactConfigForPreview(fullConfig)
		}
	}
	if fullConfig == "" && configMode == subscriptions.ConfigModeFreshManaged {
		fullConfig, redactedPreview, _ = GenerateStarterConfig(nodes, pinnedAI)
	}
	if groupDiffs == nil {
		groupDiffs = []GroupDiff{}
	}

	// Custom drafts are applied only by the scoped routing release endpoint.
	checks := RunInvariantLint(fullConfig, redactedPreview, pinnedAI, configMode == subscriptions.ConfigModeExistingLayered)
	passed := 0
	allRequiredOK := true
	for _, c := range checks {
		if c.Status == "pass" {
			passed++
		} else if c.Required && c.Status == "fail" {
			allRequiredOK = false
		}
	}

	hasChanges := false
	if configMode == subscriptions.ConfigModeExistingLayered {
		for _, d := range groupDiffs {
			if len(d.Added) > 0 || len(d.Removed) > 0 {
				hasChanges = true
				break
			}
		}

	} else {
		hasChanges = strings.TrimSpace(fullConfig) != ""
	}

	st := s.state.Get()
	targetOK := rb.DeployEnabled && rb.State != "READONLY"
	targetReachable := rb.State != "ERROR"
	needUpdate := configMode != subscriptions.ConfigModeExistingLayered || hasChanges
	missingBase := configMode == subscriptions.ConfigModeExistingLayered && (livePatchedBase == "" || expectedSHA == "")
	deployReady := targetOK && targetReachable && allRequiredOK && needUpdate && !missingBase
	blockMsg := ""
	switch {
	case !targetOK:
		blockMsg = "未配置路由器写入目标（deploy_mode: readonly），仅支持只读预览"
	case !targetReachable:
		if strings.TrimSpace(rb.Detail) != "" {
			blockMsg = rb.Detail
		} else {
			blockMsg = "无法连接路由器管理脚本"
		}
	case missingBase:
		blockMsg = "未能读取已有配置及其指纹，已阻止发布"
	case !allRequiredOK:
		blockMsg = "配置校验未通过，请展开校验明细查看原因"
	}

	reportCertMode := ""
	reportInsecure := false
	for _, d := range groupDiffs {
		if d.InsecureTLS {
			reportInsecure = true
		}
		if d.CertMode != "" {
			reportCertMode = d.CertMode
		}
	}
	if reportInsecure {
		reportCertMode = TrojanCertModeInsecure
	}
	report := CandidateReport{
		AIReview:          review,
		CertMode:          reportCertMode,
		InsecureTLS:       reportInsecure,
		GeneratedAt:       time.Now().Format(time.RFC3339),
		ConfigMode:        configMode,
		PublishMode:       publishMode,
		AutoPaused:        st.AutoPaused,
		AutoPauseReason:   st.AutoPauseReason,
		LastAutoPublishAt: st.LastAutoPublishAt,
		CooldownHours:     defaultCooldownHours,
		HasChanges:        hasChanges,

		DeployReady:     deployReady,
		DeployBlockMsg:  blockMsg,
		LintPassed:      passed,
		LintTotal:       len(checks),
		LintChecks:      checks,
		Rollback:        rb,
		Recommendations: recs,
		GroupDiffs:      groupDiffs,
		LastDeploy:      st.LastDeploy,
		StarterPreview:  redactedPreview,
		NodeCount:       len(nodes),
		PinnedAINodes:   pinnedAI,
	}

	reviewed := fullConfig
	if configMode == subscriptions.ConfigModeFreshManaged {
		if secret := ExtractAPISecret(fullConfig); secret != "" {
			reviewed = strings.Replace(reviewed, secret, "<generated>", 1)
		}
	}
	var policy quality.Policy
	var runID string
	var policyRev, scoresRev, runsRev uint64
	if s.quality != nil {
		policy = s.quality.Store().Policy()
		if runs := s.quality.Store().RunIndex(); len(runs) > 0 {
			runID = runs[0].ID
		}
		rev := s.quality.Store().Revision()
		policyRev, scoresRev, runsRev = rev.Policy, rev.Scores, rev.Runs
	}
	policyJSON, _ := json.Marshal(policy)

	digest, _ := json.Marshal([]any{expectedSHA, reviewed, policy, runID, configMode, rb.LiveSHA})
	report.Revision = sha256Short(digest)
	s.mu.Lock()
	cp := report
	s.last = &cp
	s.mu.Unlock()
	return report, DeployPayload{
		ConfigMode:               report.ConfigMode,
		FullConfig:               fullConfig,
		RedactedPreview:          report.StarterPreview,
		PinnedAINodes:            report.PinnedAINodes,
		ExpectedLiveSHA:          expectedSHA,
		ExpectedPolicyJSON:       string(policyJSON),
		ExpectedRunID:            runID,
		ExpectedPolicyRev:        policyRev,
		ExpectedScoresRev:        scoresRev,
		ExpectedRunsRev:          runsRev,
		ExpectedSourceGeneration: s.sourceGeneration(),
	}
}

func (s *Service) Publish(ctx context.Context) (PublishResult, error) {
	return s.PublishWithTrigger(ctx, "manual")
}

func (s *Service) PublishWithTrigger(ctx context.Context, trigger string) (PublishResult, error) {
	return s.publish(ctx, trigger, "", false)
}
func (s *Service) PublishReviewed(ctx context.Context, revision string) (PublishResult, error) {
	return s.publish(ctx, "manual", revision, true)
}
func (s *Service) publish(ctx context.Context, trigger, revision string, reviewed bool) (PublishResult, error) {
	rep, payload := s.build(ctx)
	if reviewed && (revision == "" || revision != rep.Revision) {
		return PublishResult{}, fmt.Errorf("配置、评测或策略已变化，请刷新差异后重新审核")
	}
	if trigger == "auto_safe" && (!reviewed || len(rep.Recommendations) != 1 || s.quality == nil || rep.PublishMode != "auto_safe" || s.state.Get().AutoPaused) {
		return PublishResult{}, fmt.Errorf("自动发布未启用")
	}
	if trigger == "auto_safe" && rep.ConfigMode == subscriptions.ConfigModeFreshManaged {
		return PublishResult{}, fmt.Errorf("新机模板仅允许手动发布")
	}
	if trigger == "auto_safe" {
		if reason := autoSafeDiffGuardReason(rep.GroupDiffs); reason != "" && len(rep.Recommendations) == 0 {
			log.Printf("studio auto_safe: publish blocked by downgrade guard (%s)", reason)
			return PublishResult{Mode: s.cfg.DeployMode, ConfigMode: rep.ConfigMode, Trigger: trigger, Message: reason, At: time.Now().Format(time.RFC3339)}, fmt.Errorf("%s", reason)
		}
		if blocked, reason := s.autoSafeLiveGuard(ctx, rep.Recommendations); blocked {
			log.Printf("studio auto_safe: publish blocked by downgrade guard (%s)", reason)
			return PublishResult{Mode: s.cfg.DeployMode, ConfigMode: rep.ConfigMode, Trigger: trigger, Message: reason, At: time.Now().Format(time.RFC3339)}, fmt.Errorf("%s", reason)
		}
	}
	if !rep.DeployReady {
		msg := rep.DeployBlockMsg
		if msg == "" && !rep.HasChanges {
			msg = "当前线上配置已是最优，无需更新"
		}
		return PublishResult{
			Mode:       s.cfg.DeployMode,
			ConfigMode: rep.ConfigMode,
			Trigger:    trigger,
			Message:    msg,
			At:         time.Now().Format(time.RFC3339),
		}, fmt.Errorf("%s", msg)
	}

	s.mu.RLock()
	dep := s.deployer
	s.mu.RUnlock()
	s.commitMu.Lock()
	if trigger == "auto_safe" && s.quality != nil {
		if reason := s.autoPublishGate(s.quality.Store().Policy()); reason != "" {
			s.commitMu.Unlock()
			s.recordPublishDeferred(reason)
			log.Printf("studio auto_safe: publish deferred right before commit (%s)", reason)
			return PublishResult{
				Mode:           s.cfg.DeployMode,
				ConfigMode:     rep.ConfigMode,
				Trigger:        trigger,
				Message:        reason,
				DeferredReason: reason,
				At:             s.currentTime().Format(time.RFC3339),
			}, nil
		}
	}
	payload.Trigger = trigger
	var gatePassed bool
	var gatePauseEpoch uint64
	var gatePausePinned bool
	var finalGateCheck func(uint64) string
	if trigger == "auto_safe" && s.quality != nil {
		expected := payload
		expectedRecs := rep.Recommendations
		payload.PreCommitCheck = func() string {
			reason, epoch, finalCheck := s.autoPublishCommitGate(ctx, dep, expected, expectedRecs)
			if reason != "" {
				return reason
			}
			if !gatePausePinned {
				// Pin the pause epoch once for the entire publish attempt. Every
				// later check must match this baseline; a pause+resume during a
				// blocking precheck increments the epoch and is rejected here.
				gatePauseEpoch = epoch
				gatePausePinned = true
			} else if epoch != gatePauseEpoch {
				return "auto_state_changed"
			}
			finalGateCheck = finalCheck
			gatePassed = true
			return ""
		}
		payload.FinalCommitCheck = func() string {
			if finalGateCheck == nil {
				return "auto_state_changed"
			}
			return finalGateCheck(gatePauseEpoch)
		}
	}
	res, err := dep.Publish(ctx, payload)
	s.commitMu.Unlock()

	if res.DeferredReason != "" {
		s.recordPublishDeferred(res.DeferredReason)
		if trigger == "auto_safe" {
			return res, nil
		}
		if err == nil {
			err = fmt.Errorf("%s", res.Message)
		}
		return res, err
	}
	_ = s.state.Update(func(st *StudioState) {
		cp := res
		st.LastDeploy = &cp
		if trigger == "auto_safe" {
			if err == nil && res.OK {
				st.LastAutoPublishAt = s.currentTime().Format(time.RFC3339)
				// Only update pause fields when the exact approval epoch still
				// matches; a concurrent AutoPaused=true must never be cleared.
				if gatePassed && st.AutoPauseEpoch == gatePauseEpoch && !st.AutoPaused {
					st.AutoPaused = false
					st.AutoPauseReason = ""
					st.PublishDeferredReason = ""
				}
			} else if !gatePassed || st.AutoPauseEpoch == gatePauseEpoch {
				st.AutoPaused = true
				st.AutoPauseReason = res.Message
			}
		}
	})
	s.InvalidateCache()
	return res, err
}

func (s *Service) Rollback(ctx context.Context) (PublishResult, error) {
	s.mu.RLock()
	dep := s.deployer
	s.mu.RUnlock()
	res, err := dep.Rollback(ctx)
	_ = s.state.Update(func(st *StudioState) {
		cp := res
		st.LastDeploy = &cp
	})
	s.InvalidateCache()
	return res, err
}

func (s *Service) VerifyNow(ctx context.Context) ([]StepResult, bool) {
	s.mu.RLock()
	dep := s.deployer
	s.mu.RUnlock()
	return dep.VerifyConnectivity(ctx)
}

func (s *Service) ResumeAuto() error {
	return s.state.Update(func(st *StudioState) {
		st.AutoPaused = false
		st.AutoPauseReason = ""
	})
}

// trojanCertState collects strict live/source proof metadata. Proof requires a
// current in-process quality sidecar tied to the latest succeeded run; after a
// restart no proof is inherited from disk.
func (s *Service) trojanCertState(live string) trojanCertState {
	st := trojanCertState{
		AliasProto: map[string]string{},
		Proof:      map[string]string{},
	}
	liveExt, err := extractLiveTrojanStrict(live)
	if err != nil {
		return st
	}
	st.ExtractOK = true
	st.LiveAliases = liveExt
	st.LiveInputs = liveExt.Inputs
	st.AliasProto = liveExt.AliasProto
	if s.quality == nil || s.subs == nil {
		return st
	}
	snap := s.subs.CachedSnapshot()
	s.quality.ObserveSourceSnapshot(snap)
	side, ok := s.quality.LatestTrojanSidecar()
	if !ok || side.Generation != snap.Generation || side.Snapshot.TrojanSourceIncomplete {
		return st
	}
	runs := s.quality.Store().RunIndex()
	if len(runs) == 0 || runs[0].Status != "succeeded" || runs[0].ID != side.RunID {
		return st
	}
	proof, ts, _, err := buildTrojanProofFromSnapshot(live, side.Snapshot)
	if err != nil {
		return st
	}
	st.Proof = proof
	st.Bindings = ts.Pairs
	st.SourceSnap = side.Snapshot
	st.ProofRun = side.RunID
	st.ProofReady = true
	s.quality.SetTrojanSidecarPayload(side.RunID, &trojanSidecarPayload{
		Bindings:   ts.Pairs,
		LiveInputs: liveExt.Inputs,
	})
	return st
}

const autoSafeLiveReadReason = "自动发布前无法重新读取线上配置，需人工复核"

func autoSafeDiffGuardReason(diffs []GroupDiff) string {
	for _, d := range diffs {
		if d.Reason == autoSafeCertGuardReason {
			return autoSafeCertGuardReason
		}
	}
	return ""
}

func (s *Service) autoSafeLiveGuard(ctx context.Context, recs []quality.GroupRecommendation) (bool, string) {
	if len(recs) == 0 {
		return false, ""
	}
	s.mu.RLock()
	dep := s.deployer
	s.mu.RUnlock()
	live, _, err := dep.ReadLiveConfig(ctx)
	if err != nil {
		return true, autoSafeLiveReadReason
	}
	st := s.trojanCertState(live)
	return autoSafeBlocked(recs, st, nil)
}

// MaybeAutoPublish evaluates auto_safe guardrails after a scheduled quality run succeeds.
func (s *Service) MaybeAutoPublish(ctx context.Context, run quality.QualityRun) (bool, string) {
	s.autoMu.Lock()
	defer s.autoMu.Unlock()
	if s.quality == nil {
		return false, "quality manager unavailable"
	}
	pol := s.quality.Store().Policy()
	if !pol.Enabled || pol.PublishMode != "auto_safe" {
		return false, "publish_mode!=" + "auto_safe"
	}
	st := s.state.Get()
	if st.AutoPaused {
		return false, "auto_paused: " + st.AutoPauseReason
	}
	if reason := s.autoPublishGate(pol); reason != "" {
		s.recordPublishDeferred(reason)
		if reason == autoPublishDeferredBlackout {
			log.Printf("studio auto_safe: publish deferred at entry (%s)", reason)
		}
		return false, reason
	}
	if st.LastAutoPublishAt != "" {
		if t, err := time.Parse(time.RFC3339, st.LastAutoPublishAt); err == nil {
			if s.currentTime().Sub(t) < defaultCooldownHours*time.Hour {
				return false, "cooldown active"
			}
		}
	}

	runs := s.quality.Store().RunIndex()
	if run.Trigger != "schedule" || run.Status != "succeeded" || len(runs) == 0 || runs[0].ID != run.ID || runs[0].Trigger != "schedule" || runs[0].Status != "succeeded" {
		return false, "需要最新完整的定时评测"
	}
	rep := s.Rebuild(ctx)
	if reason := autoSafeDiffGuardReason(rep.GroupDiffs); reason != "" && len(rep.Recommendations) == 0 {
		log.Printf("studio auto_safe: held for human review (%s)", reason)
		return false, reason
	}
	if blocked, reason := s.autoSafeLiveGuard(ctx, rep.Recommendations); blocked {
		log.Printf("studio auto_safe: downgrade guard blocked (%s)", reason)
		return false, reason
	}
	if !rep.DeployReady {
		return false, rep.DeployBlockMsg
	}
	if !rep.HasChanges {
		return false, "no mapped group diff"
	}

	if runs = s.quality.Store().RunIndex(); len(runs) == 0 || runs[0].ID != run.ID {
		return false, "评测版本已变化"
	}
	log.Printf("studio auto_safe: triggering guarded publish (%s)", rep.ConfigMode)
	res, err := s.publish(ctx, "auto_safe", rep.Revision, true)
	if res.DeferredReason != "" {
		return false, res.DeferredReason
	}
	if err != nil {
		log.Printf("studio auto_safe publish failed (rolled_back=%v): %v", res.RolledBack, err)
		return false, err.Error()
	}
	return true, res.Message
}

const autoPublishDeferredBlackout = "in_blackout_window"
const autoPublishDeferredLiveConfigChanged = "live_config_changed"

func (s *Service) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Service) autoCheckTime() time.Time {
	if s.autoNow != nil {
		return s.autoNow()
	}
	return s.currentTime()
}

func (s *Service) sourceGeneration() uint64 {
	if s.subs == nil {
		return 0
	}
	return s.subs.Generation()
}

func (s *Service) trySourceGeneration() (uint64, bool) {
	if s.subs == nil {
		return 0, true
	}
	return s.subs.TryGeneration()
}

func (s *Service) recordPublishDeferred(reason string) {
	if s.state == nil {
		return
	}
	_ = s.state.Update(func(st *StudioState) {
		st.PublishDeferredReason = reason
	})
}

func sameRecommendations(a, b []quality.GroupRecommendation) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Group != b[i].Group || !slices.Equal(a[i].Added, b[i].Added) || !slices.Equal(a[i].Removed, b[i].Removed) || !slices.Equal(a[i].Current, b[i].Current) || !slices.Equal(a[i].Proposed, b[i].Proposed) {
			return false
		}
	}
	return true
}

// autoPublishCommitGate is the slow/blocking auto-publish gate. It is invoked
// by the real deployer through DeployPayload.PreCommitCheck while the deployer
// lock is held. Slow live-group recomputation and all blocking snapshot reads
// complete here. It also returns a pure in-memory final gate closure which the
// deployer invokes through DeployPayload.FinalCommitCheck after the final
// target existence/SHA-256 re-read and immediately before backup/rename. Every
// refusal returns a deferred reason and never trips AutoPaused.
func (s *Service) autoPublishCommitGate(ctx context.Context, dep Deployer, expected DeployPayload, expectedRecs []quality.GroupRecommendation) (string, uint64, func(uint64) string) {
	if s.quality == nil {
		return "quality_unavailable", 0, nil
	}
	store := s.quality.Store()
	st := s.state.Get()
	if st.AutoPaused {
		return "auto_paused", 0, nil
	}
	epoch := st.AutoPauseEpoch
	pol, runs, revEntry := store.PolicyRuns()
	if !pol.Enabled {
		return "policy_disabled", 0, nil
	}
	if pol.PublishMode != "auto_safe" {
		return "publish_mode_not_auto_safe", 0, nil
	}
	now := s.autoCheckTime()
	if reason := s.autoPublishGateAt(pol, now); reason != "" {
		return reason, 0, nil
	}
	policyJSON, _ := json.Marshal(pol)
	if string(policyJSON) != expected.ExpectedPolicyJSON {
		return "policy_version_changed", 0, nil
	}
	if revEntry.Policy != expected.ExpectedPolicyRev {
		return "policy_version_changed", 0, nil
	}
	if revEntry.Scores != expected.ExpectedScoresRev || revEntry.Runs != expected.ExpectedRunsRev {
		return "evidence_changed", 0, nil
	}
	sourceGen := s.sourceGeneration()
	if sourceGen != expected.ExpectedSourceGeneration {
		return "source_snapshot_changed", 0, nil
	}
	if len(runs) == 0 || runs[0].ID != expected.ExpectedRunID || runs[0].Status != "succeeded" {
		return "evidence_run_changed", 0, nil
	}
	liveText, liveSHA, err := dep.ReadLiveConfig(ctx)
	if err != nil || strings.TrimSpace(liveText) == "" {
		return autoSafeLiveReadReason, 0, nil
	}
	if expected.ExpectedLiveSHA != "" && liveSHA != expected.ExpectedLiveSHA {
		return autoPublishDeferredLiveConfigChanged, 0, nil
	}
	var nodes []subscriptions.ParsedNode
	if s.subs != nil {
		if mn, err := s.subs.CachedNodes(); err == nil {
			nodes = mn
		}
	}
	certState := s.trojanCertState(liveText)
	scores := verifiedScores(store, liveText, nodes, now)
	s.bindHistoryCert(scores, certState)
	enrichScoresCert(scores, certState)
	freshConfig, freshDiffs, freshRecs := s.managedCandidate(liveText, scores)
	if reason := autoSafeDiffGuardReason(freshDiffs); reason != "" && len(freshRecs) == 0 {
		return reason, 0, nil
	}
	if len(freshRecs) == 0 || !sameRecommendations(freshRecs, expectedRecs) || freshConfig != expected.FullConfig {
		return "evidence_changed", 0, nil
	}

	// All slow queries and recomputation are complete. Capture every blocking
	// snapshot now, before the deployer's final target existence/SHA-256 read.
	// After this point FinalCommitCheck performs only non-blocking checks.
	nowAfter := s.autoCheckTime()
	stAfter, stateVersion := s.state.Snapshot()
	if stAfter.AutoPaused {
		return "auto_paused", 0, nil
	}
	if stAfter.AutoPauseEpoch != epoch {
		return "auto_state_changed", 0, nil
	}
	polAfter, runsAfter, revAfter := store.PolicyRuns()
	if !polAfter.Enabled {
		return "policy_disabled", 0, nil
	}
	if polAfter.PublishMode != "auto_safe" {
		return "publish_mode_not_auto_safe", 0, nil
	}
	if reason := s.autoPublishGateAt(polAfter, nowAfter); reason != "" {
		return reason, 0, nil
	}
	policyAfterJSON, _ := json.Marshal(polAfter)
	if string(policyAfterJSON) != expected.ExpectedPolicyJSON {
		return "policy_version_changed", 0, nil
	}
	if len(runsAfter) == 0 || runsAfter[0].ID != expected.ExpectedRunID || runsAfter[0].Status != "succeeded" {
		return "evidence_run_changed", 0, nil
	}
	if revAfter.Policy != revEntry.Policy || revAfter.Policy != expected.ExpectedPolicyRev {
		return "policy_version_changed", 0, nil
	}
	if revAfter.Scores != revEntry.Scores || revAfter.Runs != revEntry.Runs ||
		revAfter.Scores != expected.ExpectedScoresRev || revAfter.Runs != expected.ExpectedRunsRev {
		return "evidence_changed", 0, nil
	}
	srcAfter := s.sourceGeneration()
	if srcAfter != sourceGen || srcAfter != expected.ExpectedSourceGeneration {
		return "source_snapshot_changed", 0, nil
	}

	// Capture the immutable in-memory review snapshot used by the pure final
	// gate. No slow callbacks or LiveGroupProvider queries occur below.
	policyFinalReason, finalLoc := s.autoPublishPolicyPrecheck(polAfter)
	prepared := quality.PrepareEvidencePolicy(polAfter)
	byName := make(map[string]quality.NodeScore, len(scores))
	for _, sc := range scores {
		byName[sc.Name] = sc
	}
	stateFinal := stAfter
	revFinal := revAfter
	srcFinal := srcAfter

	// finalCheck is strictly non-blocking. It evaluates the synchronized
	// snapshots captured above against a fresh review clock, and uses only
	// non-blocking Try* contention checks (no state.Get, store.Revision,
	// sourceGeneration, blocking mutex or I/O). A held writer lock immediately
	// defers instead of waiting and risking a stale backup/overwrite.
	finalCheck := func(safeEpoch uint64) string {
		if ver, ok := s.state.TryVersion(); !ok || ver != stateVersion {
			return "auto_state_changed"
		}
		revNow, ok := store.TryRevision()
		if !ok {
			return "evidence_changed"
		}
		srcNow, ok := s.trySourceGeneration()
		if !ok {
			return "source_snapshot_changed"
		}
		nowFinal := s.autoCheckTime()
		if stateFinal.AutoPaused {
			return "auto_paused"
		}
		if stateFinal.AutoPauseEpoch != safeEpoch {
			return "auto_state_changed"
		}
		if policyFinalReason != "" {
			return policyFinalReason
		}
		if revNow != revFinal {
			if revNow.Policy != revFinal.Policy {
				return "policy_version_changed"
			}
			return "evidence_changed"
		}
		if srcNow != srcFinal || srcFinal != expected.ExpectedSourceGeneration {
			return "source_snapshot_changed"
		}
		if quality.InBlackoutWindow(nowFinal.In(finalLoc), polAfter.BlackoutWindows) {
			return autoPublishDeferredBlackout
		}
		// Fresh 72h validity check for every winning candidate window against the
		// final clock, using only the captured in-memory score snapshot.
		for _, rec := range freshRecs {
			for _, name := range rec.Added {
				sc, ok := byName[name]
				if !ok {
					return "evidence_changed"
				}
				prepared.RefreshEvidence(&sc, nowFinal)
				a := sc.Evidence[rec.Group]
				if !a.Ready || (rec.Group == "ai_service" && !sc.BusinessReady) {
					return "evidence_changed"
				}
			}
		}
		return ""
	}
	if reason := finalCheck(epoch); reason != "" {
		return reason, 0, nil
	}
	return "", epoch, finalCheck
}

// autoPublishGate enforces timezone validity, fail-closed evidence tier and the
// blackout window at MaybeAutoPublish entry and as a fast pre-lock check; the
// complete final gate is autoPublishCommitGate inside the deployer lock.
func (s *Service) autoPublishGate(policy quality.Policy) string {
	return s.autoPublishGateAt(policy, s.autoCheckTime())
}

// autoPublishPolicyDecision is the side-effect-free policy decision shared by
// the real auto-safe gate and the read-only readiness view. It never mutates
// the policy, switches modes, clears AutoPaused or triggers probes.
type autoPublishPolicyDecision struct {
	Reason          string
	Reasons         []string
	TimezoneReason  string
	TierReason      string
	Location        *time.Location
	Timezone        string
	Tier            string
	TierWarning     string
	LocationWarning string
	LegacyTimezone  bool
	RawTier         string
	TierConfirmed   bool
	CapabilityNote  string
}

func evaluateAutoPublishPolicy(policy quality.Policy) autoPublishPolicyDecision {
	locRes := quality.ResolvePolicyLocation(policy)
	tier, tierWarn := quality.ResolveEvidenceTier(policy)
	rawTier := strings.TrimSpace(policy.EvidenceTier)
	d := autoPublishPolicyDecision{
		Location:        locRes.Location,
		Timezone:        locRes.Timezone,
		LocationWarning: locRes.Warning,
		LegacyTimezone:  locRes.Legacy,
		Tier:            tier,
		TierWarning:     tierWarn,
		RawTier:         rawTier,
		TierConfirmed:   policy.EvidenceTierConfirmed,
		CapabilityNote:  quality.EvidenceCapabilityNote(tier),
	}
	// Timezone validity and evidence tier are evaluated independently: an
	// invalid timezone must never mask an unknown/unconfirmed tier, and vice versa.
	if !locRes.Valid {
		d.Location = nil
		if locRes.Legacy {
			d.TimezoneReason = "timezone_unset_legacy"
		} else {
			d.TimezoneReason = "timezone_invalid"
		}
	}
	switch rawTier {
	case "", quality.EvidenceTierMonitorStreaming:
		d.Tier = quality.EvidenceTierMonitorStreaming
		d.TierConfirmed = false
		d.CapabilityNote = quality.EvidenceCapabilityNote(d.Tier)
	case quality.EvidenceTierBuiltinReachability:
		d.Tier = quality.EvidenceTierBuiltinReachability
		d.CapabilityNote = quality.EvidenceCapabilityNote(d.Tier)
		if !policy.EvidenceTierConfirmed {
			d.TierReason = "evidence_tier_not_publishable"
		}
	default:
		// Unknown explicit tiers are never silently downgraded to monitor nor
		// permitted to auto-publish.
		d.Tier = rawTier
		d.TierConfirmed = false
		d.TierReason = "evidence_tier_unknown"
	}
	if d.TimezoneReason != "" {
		d.Reasons = append(d.Reasons, d.TimezoneReason)
	}
	if d.TierReason != "" {
		d.Reasons = append(d.Reasons, d.TierReason)
	}
	d.Reason = strings.Join(d.Reasons, ",")
	return d
}

func (s *Service) autoPublishPolicyPrecheck(policy quality.Policy) (string, *time.Location) {
	d := evaluateAutoPublishPolicy(policy)
	if d.LocationWarning != "" {
		log.Printf("studio auto_safe: %s", d.LocationWarning)
	}
	if d.TierWarning != "" {
		log.Printf("studio auto_safe: %s", d.TierWarning)
	}
	if d.Reason != "" {
		return d.Reason, nil
	}
	return "", d.Location
}

func (s *Service) autoPublishGateAt(policy quality.Policy, now time.Time) string {
	reason, loc := s.autoPublishPolicyPrecheck(policy)
	if reason != "" {
		return reason
	}
	if quality.InBlackoutWindow(now.In(loc), policy.BlackoutWindows) {
		return autoPublishDeferredBlackout
	}
	return ""
}

func (s *Service) hasLiveGroups(ctx context.Context) bool {
	if s.dae == nil {
		return false
	}
	gctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	groups, err := s.dae.GetGroups(gctx)
	// Unknown means preserve existing configuration, never infer a fresh router.
	return err != nil || len(groups) > 0
}
