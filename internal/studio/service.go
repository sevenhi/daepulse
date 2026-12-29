package studio

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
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
	household Household
	autoMu    sync.Mutex
	mu        sync.RWMutex
	cfg       config.StudioConfig
	subs      *subscriptions.Manager
	quality   *quality.Manager
	dae       *dae.Client
	deployer  Deployer
	state     *StateStore
	rules     *RulesStore
	geo       *GeoDataManager
	last      *CandidateReport
}

func NewService(cfg config.StudioConfig, subs *subscriptions.Manager, qm *quality.Manager, daeCli *dae.Client, dataDir ...string) *Service {
	dd := ""
	if len(dataDir) > 0 {
		dd = dataDir[0]
	}
	dep := NewDeployer(cfg, WithDataDir(dd), WithDAEClient(daeCli))
	rs := OpenRulesStore(dd)
	return &Service{
		cfg:      cfg,
		subs:     subs,
		quality:  qm,
		dae:      daeCli,
		deployer: dep,
		state:    OpenStateStore(dd),
		rules:    rs,
		geo:      NewGeoDataManager(cfg, rs, qm, dep),
	}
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
				scores := verifiedScores(s.quality.Store(), liveText, nodes, time.Now())
				review = &AIReview{}
				fullConfig, groupDiffs, recs = s.managedCandidate(liveText, scores, review)
				// Older results may only populate the historical retest list.
				if len(scores) == 0 {
					history := mappedScores(s.quality.Store(), liveText, nodes, time.Now(), 8*24*time.Hour, true)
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

	report := CandidateReport{
		AIReview:          review,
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
	if s.quality != nil {
		policy = s.quality.Store().Policy()
		if runs := s.quality.Store().RunIndex(); len(runs) > 0 {
			runID = runs[0].ID
		}
	}

	digest, _ := json.Marshal([]any{expectedSHA, reviewed, policy, runID, configMode, rb.LiveSHA})
	report.Revision = sha256Short(digest)
	s.mu.Lock()
	cp := report
	s.last = &cp
	s.mu.Unlock()
	return report, DeployPayload{ConfigMode: report.ConfigMode, FullConfig: fullConfig, RedactedPreview: report.StarterPreview, PinnedAINodes: report.PinnedAINodes, ExpectedLiveSHA: expectedSHA}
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
	payload.Trigger = trigger
	res, err := dep.Publish(ctx, payload)

	_ = s.state.Update(func(st *StudioState) {
		cp := res
		st.LastDeploy = &cp
		if trigger == "auto_safe" {
			if err == nil && res.OK {
				st.LastAutoPublishAt = time.Now().Format(time.RFC3339)
				st.AutoPaused = false
				st.AutoPauseReason = ""
			} else {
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

// MaybeAutoPublish evaluates auto_safe guardrails after a scheduled quality run succeeds.
func (s *Service) MaybeAutoPublish(ctx context.Context, run quality.QualityRun) (bool, string) {
	s.autoMu.Lock()
	defer s.autoMu.Unlock()
	if s.quality == nil {
		return false, "quality manager unavailable"
	}
	pol := s.quality.PublicPolicy()
	if !pol.Enabled || pol.PublishMode != "auto_safe" {
		return false, "publish_mode!=" + "auto_safe"
	}
	st := s.state.Get()
	if st.AutoPaused {
		return false, "auto_paused: " + st.AutoPauseReason
	}
	if quality.InBlackoutWindow(time.Now(), pol.BlackoutWindows) {
		return false, "in blackout window"
	}
	if st.LastAutoPublishAt != "" {
		if t, err := time.Parse(time.RFC3339, st.LastAutoPublishAt); err == nil {
			if time.Since(t) < defaultCooldownHours*time.Hour {
				return false, "cooldown active"
			}
		}
	}

	runs := s.quality.Store().RunIndex()
	if run.Trigger != "schedule" || run.Status != "succeeded" || len(runs) == 0 || runs[0].ID != run.ID || runs[0].Trigger != "schedule" || runs[0].Status != "succeeded" {
		return false, "需要最新完整的定时评测"
	}
	rep := s.Rebuild(ctx)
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
	if err != nil {
		log.Printf("studio auto_safe publish failed (rolled_back=%v): %v", res.RolledBack, err)
		return false, err.Error()
	}
	return true, res.Message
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
