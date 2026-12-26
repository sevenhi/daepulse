package studio

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

const defaultCooldownHours = 6

type Service struct {
	mu       sync.RWMutex
	cfg      config.StudioConfig
	subs     *subscriptions.Manager
	quality  *quality.Manager
	dae      *dae.Client
	deployer Deployer
	state    *StateStore
	last     *CandidateReport
	// cached in-memory full config for Publish (never returned to UI/API)
	lastFullConfig      string
	lastExpectedLiveSHA string
}

func NewService(cfg config.StudioConfig, subs *subscriptions.Manager, qm *quality.Manager, daeCli *dae.Client, dataDir ...string) *Service {
	dd := ""
	if len(dataDir) > 0 {
		dd = dataDir[0]
	}
	return &Service{
		cfg:      cfg,
		subs:     subs,
		quality:  qm,
		dae:      daeCli,
		deployer: NewDeployer(cfg, WithDataDir(dd), WithDAEClient(daeCli)),
		state:    OpenStateStore(dd),
	}
}

func (s *Service) SetDeployer(d Deployer) {
	s.mu.Lock()
	s.deployer = d
	s.mu.Unlock()
}

func (s *Service) State() *StateStore { return s.state }

func (s *Service) Candidate(ctx context.Context) CandidateReport {
	s.mu.RLock()
	cached := s.last
	s.mu.RUnlock()
	if cached != nil {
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
	configMode := subscriptions.ConfigModeFreshManaged
	if s.subs != nil {
		subMode := s.subs.Summary().ConfigMode
		if subMode == subscriptions.ConfigModeExistingLayered {
			configMode = subscriptions.ConfigModeExistingLayered
		} else if subMode == subscriptions.ConfigModeAuto && s.hasLiveGroups(ctx) {
			configMode = subscriptions.ConfigModeExistingLayered
		}
	} else if s.hasLiveGroups(ctx) {
		configMode = subscriptions.ConfigModeExistingLayered
	}

	var pinnedAI []string
	var recs []quality.GroupRecommendation
	publishMode := "auto_safe"
	if s.quality != nil {
		pol := s.quality.PublicPolicy()
		pinnedAI = pol.PinnedAINodes
		if pol.PublishMode != "" {
			publishMode = pol.PublishMode
		}
		recs = s.quality.Status().Recommendations
	}
	if recs == nil {
		recs = []quality.GroupRecommendation{}
	}

	var nodes []subscriptions.ParsedNode
	if s.subs != nil {
		if mn, err := s.subs.MergedNodes(ctx); err == nil {
			nodes = mn
		}
	}

	s.mu.RLock()
	dep := s.deployer
	s.mu.RUnlock()
	rb := dep.Inspect(ctx)

	var fullConfig, redactedPreview, expectedSHA string
	var groupDiffs []GroupDiff

	if configMode == subscriptions.ConfigModeExistingLayered && (s.cfg.DeployMode == "ssh_manager" || s.cfg.DeployMode == "local") {
		if liveText, sha, err := dep.ReadLiveConfig(ctx); err == nil && liveText != "" {
			expectedSHA = sha
			if patched, diffs, perr := PatchManagedGroups(liveText, recs, pinnedAI); perr == nil {
				fullConfig = patched
				groupDiffs = diffs
				redactedPreview = RedactConfigForPreview(patched)
			}
		}
	}
	if redactedPreview == "" {
		fullConfig, redactedPreview, _ = GenerateStarterConfig(nodes, pinnedAI)
	}
	if groupDiffs == nil {
		groupDiffs = []GroupDiff{}
	}

	checks := RunInvariantLint(redactedPreview, redactedPreview, pinnedAI, configMode == subscriptions.ConfigModeExistingLayered)
	passed := 0
	allRequiredOK := true
	for _, c := range checks {
		if c.Status == "pass" {
			passed++
		} else if c.Required && c.Status == "fail" {
			allRequiredOK = false
		}
	}

	st := s.state.Get()
	stateOK := rb.State == "SYNCED" || (configMode == subscriptions.ConfigModeFreshManaged && rb.State == "FRESH_READY")
	deployReady := s.cfg.DeployEnabled && allRequiredOK && stateOK
	blockMsg := ""
	switch {
	case !s.cfg.DeployEnabled:
		blockMsg = "当前处于安全只读预览模式（studio.deploy_enabled: false），不改动任何路由器生产配置"
	case !allRequiredOK:
		blockMsg = "存在未通过的必选不变量校验项"
	case !stateOK:
		blockMsg = fmt.Sprintf("路由器回滚基线状态为 %s（需 SYNCED 才允许发布）", rb.State)
	}

	report := CandidateReport{
		GeneratedAt:       time.Now().Format(time.RFC3339),
		ConfigMode:        configMode,
		PublishMode:       publishMode,
		AutoPaused:        st.AutoPaused,
		AutoPauseReason:   st.AutoPauseReason,
		LastAutoPublishAt: st.LastAutoPublishAt,
		CooldownHours:     defaultCooldownHours,
		DeployReady:       deployReady,
		DeployBlockMsg:    blockMsg,
		LintPassed:        passed,
		LintTotal:         len(checks),
		LintChecks:        checks,
		Rollback:          rb,
		Recommendations:   recs,
		GroupDiffs:        groupDiffs,
		LastDeploy:        st.LastDeploy,
		StarterPreview:    redactedPreview,
		NodeCount:         len(nodes),
		PinnedAINodes:     pinnedAI,
	}

	s.mu.Lock()
	cp := report
	s.last = &cp
	s.lastFullConfig = fullConfig
	s.lastExpectedLiveSHA = expectedSHA
	s.mu.Unlock()
	return report
}

func (s *Service) Publish(ctx context.Context) (PublishResult, error) {
	return s.PublishWithTrigger(ctx, "manual")
}

func (s *Service) PublishWithTrigger(ctx context.Context, trigger string) (PublishResult, error) {
	rep := s.Rebuild(ctx)
	if !rep.DeployReady {
		return PublishResult{
			Mode:       s.cfg.DeployMode,
			ConfigMode: rep.ConfigMode,
			Trigger:    trigger,
			Message:    rep.DeployBlockMsg,
			At:         time.Now().Format(time.RFC3339),
		}, fmt.Errorf("%s", rep.DeployBlockMsg)
	}

	s.mu.RLock()
	dep := s.deployer
	fullCfg := s.lastFullConfig
	expSHA := s.lastExpectedLiveSHA
	s.mu.RUnlock()

	res, err := dep.Publish(ctx, DeployPayload{
		ConfigMode:      rep.ConfigMode,
		Trigger:         trigger,
		FullConfig:      fullCfg,
		RedactedPreview: rep.StarterPreview,
		PinnedAINodes:   rep.PinnedAINodes,
		ExpectedLiveSHA: expSHA,
	})

	_ = s.state.Update(func(st *StudioState) {
		cp := res
		st.LastDeploy = &cp
		if trigger == "auto_safe" {
			if err == nil && res.OK {
				st.LastAutoPublishAt = time.Now().Format(time.RFC3339)
				st.AutoPaused = false
				st.AutoPauseReason = ""
			} else if res.RolledBack {
				st.AutoPaused = true
				st.AutoPauseReason = res.Message
			}
		}
	})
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

// MaybeAutoPublish evaluates all 5 auto_safe guardrails after a scheduled quality run succeeds.
func (s *Service) MaybeAutoPublish(ctx context.Context, _ quality.QualityRun) (bool, string) {
	if !s.cfg.DeployEnabled {
		return false, "deploy_enabled=false"
	}
	if s.quality == nil {
		return false, "quality manager unavailable"
	}
	pol := s.quality.PublicPolicy()
	if pol.PublishMode != "auto_safe" {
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

	rep := s.Rebuild(ctx)
	if !rep.DeployReady {
		return false, rep.DeployBlockMsg
	}
	if rep.ConfigMode == subscriptions.ConfigModeExistingLayered {
		hasChange := false
		for _, d := range rep.GroupDiffs {
			if len(d.Added) > 0 || len(d.Removed) > 0 {
				hasChange = true
				break
			}
		}
		if !hasChange {
			return false, "no mapped group diff"
		}
	}

	log.Printf("studio auto_safe: triggering guarded publish (%s)", rep.ConfigMode)
	res, err := s.PublishWithTrigger(ctx, "auto_safe")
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
	return err == nil && len(groups) > 0
}
