package quality

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

const maxTrojanSidecars = 8

// TrojanSidecar is a memory-only artifact tied to a succeeded quality run.
// It is never serialized or written to disk.
type TrojanSidecar struct {
	RunID      string
	Generation uint64
	Snapshot   subscriptions.Snapshot
	Payload    any
}

type Manager struct {
	watchProvider            func() ([]FeedNode, error)
	watch                    map[string]NodeScore
	mu                       sync.RWMutex
	store                    *Store
	installer                *CoreInstaller
	daeClient                *dae.Client
	nodeProvider             func(ctx context.Context) ([]FeedNode, error)
	sourceNodeProvider       func(ctx context.Context) ([]FeedNode, subscriptions.Snapshot, error)
	liveGroupProvider        func() map[string][]LiveMemberInfo
	subCountFunc             func() int
	onRunCompleted           func(ctx context.Context, run QualityRun)
	running                  bool
	currentRun               *QualityRun
	runCancel                context.CancelFunc
	stopCh                   chan struct{}
	wakeCh                   chan struct{}
	wg                       sync.WaitGroup
	started                  bool
	stopping                 bool
	sourceGeneration         uint64
	trojanSidecars           map[string]TrojanSidecar
	trojanSidecarOrder       []string
	trojanSidecarInvalidator func(prev []TrojanSidecar, next subscriptions.Snapshot)
}

func NewManager(dataDir string, cfg config.QualityConfig, daeClient *dae.Client) (*Manager, error) {
	st, err := OpenStore(dataDir, cfg)
	if err != nil {
		return nil, err
	}
	return &Manager{
		store:     st,
		installer: NewCoreInstaller(dataDir, st),
		daeClient: daeClient,
		stopCh:    make(chan struct{}),
		wakeCh:    make(chan struct{}, 1),
	}, nil
}

func (m *Manager) Store() *Store             { return m.store }
func (m *Manager) Installer() *CoreInstaller { return m.installer }

func (m *Manager) SetNodeProvider(fn func(ctx context.Context) ([]FeedNode, error)) {
	m.mu.Lock()
	m.nodeProvider = fn
	m.mu.Unlock()
}

// SetSourceNodeProvider registers an atomic provider that returns both the
// merged feed nodes and the source snapshot from the same generation.
func (m *Manager) SetSourceNodeProvider(fn func(ctx context.Context) ([]FeedNode, subscriptions.Snapshot, error)) {
	m.mu.Lock()
	m.sourceNodeProvider = fn
	m.mu.Unlock()
}

// SetTrojanSidecarInvalidator registers a callback invoked when source
// generation advances or the source snapshot becomes incomplete.
func (m *Manager) SetTrojanSidecarInvalidator(fn func(prev []TrojanSidecar, next subscriptions.Snapshot)) {
	m.mu.Lock()
	m.trojanSidecarInvalidator = fn
	m.mu.Unlock()
}

// ObserveSourceSnapshot records the latest source generation and invalidates
// any sidecars from older generations. The invalidator callback runs outside
// the manager lock.
func (m *Manager) ObserveSourceSnapshot(snap subscriptions.Snapshot) []TrojanSidecar {
	m.mu.Lock()
	changed := snap.Generation != m.sourceGeneration || snap.TrojanSourceIncomplete
	var stale []TrojanSidecar
	if changed {
		for _, id := range m.trojanSidecarOrder {
			if sc, ok := m.trojanSidecars[id]; ok {
				stale = append(stale, sc)
			}
		}
		m.trojanSidecars = nil
		m.trojanSidecarOrder = nil
	}
	m.sourceGeneration = snap.Generation
	inv := m.trojanSidecarInvalidator
	m.mu.Unlock()
	if changed && inv != nil {
		inv(stale, snap)
	}
	return stale
}

// LatestTrojanSidecar returns the newest memory-only sidecar, if any.
func (m *Manager) LatestTrojanSidecar() (TrojanSidecar, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.trojanSidecarOrder) == 0 {
		return TrojanSidecar{}, false
	}
	id := m.trojanSidecarOrder[len(m.trojanSidecarOrder)-1]
	sc, ok := m.trojanSidecars[id]
	return sc, ok
}

// SetTrojanSidecarPayload attaches derived in-memory metadata to a sidecar.
// It returns false when the run is absent or no longer at the observed
// generation.
func (m *Manager) SetTrojanSidecarPayload(runID string, payload any) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	sc, ok := m.trojanSidecars[runID]
	if !ok || sc.Generation != m.sourceGeneration {
		return false
	}
	sc.Payload = payload
	m.trojanSidecars[runID] = sc
	return true
}

// RecordTrojanSidecar registers an in-memory sidecar only for the latest
// succeeded persisted run and a complete source snapshot. It is intended for
// integration wiring/tests that perform the same checks as executeRun.
func (m *Manager) RecordTrojanSidecar(runID string, snap subscriptions.Snapshot) bool {
	if snap.TrojanSourceIncomplete || runID == "" {
		return false
	}
	runs := m.store.RunIndex()
	if len(runs) == 0 || runs[0].ID != runID || runs[0].Status != "succeeded" {
		return false
	}
	m.storeTrojanSidecar(runID, snap)
	sc, ok := m.LatestTrojanSidecar()
	return ok && sc.RunID == runID
}

// TrojanSidecarCount returns the number of live in-memory sidecars.
func (m *Manager) TrojanSidecarCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.trojanSidecarOrder)
}

func (m *Manager) storeTrojanSidecar(runID string, snap subscriptions.Snapshot) {
	if snap.TrojanSourceIncomplete {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if snap.Generation != m.sourceGeneration {
		return
	}
	if m.trojanSidecars == nil {
		m.trojanSidecars = map[string]TrojanSidecar{}
	}
	if _, exists := m.trojanSidecars[runID]; !exists {
		m.trojanSidecarOrder = append(m.trojanSidecarOrder, runID)
	}
	m.trojanSidecars[runID] = TrojanSidecar{RunID: runID, Generation: snap.Generation, Snapshot: snap}
	for len(m.trojanSidecarOrder) > maxTrojanSidecars {
		oldest := m.trojanSidecarOrder[0]
		m.trojanSidecarOrder = m.trojanSidecarOrder[1:]
		delete(m.trojanSidecars, oldest)
	}
}

func (m *Manager) SetSubCountFunc(fn func() int) {
	m.mu.Lock()
	m.subCountFunc = fn
	m.mu.Unlock()
}

// SetLiveGroupProvider optionally supplies runtime group members without a
// DAE API round trip (used by integration wiring/tests).
func (m *Manager) SetLiveGroupProvider(fn func() map[string][]LiveMemberInfo) {
	m.mu.Lock()
	m.liveGroupProvider = fn
	m.mu.Unlock()
}

// OnRunCompleted registers a callback fired after a scheduled run succeeds.
func (m *Manager) OnRunCompleted(fn func(ctx context.Context, run QualityRun)) {
	m.mu.Lock()
	m.onRunCompleted = fn
	m.mu.Unlock()
}

func (m *Manager) subscriptionCount() int {
	m.mu.RLock()
	fn := m.subCountFunc
	m.mu.RUnlock()
	if fn == nil {
		return 0
	}
	return fn()
}

func (m *Manager) Start() {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()
	m.wg.Add(2)
	go m.watchLoop()
	go m.schedLoop()
}

func (m *Manager) Stop() {
	// Preserve historical behavior: Stopping before Start is a no-op; after
	// Start, cancel work, block new submissions and drain all tracked work
	// including run-completed callbacks.
	m.DrainWriters(context.Background())
}

// DrainWriters blocks new run submissions, closes stopCh, cancels any in-flight
// run/callback context, and waits for m.wg (loops, executeRun and callbacks).
// Returns ctx.Err() if the caller's timeout/cancellation fires before exit.
func (m *Manager) DrainWriters(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if !m.stopping {
		m.stopping = true
		if m.started {
			m.started = false
			close(m.stopCh)
		}
	}
	if m.runCancel != nil {
		m.runCancel()
	}
	m.mu.Unlock()

	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		// Also honor timeout if both became ready simultaneously.
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) NotifyPolicyChanged() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *Manager) schedLoop() {
	defer m.wg.Done()
	for {
		pol := m.store.Policy()
		next, ok := NextScheduledRun(pol, time.Now())
		if !ok {
			select {
			case <-m.stopCh:
				return
			case <-m.wakeCh:
				continue
			}
		}
		wait := time.Until(next)
		if wait < time.Second {
			wait = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-m.stopCh:
			timer.Stop()
			return
		case <-m.wakeCh:
			timer.Stop()
			continue
		case <-timer.C:
			curPol := m.store.Policy()
			res := ResolvePolicyLocation(curPol)
			// Read-only collection is allowed inside the blackout window so peak
			// evidence can be gathered; Studio enforces blackout on auto-publish.
			if curPol.Enabled && res.Location != nil {
				if _, err := m.TriggerRun("schedule"); err != nil {
					log.Printf("quality scheduled run skipped: %v", err)
				}
			}
		}
	}
}

func (m *Manager) Status() StatusResponse {
	pol := m.store.Policy()
	cs := m.installer.Status()
	scores := m.store.Scores()
	alive, aiReady := 0, 0
	for _, s := range scores {
		if s.Alive {
			alive++
			if s.AIReady {
				aiReady++
			}
		}
	}
	runs := m.store.RunIndex()
	var lastRun *QualityRun
	if len(runs) > 0 {
		r := runs[0]
		lastRun = &r
	}
	mode := "dae_native"
	if cs.Installed {
		mode = "full"
	}
	now := time.Now()
	nextStr := ""
	if nt, ok := NextScheduledRun(pol, now); ok {
		nextStr = nt.Format(time.RFC3339)
	}
	locRes := ResolvePolicyLocation(pol)
	inBlackout := false
	if locRes.Location != nil {
		inBlackout = InBlackoutWindow(now.In(locRes.Location), pol.BlackoutWindows)
	}
	tier, _ := ResolveEvidenceTier(pol)
	warnings := PolicyWarnings(pol, now)
	m.mu.RLock()
	running := m.running
	var curCopy *QualityRun
	if m.currentRun != nil {
		cp := *m.currentRun
		curCopy = &cp
	}
	m.mu.RUnlock()

	// Only Studio can bind assessment records to the actual config.
	var recs []GroupRecommendation
	subCount := m.subscriptionCount()

	return StatusResponse{
		Enabled:                pol.Enabled,
		Mode:                   mode,
		CoreReady:              cs.Installed,
		CoreType:               pol.CoreType,
		Running:                running,
		CurrentRun:             curCopy,
		LastRun:                lastRun,
		NextRunAt:              nextStr,
		ScheduleMode:           pol.ScheduleMode,
		ScheduleWeekdays:       pol.ScheduleWeekdays,
		ScheduleTimeHHMM:       pol.ScheduleTimeHHMM,
		ScheduleIntervalH:      pol.ScheduleIntervalH,
		ScheduleAnchorHHMM:     pol.ScheduleAnchorHHMM,
		Timezone:               pol.Timezone,
		EvidenceTier:           tier,
		EvidenceTierConfirmed:  pol.EvidenceTierConfirmed,
		EvidenceCapabilityNote: EvidenceCapabilityNote(tier),
		Warnings:               warnings,
		BlackoutWindows:        pol.BlackoutWindows,
		InBlackoutNow:          inBlackout,
		PublishMode:            pol.PublishMode,
		SubStoreConfigured:     pol.SubStoreURL != "" || subCount > 0,
		SubscriptionCount:      subCount,
		TotalScored:            len(scores),
		AliveCount:             alive,
		AIReadyCount:           aiReady,
		Recommendations:        recs,
	}
}

func (m *Manager) PublicPolicy() PublicPolicy {
	p := m.store.Policy()
	subCount := m.subscriptionCount()
	rawTier := strings.TrimSpace(p.EvidenceTier)
	resolvedTier, _ := ResolveEvidenceTier(p)
	note := EvidenceCapabilityNote(resolvedTier)
	if rawTier != "" && rawTier != EvidenceTierMonitorStreaming && rawTier != EvidenceTierBuiltinReachability {
		note = "未知 evidence_tier：禁止自动发布，且不会静默降级为 monitor_streaming"
	}
	return PublicPolicy{
		Enabled:                p.Enabled,
		SubStoreConfigured:     p.SubStoreURL != "" || subCount > 0,
		SubscriptionCount:      subCount,
		CoreType:               p.CoreType,
		DownloadMirror:         p.DownloadMirror,
		BypassDSCP:             p.BypassDSCP,
		BatchSize:              p.BatchSize,
		ScheduleMode:           p.ScheduleMode,
		ScheduleWeekdays:       p.ScheduleWeekdays,
		ScheduleTimeHHMM:       p.ScheduleTimeHHMM,
		ScheduleIntervalH:      p.ScheduleIntervalH,
		ScheduleAnchorHHMM:     p.ScheduleAnchorHHMM,
		Timezone:               p.Timezone,
		EvidenceTier:           rawTier,
		EvidenceGeneration:     p.EvidenceGeneration,
		AuthRevision:           p.AuthRevision,
		EvidenceTierConfirmed:  p.EvidenceTierConfirmed,
		EvidenceCapabilityNote: note,
		Warnings:               PolicyWarnings(p, time.Now()),
		BlackoutWindows:        p.BlackoutWindows,
		PublishMode:            p.PublishMode,
		ExcludedAICountries:    p.ExcludedAICountries,
		PinnedAINodes:          p.PinnedAINodes,
		MinScoreDelta:          p.MinScoreDelta,
		ReplaceAfterFails:      p.ReplaceAfterFails,
		MaxRunsRetained:        p.MaxRunsRetained,
		EnableSpeedTest:        p.EnableSpeedTest,
	}
}

func (m *Manager) Disable() error {
	m.mu.Lock()
	running := m.running
	m.mu.Unlock()
	if running {
		return fmt.Errorf("评测任务正在运行，请先停止任务后再停用")
	}
	if _, err := m.store.UpdatePolicy(func(pol *Policy) error {
		pol.Enabled = false
		return nil
	}); err != nil {
		return err
	}
	m.NotifyPolicyChanged()
	return nil
}

func (m *Manager) LiveGroupMembers() map[string][]LiveMemberInfo {
	out := map[string][]LiveMemberInfo{}
	m.mu.RLock()
	provider := m.liveGroupProvider
	m.mu.RUnlock()
	if provider != nil {
		if got := provider(); got != nil {
			return got
		}
		return out
	}
	if m.daeClient == nil {
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	groups, err := m.daeClient.GetGroups(ctx)
	if err != nil {
		return out
	}
	for _, g := range groups {
		name, _ := g["name"].(string)
		if name == "" {
			continue
		}
		detail, err := m.daeClient.GetGroup(ctx, fmt.Sprint(g["id"]))
		if err != nil {
			continue
		}
		members, ok := detail["members"].([]any)
		if !ok {
			continue
		}
		for _, mem := range members {
			mm, ok := mem.(map[string]any)
			if !ok {
				continue
			}
			nm, _ := mm["name"].(string)
			if nm == "" {
				continue
			}
			id, _ := mm["id"].(string)
			revision, _ := detail["config_revision"].(string)
			proto, _ := mm["protocol"].(string)
			healthy := false
			latMS := 0
			if health, ok := mm["health"].(map[string]any); ok {
				if tcp4, ok := health["tcp4"].(map[string]any); ok {
					state, _ := tcp4["state"].(string)
					healthy = state == "healthy"
					if l, ok := tcp4["latency_ms"].(float64); ok {
						latMS = int(l)
					}
				}
			}
			out[name] = append(out[name], LiveMemberInfo{
				Name: nm, ID: id, Revision: revision,
				Protocol:  proto,
				Healthy:   healthy,
				LatencyMS: latMS,
			})
		}
	}
	return out
}

func (m *Manager) TriggerRun(trigger string) (*QualityRun, error) {
	pol := m.store.Policy()
	cs := m.installer.Status()
	if !cs.Installed {
		return nil, fmt.Errorf("评测内核尚未安装，请先在向导中启用")
	}
	if pol.SubStoreURL == "" && m.subscriptionCount() == 0 {
		return nil, fmt.Errorf("请先在「订阅管理」中添加订阅源")
	}

	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		return nil, fmt.Errorf("quality manager is draining writers")
	}
	if m.running {
		m.mu.Unlock()
		return nil, fmt.Errorf("已有评测任务正在运行")
	}
	id := "qr-" + time.Now().Format("20060102-150405.000000000")
	ctx, cancel := context.WithCancel(context.Background())
	run := &QualityRun{
		ID:        id,
		Trigger:   trigger,
		Backend:   pol.CoreType,
		Status:    "running",
		Phase:     "正在拉取订阅节点",
		StartedAt: time.Now().Format(time.RFC3339),
	}
	m.running = true
	m.currentRun = run
	m.runCancel = cancel
	cp := *run
	m.wg.Add(1)
	m.mu.Unlock()
	go m.executeRun(ctx, run, pol, cs.CorePath)
	return &cp, nil
}

func (m *Manager) saveRoundScores(pol Policy, scores map[string]NodeScore) error {
	return m.store.SaveScoresIfGeneration(scores, pol.EvidenceGeneration)
}

func (m *Manager) CancelRun(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running || m.currentRun == nil || m.currentRun.Status != "running" || (id != "" && m.currentRun.ID != id) {
		return fmt.Errorf("未找到运行中的指定任务")
	}
	if m.runCancel != nil {
		m.runCancel()
	}
	m.currentRun.Phase = "正在取消..."
	return nil
}

func (m *Manager) executeRun(ctx context.Context, run *QualityRun, pol Policy, corePath string) {
	defer m.wg.Done()
	defer func() {
		m.mu.Lock()
		m.running = false
		m.runCancel = nil
		m.currentRun = nil
		m.mu.Unlock()
	}()

	finish := func(status, errMsg string) bool {
		m.mu.Lock()
		run.Status = status
		run.Error = errMsg
		run.FinishedAt = time.Now().Format(time.RFC3339)
		if status == "succeeded" {
			run.ProgressPct = 100
			run.Phase = "完成"
		} else if status == "canceled" {
			run.Phase = "已取消"
		} else {
			run.Phase = "失败"
		}
		snapshot := *run
		m.mu.Unlock()
		if err := m.store.SaveRun(snapshot, pol.MaxRunsRetained); err != nil {
			log.Printf("quality: cannot persist run: %v", err)
			return false
		}
		return true
	}

	m.mu.RLock()
	provider := m.nodeProvider
	sourceProvider := m.sourceNodeProvider
	m.mu.RUnlock()

	var nodes []FeedNode
	var sourceSnap subscriptions.Snapshot
	sourceSnapValid := false
	var err error
	if sourceProvider != nil {
		nodes, sourceSnap, err = sourceProvider(ctx)
		if err != nil {
			log.Printf("quality unified subscription provider error: %v", err)
		} else {
			sourceSnapValid = true
			m.ObserveSourceSnapshot(sourceSnap)
		}
	}
	if len(nodes) == 0 && provider != nil {
		nodes, err = provider(ctx)
		if err != nil {
			log.Printf("quality unified subscription provider error: %v", err)
		}
	}
	if len(nodes) == 0 && pol.SubStoreURL != "" {
		nodes, err = FetchSubStoreNodes(ctx, pol.SubStoreURL)
	}
	if len(nodes) == 0 && err == nil {
		err = fmt.Errorf("未从订阅源获取到可用节点")
	}
	if err != nil {
		if ctx.Err() != nil {
			finish("canceled", "")
			return
		}
		finish("failed", err.Error())
		return
	}

	m.mu.Lock()
	run.TotalNodes = len(nodes)
	run.ProgressPct = 5
	run.Phase = fmt.Sprintf("已加载 %d 个节点，准备分批评测", len(nodes))
	m.mu.Unlock()

	previous := m.previousScores()
	scoresMap := make(map[string]NodeScore, len(nodes))
	keys := map[string]string{}
	feedNodes := make(map[string]FeedNode, len(nodes))
	for _, n := range nodes {
		if _, exists := keys[n.Name]; exists {
			finish("failed", "节点名称重复，未更新评分")
			return
		}
		keys[n.Name] = m.store.Binding(n)
		feedNodes[n.Name] = n
	}
	batchSize := pol.BatchSize
	if batchSize < 1 {
		batchSize = 20
	}
	var allUpdated []NodeScore
	aliveCount, aiCount := 0, 0
	for start := 0; start < len(nodes); start += batchSize {
		if ctx.Err() != nil {
			finish("canceled", "")
			return
		}
		end := start + batchSize
		if end > len(nodes) {
			end = len(nodes)
		}
		batch := nodes[start:end]
		m.mu.Lock()
		run.Phase = fmt.Sprintf("正在评测 %d–%d / %d", start+1, end, len(nodes))
		run.ProgressPct = 5 + int(90*start/len(nodes))
		m.mu.Unlock()

		var obsList []NodeObservation
		probeCore := "mihomo"
		if pol.CoreType == "sing-box" {
			probeCore = "sing-box"
			obsList, err = RunSingBoxBatch(ctx, corePath, pol.BypassDSCP, m.store, pol, batch)
		} else {
			obsList, err = RunMihomoBatch(ctx, corePath, pol.BypassDSCP, m.store, pol, batch)
		}
		if err != nil {
			if ctx.Err() != nil {
				finish("canceled", "")
				return
			}
			log.Printf("quality batch %d-%d error: %v", start+1, end, err)
			finish("failed", fmt.Sprintf("第 %d–%d 项评测内核运行失败，已保留上次评分", start+1, end))
			return
		}
		for _, obs := range obsList {
			var prev *NodeScore
			if _, ok := keys[obs.Name]; !ok {
				finish("failed", "评测对象不一致")
				return
			}
			if p, ok := previous[obs.Name]; ok && p.Binding != "" && p.Binding == keys[obs.Name] {
				cp := p
				prev = &cp
			}
			obs.Binding = keys[obs.Name]
			if obs.HistoryBinding == "" {
				obs.HistoryBinding = m.store.HistoryBinding()
			}
			if feedNode, ok := feedNodes[obs.Name]; ok {
				obs.CertMode, obs.CertModeSource = sampleCertModeForCore(feedNode, probeCore)
			}
			ns := ApplyObservation(prev, obs, pol)
			ns.Binding = keys[obs.Name]
			ns.HistoryBinding = m.store.HistoryBinding()
			ns.RunID = run.ID
			scoresMap[ns.Name] = ns
			allUpdated = append(allUpdated, ns)
			if ns.Alive {
				aliveCount++
				if ns.AIReady {
					aiCount++
				}
			}
		}
		m.mu.Lock()
		run.Stage1Alive = aliveCount
		if end == len(nodes) || end%50 == 0 {
			log.Printf("quality: evaluated %d/%d", end, len(nodes))
		}
		run.Stage2Done = end
		run.ProgressPct = 5 + int(90*end/len(nodes))
		m.mu.Unlock()
	}

	if ctx.Err() != nil {
		finish("canceled", "")
		return
	}
	if len(scoresMap) != len(nodes) || len(allUpdated) != len(nodes) {
		finish("failed", "评测批次不完整，保留上次评分")
		return
	}
	m.mu.Lock()
	run.Phase = "复核 AI 候选的出口与入口响应"
	m.mu.Unlock()
	m.repeatAI(ctx, corePath, pol, scoresMap, nodes)
	if ctx.Err() != nil {
		finish("canceled", "")
		return
	}
	for i, n := range allUpdated {
		allUpdated[i] = scoresMap[n.Name]
	}
	if err := m.saveRoundScores(pol, scoresMap); err != nil {
		if errors.Is(err, ErrEvidenceGenerationChanged) {
			finish("canceled", "证据等级已切换，旧轮次评测结果已丢弃")
			return
		}
		finish("failed", fmt.Sprintf("保存评分失败: %v", err))
		return
	}
	m.watch = nil
	m.mu.Lock()
	run.Nodes = allUpdated
	tier, _ := ResolveEvidenceTier(pol)
	summary := map[string]any{
		"total":                    len(nodes),
		"scored":                   len(allUpdated),
		"alive":                    aliveCount,
		"ai_ready":                 aiCount,
		"evidence_tier":            tier,
		"evidence_capability_note": EvidenceCapabilityNote(tier),
	}
	if tier == EvidenceTierBuiltinReachability {
		log.Printf("quality: evidence_tier=builtin_reachability uses 5-service anonymous reachability only; StreamDone=false (not login, model invocation or streaming)")
		// Explicitly record StreamDone=false only for builtin_reachability; the
		// monitor tier's own windows carry their actual stream_done outcome and
		// must not be mislabeled as false here.
		summary["stream_done"] = false
	}
	run.Summary = summary
	m.mu.Unlock()
	if !finish("succeeded", "") {
		return
	}
	if sourceSnapValid {
		m.storeTrojanSidecar(run.ID, sourceSnap)
	}

	m.mu.Lock()
	cb := m.onRunCompleted
	stopping := m.stopping || !m.started
	if cb != nil && !stopping {
		m.wg.Add(1)
	}
	m.mu.Unlock()
	if cb != nil && !stopping {
		runCopy := *run
		go func() {
			defer m.wg.Done()
			cbCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			go func() {
				select {
				case <-m.stopCh:
					cancel()
				case <-cbCtx.Done():
				}
			}()
			cb(cbCtx, runCopy)
		}()
	}
}
