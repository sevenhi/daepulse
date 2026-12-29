package quality

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/dae"
)

type Manager struct {
	watchProvider  func() ([]FeedNode, error)
	watch          map[string]NodeScore
	mu             sync.RWMutex
	store          *Store
	installer      *CoreInstaller
	daeClient      *dae.Client
	nodeProvider   func(ctx context.Context) ([]FeedNode, error)
	subCountFunc   func() int
	onRunCompleted func(ctx context.Context, run QualityRun)
	running        bool
	currentRun     *QualityRun
	runCancel      context.CancelFunc
	stopCh         chan struct{}
	wakeCh         chan struct{}
	wg             sync.WaitGroup
	started        bool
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

func (m *Manager) SetSubCountFunc(fn func() int) {
	m.mu.Lock()
	m.subCountFunc = fn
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
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return
	}
	m.started = false
	close(m.stopCh)
	if m.runCancel != nil {
		m.runCancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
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
			if curPol.Enabled && !InBlackoutWindow(time.Now(), curPol.BlackoutWindows) {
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
	nextStr := ""
	if nt, ok := NextScheduledRun(pol, time.Now()); ok {
		nextStr = nt.Format(time.RFC3339)
	}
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
		Enabled:            pol.Enabled,
		Mode:               mode,
		CoreReady:          cs.Installed,
		CoreType:           pol.CoreType,
		Running:            running,
		CurrentRun:         curCopy,
		LastRun:            lastRun,
		NextRunAt:          nextStr,
		ScheduleMode:       pol.ScheduleMode,
		ScheduleWeekdays:   pol.ScheduleWeekdays,
		ScheduleTimeHHMM:   pol.ScheduleTimeHHMM,
		ScheduleIntervalH:  pol.ScheduleIntervalH,
		BlackoutWindows:    pol.BlackoutWindows,
		InBlackoutNow:      InBlackoutWindow(time.Now(), pol.BlackoutWindows),
		PublishMode:        pol.PublishMode,
		SubStoreConfigured: pol.SubStoreURL != "" || subCount > 0,
		SubscriptionCount:  subCount,
		TotalScored:        len(scores),
		AliveCount:         alive,
		AIReadyCount:       aiReady,
		Recommendations:    recs,
	}
}

func (m *Manager) PublicPolicy() PublicPolicy {
	p := m.store.Policy()
	subCount := m.subscriptionCount()
	return PublicPolicy{
		Enabled:             p.Enabled,
		SubStoreConfigured:  p.SubStoreURL != "" || subCount > 0,
		SubscriptionCount:   subCount,
		CoreType:            p.CoreType,
		DownloadMirror:      p.DownloadMirror,
		BypassDSCP:          p.BypassDSCP,
		BatchSize:           p.BatchSize,
		ScheduleMode:        p.ScheduleMode,
		ScheduleWeekdays:    p.ScheduleWeekdays,
		ScheduleTimeHHMM:    p.ScheduleTimeHHMM,
		ScheduleIntervalH:   p.ScheduleIntervalH,
		BlackoutWindows:     p.BlackoutWindows,
		PublishMode:         p.PublishMode,
		ExcludedAICountries: p.ExcludedAICountries,
		PinnedAINodes:       p.PinnedAINodes,
		MinScoreDelta:       p.MinScoreDelta,
		ReplaceAfterFails:   p.ReplaceAfterFails,
		MaxRunsRetained:     p.MaxRunsRetained,
		EnableSpeedTest:     p.EnableSpeedTest,
	}
}

func (m *Manager) Disable() error {
	m.mu.Lock()
	running := m.running
	m.mu.Unlock()
	if running {
		return fmt.Errorf("评测任务正在运行，请先停止任务后再停用")
	}
	pol := m.store.Policy()
	pol.Enabled = false
	if err := m.store.SavePolicy(pol); err != nil {
		return err
	}
	m.NotifyPolicyChanged()
	return nil
}

func (m *Manager) LiveGroupMembers() map[string][]LiveMemberInfo {
	out := map[string][]LiveMemberInfo{}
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
	m.mu.RUnlock()

	var nodes []FeedNode
	var err error
	if provider != nil {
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
	for _, n := range nodes {
		if _, exists := keys[n.Name]; exists {
			finish("failed", "节点名称重复，未更新评分")
			return
		}
		keys[n.Name] = m.store.Binding(n)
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
		if pol.CoreType == "sing-box" {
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
			ns := ApplyObservation(prev, obs, pol)
			ns.Binding = keys[obs.Name]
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
	if err := m.store.SaveScores(scoresMap); err != nil {
		finish("failed", fmt.Sprintf("保存评分失败: %v", err))
		return
	}
	m.watch = nil
	m.mu.Lock()
	run.Nodes = allUpdated
	run.Summary = map[string]any{
		"total":    len(nodes),
		"scored":   len(allUpdated),
		"alive":    aliveCount,
		"ai_ready": aiCount,
	}
	m.mu.Unlock()
	if !finish("succeeded", "") {
		return
	}

	m.mu.RLock()
	cb := m.onRunCompleted
	m.mu.RUnlock()
	if cb != nil {
		runCopy := *run
		go func() {
			cbCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			cb(cbCtx, runCopy)
		}()
	}
}
