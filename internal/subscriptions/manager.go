package subscriptions

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

const maxNodesPreview = 50

type Manager struct {
	mu      sync.Mutex
	store   *Store
	stopCh  chan struct{}
	wg      sync.WaitGroup
	started bool
}

func NewManager(dataDir string) (*Manager, error) {
	st, err := OpenStore(dataDir)
	if err != nil {
		return nil, err
	}
	return &Manager{
		store:  st,
		stopCh: make(chan struct{}),
	}, nil
}

func (m *Manager) Start() {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()
	m.wg.Add(1)
	go m.autoRefreshLoop()
}

func (m *Manager) Stop() {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return
	}
	m.started = false
	close(m.stopCh)
	m.mu.Unlock()
	m.wg.Wait()
}

func (m *Manager) autoRefreshLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.refreshDueSources()
		}
	}
}

func (m *Manager) refreshDueSources() {
	now := time.Now()
	for _, src := range m.store.Sources() {
		if !src.Enabled || src.Type != SourceTypeURL || src.AutoUpdateHours <= 0 {
			continue
		}
		due := true
		if src.LastFetchedAt != "" {
			if t, err := time.Parse(time.RFC3339, src.LastFetchedAt); err == nil {
				due = now.Sub(t) >= time.Duration(src.AutoUpdateHours)*time.Hour
			}
		}
		if !due {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		if _, err := m.Refresh(ctx, src.ID); err != nil {
			log.Printf("subscription auto-refresh %s failed: %v", src.ID, err)
		}
		cancel()
	}
}

func (m *Manager) EnabledSourceCount() int {
	return m.store.EnabledSourceCount()
}

func (m *Manager) SetConfigMode(mode string) error {
	switch mode {
	case ConfigModeAuto, ConfigModeFreshManaged, ConfigModeExistingLayered:
		return m.store.SetConfigMode(mode)
	default:
		return fmt.Errorf("无效的配置模式: %s", mode)
	}
}

func (m *Manager) Summary() Summary {
	sources := m.store.Sources()
	cache := m.store.NodesCacheSnapshot()

	sum := Summary{
		ConfigMode:   m.store.ConfigMode(),
		TotalSources: len(sources),
		RegionCounts: map[string]int{},
		ProtoCounts:  map[string]int{},
		Sources:      make([]PublicSource, 0, len(sources)),
	}
	seenNodes := map[string]bool{}
	for _, src := range sources {
		nodes := cache[src.ID]
		if src.Enabled {
			sum.EnabledSources++
			for _, n := range nodes {
				if seenNodes[n.Name] {
					continue
				}
				seenNodes[n.Name] = true
				sum.TotalNodes++
				if src.Pinned || n.Pinned {
					sum.PinnedNodes++
				}
				sum.RegionCounts[n.Region]++
				sum.ProtoCounts[n.Proto]++
			}
		}
		sum.Sources = append(sum.Sources, toPublicSource(src, nodes))
	}
	return sum
}

func (m *Manager) Preview(ctx context.Context, req PreviewRequest) (*PreviewResponse, error) {
	t := normalizeType(req.Type, req.URL, req.RawURIs)
	var format string
	var nodes []ParsedNode

	var err error
	if t == SourceTypeURL {
		format, nodes, err = FetchURL(ctx, req.URL)
	} else {
		format, nodes, err = ParseContent([]byte(req.RawURIs))
	}
	if err != nil {
		return nil, err
	}
	rc, pc := countNodes(nodes)
	return &PreviewResponse{
		FormatDetected: format,
		NodeCount:      len(nodes),
		RegionCounts:   rc,
		ProtoCounts:    pc,
		NodesPreview:   toPublicPreview(nodes, maxNodesPreview),
	}, nil
}

func (m *Manager) Create(ctx context.Context, req CreateRequest) (*PublicSource, error) {
	name := strings.TrimSpace(req.Name)
	t := normalizeType(req.Type, req.URL, req.RawURIs)
	if t == SourceTypeURL && strings.TrimSpace(req.URL) == "" {
		return nil, fmt.Errorf("请填写订阅链接")
	}
	if t == SourceTypeManual && strings.TrimSpace(req.RawURIs) == "" {
		return nil, fmt.Errorf("请填写至少一条节点 URI")
	}
	if name == "" {
		if t == SourceTypeURL {
			name = "订阅源"
		} else {
			name = "手动节点"
		}
	}

	var format string
	var nodes []ParsedNode
	var usage *Usage
	var err error
	if t == SourceTypeURL {
		format, nodes, err = fetchSource(ctx, req.URL, &usage)
	} else {
		format, nodes, err = ParseContent([]byte(req.RawURIs))
	}
	if err != nil {
		return nil, err
	}

	id := newSubID()
	now := time.Now().Format(time.RFC3339)
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	autoHours := 0
	if t == SourceTypeURL {
		autoHours = 168
	}
	if req.AutoUpdateHours != nil && *req.AutoUpdateHours >= 0 {
		autoHours = *req.AutoUpdateHours
	}
	for i := range nodes {
		nodes[i].SourceID = id
		nodes[i].Pinned = req.Pinned
	}
	rc, pc := countNodes(nodes)
	src := Source{
		ID:              id,
		Name:            name,
		Type:            t,
		URL:             strings.TrimSpace(req.URL),
		RawURIs:         strings.TrimSpace(req.RawURIs),
		Enabled:         enabled,
		Pinned:          req.Pinned,
		AutoUpdateHours: autoHours,
		FormatDetected:  format,
		NodeCount:       len(nodes),
		RegionCounts:    rc,
		ProtoCounts:     pc,
		LastFetchedAt:   now,
		Usage:           usage,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.store.Sources()
	list = append(list, src)
	if err := m.store.SaveSourcesAndNodes(list, id, nodes); err != nil {
		return nil, err
	}
	pub := toPublicSource(src, nodes)
	return &pub, nil
}

func (m *Manager) Update(ctx context.Context, id string, req UpdateRequest) (*PublicSource, error) {
	existing, ok := m.store.SourceByID(id)
	if !ok {
		return nil, fmt.Errorf("未找到指定订阅源")
	}
	needReparse := false
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		existing.Name = strings.TrimSpace(*req.Name)
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.Pinned != nil {
		existing.Pinned = *req.Pinned
	}
	if req.AutoUpdateHours != nil && *req.AutoUpdateHours >= 0 {
		existing.AutoUpdateHours = *req.AutoUpdateHours
	}
	if req.URL != nil && strings.TrimSpace(*req.URL) != "" {
		existing.URL = strings.TrimSpace(*req.URL)
		existing.Type = SourceTypeURL
		needReparse = true
	}
	if req.RawURIs != nil && strings.TrimSpace(*req.RawURIs) != "" {
		existing.RawURIs = strings.TrimSpace(*req.RawURIs)
		existing.Type = SourceTypeManual
		needReparse = true
	}

	var updatedNodes []ParsedNode
	if needReparse {
		var format string
		var err error
		if existing.Type == SourceTypeURL {
			format, updatedNodes, err = fetchSource(ctx, existing.URL, &existing.Usage)
		} else {
			existing.Usage = nil
			format, updatedNodes, err = ParseContent([]byte(existing.RawURIs))
		}
		if err != nil {
			return nil, err
		}
		for i := range updatedNodes {
			updatedNodes[i].SourceID = id
			updatedNodes[i].Pinned = existing.Pinned
		}
		rc, pc := countNodes(updatedNodes)
		existing.FormatDetected = format
		existing.NodeCount = len(updatedNodes)
		existing.RegionCounts = rc
		existing.ProtoCounts = pc
		existing.LastFetchedAt = time.Now().Format(time.RFC3339)
		existing.LastError = ""
	}
	existing.UpdatedAt = time.Now().Format(time.RFC3339)

	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.store.Sources()
	replaced := false
	for i := range list {
		if list[i].ID == id {
			list[i] = existing
			replaced = true
			break
		}
	}
	if !replaced {
		return nil, fmt.Errorf("未找到指定订阅源")
	}
	if needReparse {
		if err := m.store.SaveSourcesAndNodes(list, id, updatedNodes); err != nil {
			return nil, err
		}
	} else {
		nodes := m.store.NodesForSource(id)
		for i := range nodes {
			nodes[i].Pinned = existing.Pinned
		}
		if err := m.store.SaveSourcesAndNodes(list, id, nodes); err != nil {
			return nil, err
		}
		updatedNodes = nodes
	}
	pub := toPublicSource(existing, updatedNodes)
	return &pub, nil
}

func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.store.Sources()
	next := make([]Source, 0, len(list))
	found := false
	for _, src := range list {
		if src.ID == id {
			found = true
			continue
		}
		next = append(next, src)
	}
	if !found {
		return fmt.Errorf("未找到指定订阅源")
	}
	return m.store.SaveSourcesAndNodes(next, id, nil)
}

func (m *Manager) Refresh(ctx context.Context, id string) (*PublicSource, error) {
	src, ok := m.store.SourceByID(id)
	if !ok {
		return nil, fmt.Errorf("未找到指定订阅源")
	}
	var format string
	var nodes []ParsedNode
	var usage *Usage
	var err error
	if src.Type == SourceTypeURL {
		format, nodes, err = fetchSource(ctx, src.URL, &usage)
	} else {
		format, nodes, err = ParseContent([]byte(src.RawURIs))
	}
	now := time.Now().Format(time.RFC3339)

	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.store.Sources()
	idx := -1
	for i := range list {
		if list[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("未找到指定订阅源")
	}
	if err != nil {
		list[idx].LastError = err.Error()
		list[idx].UpdatedAt = now
		_ = m.store.SaveSourcesAndNodes(list, "", nil)
		return nil, err
	}
	for i := range nodes {
		nodes[i].SourceID = id
		nodes[i].Pinned = list[idx].Pinned
	}
	rc, pc := countNodes(nodes)
	list[idx].FormatDetected = format
	list[idx].NodeCount = len(nodes)
	list[idx].RegionCounts = rc
	list[idx].ProtoCounts = pc
	list[idx].Usage = usage
	list[idx].LastFetchedAt = now
	list[idx].LastError = ""
	list[idx].UpdatedAt = now
	if err := m.store.SaveSourcesAndNodes(list, id, nodes); err != nil {
		return nil, err
	}
	pub := toPublicSource(list[idx], nodes)
	return &pub, nil
}

// MergedNodes returns deduplicated nodes across all enabled sources, pinned sources first.
func (m *Manager) MergedNodes(ctx context.Context) ([]ParsedNode, error) {
	return m.merge(ctx, true)
}

// CachedNodes never refreshes subscriptions during inspection or publication.
func (m *Manager) CachedNodes() ([]ParsedNode, error) { return m.merge(context.Background(), false) }
func (m *Manager) merge(ctx context.Context, refresh bool) ([]ParsedNode, error) {
	sources := m.store.Sources()
	var pinned, normal []Source
	for _, s := range sources {
		if !s.Enabled {
			continue
		}
		if s.Pinned {
			pinned = append(pinned, s)
		} else {
			normal = append(normal, s)
		}
	}
	ordered := append(pinned, normal...)
	seen := map[string]bool{}
	var out []ParsedNode
	for _, s := range ordered {
		nodes := m.store.NodesForSource(s.ID)
		if len(nodes) == 0 && refresh {
			if _, err := m.Refresh(ctx, s.ID); err == nil {
				nodes = m.store.NodesForSource(s.ID)
			}
		}
		for _, n := range nodes {
			if n.Name == "" || seen[n.Name] {
				continue
			}
			seen[n.Name] = true
			n.Pinned = s.Pinned || n.Pinned
			out = append(out, n)
		}
	}
	return out, nil
}

func normalizeType(t, rawURL, rawURIs string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case SourceTypeURL:
		return SourceTypeURL
	case SourceTypeManual:
		return SourceTypeManual
	default:
		if strings.TrimSpace(rawURL) != "" {
			return SourceTypeURL
		}
		if strings.TrimSpace(rawURIs) != "" {
			return SourceTypeManual
		}
		return SourceTypeURL
	}
}

func newSubID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "sub-" + hex.EncodeToString(b)
}

func countNodes(nodes []ParsedNode) (map[string]int, map[string]int) {
	rc := map[string]int{}
	pc := map[string]int{}
	for _, n := range nodes {
		rc[n.Region]++
		pc[n.Proto]++
	}
	return rc, pc
}

func toPublicPreview(nodes []ParsedNode, limit int) []PublicNode {
	if limit <= 0 || len(nodes) == 0 {
		return nil
	}
	if len(nodes) < limit {
		limit = len(nodes)
	}
	out := make([]PublicNode, limit)
	for i := 0; i < limit; i++ {
		out[i] = PublicNode{
			Name:   nodes[i].Name,
			Proto:  nodes[i].Proto,
			Region: nodes[i].Region,
			Pinned: nodes[i].Pinned,
		}
	}
	return out
}

func toPublicSource(src Source, nodes []ParsedNode) PublicSource {
	return PublicSource{
		ID:              src.ID,
		Name:            src.Name,
		Type:            src.Type,
		HasSecret:       src.URL != "" || src.RawURIs != "",
		Enabled:         src.Enabled,
		Pinned:          src.Pinned,
		AutoUpdateHours: src.AutoUpdateHours,
		FormatDetected:  src.FormatDetected,
		NodeCount:       src.NodeCount,
		RegionCounts:    src.RegionCounts,
		ProtoCounts:     src.ProtoCounts,
		LastFetchedAt:   src.LastFetchedAt,
		Usage:           src.Usage,
		LastError:       src.LastError,
		CreatedAt:       src.CreatedAt,
		UpdatedAt:       src.UpdatedAt,
		NodesPreview:    toPublicPreview(nodes, maxNodesPreview),
	}
}
