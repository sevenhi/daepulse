package quality

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"
)

// Watch samples are opt-in, restricted to enrolled bindings and never reach
// the publication callback. The normal full run must confirm them again.
func (m *Manager) SetWatchProvider(fn func() ([]FeedNode, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.watchProvider = fn
}

func watchDueIn(path string, now time.Time, loc *time.Location) bool {
	if loc == nil {
		return false
	}
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 4096 {
		return false
	}
	raw, e := os.ReadFile(path)
	var times []string
	if e != nil || json.Unmarshal(raw, &times) != nil || len(times) > 6 {
		return false
	}
	for _, slot := range times {
		if now.In(loc).Format("15:04") == slot {
			return true
		}
	}
	return false
}

func watchDue(path string, now time.Time) bool {
	return watchDueIn(path, now, time.FixedZone("legacy-utc8", LegacyPeakOffsetSeconds))
}

func (m *Manager) watchLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case now := <-ticker.C:
			pol := m.store.Policy()
			res := ResolvePolicyLocation(pol)
			loc := res.Location
			if res.Legacy {
				loc = res.PeakLocation
			}
			if loc != nil && watchDueIn(filepath.Join(m.store.Dir(), "watch.json"), now, loc) {
				m.watchOnce()
			}
		}
	}
}

func (m *Manager) watchOnce() {
	pol := m.store.Policy()
	if !pol.Enabled {
		return
	}
	cs := m.installer.Status()
	if !cs.Installed {
		return
	}
	m.mu.Lock()
	if m.running || !m.started || m.watchProvider == nil {
		m.mu.Unlock()
		return
	}
	provider := m.watchProvider
	m.running = true
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	m.runCancel = cancel
	m.mu.Unlock()
	defer func() { cancel(); m.mu.Lock(); m.running = false; m.runCancel = nil; m.mu.Unlock() }()
	nodes, err := provider()
	if err != nil {
		return
	}
	var subset []FeedNode
	keys := map[string]string{}
	for _, n := range nodes {
		b := m.store.Binding(n)
		if m.store.monitorSocket(b) == "" {
			continue
		}
		if keys[n.Name] != "" || len(subset) >= 12 {
			return
		}
		subset = append(subset, n)
		keys[n.Name] = b
	}
	if len(subset) == 0 {
		return
	}
	previous := m.previousScores()
	// An aborted sample must not leave a prior winning streak in place.
	m.watch = map[string]NodeScore{}
	var results []NodeObservation
	for start := 0; start < len(subset); start += 3 {
		batch := subset[start:min(start+3, len(subset))]
		var got []NodeObservation
		if pol.CoreType == "sing-box" {
			got, err = RunSingBoxBatch(ctx, cs.CorePath, pol.BypassDSCP, m.store, pol, batch)
		} else {
			got, err = RunMihomoBatch(ctx, cs.CorePath, pol.BypassDSCP, m.store, pol, batch)
		}
		if err != nil || ctx.Err() != nil || len(got) != len(batch) {
			log.Print("quality: incomplete watch sample")
			return
		}
		results = append(results, got...)
	}
	for _, o := range results {
		var prev *NodeScore
		if p, ok := previous[o.Name]; ok && p.Binding == keys[o.Name] {
			prev = &p
		}
		o.Binding = keys[o.Name]
		if o.HistoryBinding == "" {
			o.HistoryBinding = m.store.HistoryBinding()
		}
		n := ApplyObservation(prev, o, pol)
		n.Binding = keys[o.Name]
		n.HistoryBinding = m.store.HistoryBinding()
		m.watch[n.Name] = n
	}
	log.Printf("quality: sampled %d enrolled nodes without publishing", len(results))
}

// Accessed only by the single active run under the m.running exclusion.
func (m *Manager) previousScores() map[string]NodeScore {
	previous := m.store.ScoresMap()
	if m.watch != nil {
		for name, n := range previous {
			if m.store.monitorSocket(n.Binding) != "" {
				delete(previous, name)
			}
		}
		for name, n := range m.watch {
			previous[name] = n
		}
	}
	return previous
}
