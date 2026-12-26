package subscriptions

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type sourcesFile struct {
	ConfigMode string   `json:"config_mode"`
	Sources    []Source `json:"sources"`
}

type Store struct {
	mu          sync.RWMutex
	dir         string
	sourcesPath string
	cachePath   string
	configMode  string
	sources     []Source
	nodesCache  map[string][]ParsedNode
}

func OpenStore(dataDir string) (*Store, error) {
	dir := filepath.Join(dataDir, "subscriptions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create subscriptions dir: %w", err)
	}
	s := &Store{
		dir:         dir,
		sourcesPath: filepath.Join(dir, "sources.json"),
		cachePath:   filepath.Join(dir, "nodes_cache.json"),
		configMode:  ConfigModeAuto,
		sources:     []Source{},
		nodesCache:  map[string][]ParsedNode{},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	if raw, err := os.ReadFile(s.sourcesPath); err == nil {
		var sf sourcesFile
		if err := json.Unmarshal(raw, &sf); err != nil {
			return fmt.Errorf("parse sources.json: %w", err)
		}
		if sf.ConfigMode != "" {
			s.configMode = sf.ConfigMode
		}
		if sf.Sources != nil {
			s.sources = sf.Sources
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read sources.json: %w", err)
	}

	if raw, err := os.ReadFile(s.cachePath); err == nil {
		var nc map[string][]ParsedNode
		if err := json.Unmarshal(raw, &nc); err != nil {
			return fmt.Errorf("parse nodes_cache.json: %w", err)
		}
		if nc != nil {
			s.nodesCache = nc
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read nodes_cache.json: %w", err)
	}
	return nil
}

func (s *Store) saveAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "sub-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func (s *Store) ConfigMode() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.configMode == "" {
		return ConfigModeAuto
	}
	return s.configMode
}

func (s *Store) SetConfigMode(mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configMode = mode
	return s.saveAtomic(s.sourcesPath, sourcesFile{
		ConfigMode: s.configMode,
		Sources:    s.sources,
	})
}

func (s *Store) Sources() []Source {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Source, len(s.sources))
	for i, src := range s.sources {
		out[i] = cloneSource(src)
	}
	return out
}

func (s *Store) SourceByID(id string) (Source, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, src := range s.sources {
		if src.ID == id {
			return cloneSource(src), true
		}
	}
	return Source{}, false
}

func (s *Store) SaveSourcesAndNodes(sources []Source, updatedID string, updatedNodes []ParsedNode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]Source, len(sources))
	for i, src := range sources {
		cp[i] = cloneSource(src)
	}
	if updatedID != "" {
		if updatedNodes == nil {
			delete(s.nodesCache, updatedID)
		} else {
			nc := make([]ParsedNode, len(updatedNodes))
			copy(nc, updatedNodes)
			s.nodesCache[updatedID] = nc
		}
		if err := s.saveAtomic(s.cachePath, s.nodesCache); err != nil {
			return err
		}
	}
	s.sources = cp
	return s.saveAtomic(s.sourcesPath, sourcesFile{
		ConfigMode: s.configMode,
		Sources:    s.sources,
	})
}

func (s *Store) NodesForSource(id string) []ParsedNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.nodesCache[id]
	if len(src) == 0 {
		return nil
	}
	out := make([]ParsedNode, len(src))
	copy(out, src)
	return out
}

func (s *Store) NodesCacheSnapshot() map[string][]ParsedNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]ParsedNode, len(s.nodesCache))
	for k, v := range s.nodesCache {
		cp := make([]ParsedNode, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

func (s *Store) EnabledSourceCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, src := range s.sources {
		if src.Enabled {
			n++
		}
	}
	return n
}

func cloneSource(src Source) Source {
	cp := src
	if src.RegionCounts != nil {
		cp.RegionCounts = make(map[string]int, len(src.RegionCounts))
		for k, v := range src.RegionCounts {
			cp.RegionCounts[k] = v
		}
	}
	if src.ProtoCounts != nil {
		cp.ProtoCounts = make(map[string]int, len(src.ProtoCounts))
		for k, v := range src.ProtoCounts {
			cp.ProtoCounts[k] = v
		}
	}
	return cp
}
