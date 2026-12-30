package studio

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type StateStore struct {
	mu    sync.RWMutex
	dir   string
	path  string
	state StudioState
}

func OpenStateStore(dataDir string) *StateStore {
	dir := filepath.Join(dataDir, "studio")
	s := &StateStore{
		dir:  dir,
		path: filepath.Join(dir, "state.json"),
	}
	if dataDir != "" {
		if raw, err := os.ReadFile(s.path); err == nil {
			_ = json.Unmarshal(raw, &s.state)
		}
	}
	return s
}

func (s *StateStore) Get() StudioState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.state
	if s.state.LastDeploy != nil {
		ld := *s.state.LastDeploy
		if ld.Steps != nil {
			ld.Steps = append([]StepResult(nil), ld.Steps...)
		}
		cp.LastDeploy = &ld
	}
	return cp
}

func (s *StateStore) Update(fn func(st *StudioState)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	beforePaused, beforeReason := s.state.AutoPaused, s.state.AutoPauseReason
	fn(&s.state)
	if s.state.AutoPaused != beforePaused || s.state.AutoPauseReason != beforeReason {
		s.state.AutoPauseEpoch++
	}
	if s.dir == "" {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, s.path)
}
