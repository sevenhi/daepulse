package state

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

const maxAuditLines = 1000

// AppState persists setup wizard decisions, auth settings, and UI overrides in state.json.
type AppState struct {
	SetupCompleted bool              `json:"setup_completed"`
	AuthMode       string            `json:"auth_mode"` // "password" or "lan_open"
	PasswordSalt   string            `json:"password_salt,omitempty"`
	PasswordHash   string            `json:"password_hash,omitempty"`
	SessionSecret  string            `json:"session_secret"`
	DaeAPIURL      string            `json:"dae_api_url,omitempty"`
	DaeHostHeader  string            `json:"dae_host_header,omitempty"`
	DaeAPISecret   string            `json:"dae_api_secret,omitempty"`
	DeviceAliases  map[string]string `json:"device_aliases,omitempty"`
}

// AuditEntry represents a single Phase 2 action recorded in audit.jsonl.
type AuditEntry struct {
	ID       int64          `json:"id"`
	At       string         `json:"at"`
	Action   string         `json:"action"`
	Target   string         `json:"target"`
	Status   string         `json:"status"`
	ClientIP string         `json:"client_ip,omitempty"`
	Detail   map[string]any `json:"detail"`
}

type Store struct {
	mu        sync.RWMutex
	dir       string
	statePath string
	auditPath string
	state     AppState
	nextID    int64
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &Store{
		dir:       dataDir,
		statePath: filepath.Join(dataDir, "state.json"),
		auditPath: filepath.Join(dataDir, "audit.jsonl"),
		nextID:    1,
	}
	if err := s.loadState(); err != nil {
		return nil, err
	}
	s.initNextAuditID()
	return s, nil
}

func (s *Store) loadState() error {
	raw, err := os.ReadFile(s.statePath)
	if err == nil {
		if err := json.Unmarshal(raw, &s.state); err != nil {
			return fmt.Errorf("parse state.json: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read state.json: %w", err)
	}
	changed := false
	if s.state.SessionSecret == "" {
		sec, err := randomHex(32)
		if err != nil {
			return err
		}
		s.state.SessionSecret = sec
		changed = true
	}
	if s.state.AuthMode == "" {
		s.state.AuthMode = "password"
		changed = true
	}
	if s.state.DeviceAliases == nil {
		s.state.DeviceAliases = map[string]string{}
	}
	if changed {
		return s.saveStateLocked()
	}
	return nil
}

func (s *Store) saveStateLocked() error {
	if s.state.DeviceAliases == nil {
		s.state.DeviceAliases = map[string]string{}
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
	return os.Rename(tmpPath, s.statePath)
}

func (s *Store) Snapshot() AppState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.state
	cp.DeviceAliases = maps.Clone(s.state.DeviceAliases)
	return cp
}

func (s *Store) Update(fn func(st *AppState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.state
	cp.DeviceAliases = maps.Clone(s.state.DeviceAliases)
	if cp.DeviceAliases == nil {
		cp.DeviceAliases = map[string]string{}
	}
	if err := fn(&cp); err != nil {
		return err
	}
	s.state = cp
	return s.saveStateLocked()
}

func (s *Store) initNextAuditID() {
	entries := s.readAuditLocked()
	if len(entries) > 0 {
		s.nextID = entries[len(entries)-1].ID + 1
	}
}

func (s *Store) readAuditLocked() []AuditEntry {
	f, err := os.Open(s.auditPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []AuditEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func sanitizeMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "pass") || strings.Contains(lk, "auth") || strings.Contains(lk, "cookie") {
			out[k] = "[redacted]"
			continue
		}
		switch tv := v.(type) {
		case map[string]any:
			out[k] = sanitizeMap(tv)
		default:
			out[k] = config.RedactText(v, false, 320)
		}
	}
	return out
}

func (s *Store) RecordAudit(action, target, status, clientIP string, detail map[string]any) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID
	s.nextID++
	entry := AuditEntry{
		ID:       id,
		At:       time.Now().UTC().Format(time.RFC3339),
		Action:   config.RedactString(action, false, 64),
		Target:   config.RedactString(target, false, 160),
		Status:   config.RedactString(status, false, 32),
		ClientIP: config.RedactString(clientIP, false, 64),
		Detail:   sanitizeMap(detail),
	}
	entries := s.readAuditLocked()
	entries = append(entries, entry)
	if len(entries) > maxAuditLines {
		entries = entries[len(entries)-maxAuditLines:]
	}
	tmp, err := os.CreateTemp(s.dir, "audit-*.tmp")
	if err != nil {
		return id
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)
	enc := json.NewEncoder(tmp)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			tmp.Close()
			os.Remove(tmpPath)
			return id
		}
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return id
	}
	_ = os.Rename(tmpPath, s.auditPath)
	return id
}

func (s *Store) ListAudit(limit int) []AuditEntry {
	if limit < 1 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := s.readAuditLocked()
	if len(all) == 0 {
		return []AuditEntry{}
	}
	n := len(all)
	if limit > n {
		limit = n
	}
	out := make([]AuditEntry, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, all[i])
	}
	return out
}
