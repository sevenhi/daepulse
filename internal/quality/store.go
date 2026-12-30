package quality

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/sevenhi/daepulse/internal/config"
)

// ErrEvidenceGenerationChanged is returned when an in-flight evaluation round
// captured an older evidence_tier generation than the store's current policy.
var ErrEvidenceGenerationChanged = errors.New("evidence tier generation changed")

// StoreRevision is a monotonic process-local revision for each persisted
// decision input. Publish gates compare revisions before and after slow work
// so concurrent policy, score/evidence or run changes have a total order.
type StoreRevision struct {
	Policy uint64
	Scores uint64
	Runs   uint64
}

// Store handles 0600 atomic JSON persistence under <dataDir>/quality/.
type Store struct {
	mu           sync.RWMutex
	dir          string
	runsDir      string
	policyPath   string
	scoresPath   string
	indexPath    string
	exitKeyPath  string
	exitKey      []byte
	historyToken string
	policy       Policy
	scores       map[string]NodeScore
	runIndex     []QualityRun
	policyRev    uint64
	scoresRev    uint64
	runsRev      uint64
	// legacyGenerationReset is set when policy.json had no provable
	// evidence_generation. Stored business windows are then discarded on load
	// instead of being reinterpreted under generation 1.
	legacyGenerationReset bool
}

func OpenStore(dataDir string, defaults config.QualityConfig) (*Store, error) {
	qDir := filepath.Join(dataDir, "quality")
	runsDir := filepath.Join(qDir, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create quality dirs: %w", err)
	}
	var hb [16]byte
	if _, err := rand.Read(hb[:]); err != nil {
		return nil, fmt.Errorf("create history binding: %w", err)
	}
	s := &Store{
		dir:          qDir,
		runsDir:      runsDir,
		policyPath:   filepath.Join(qDir, "policy.json"),
		scoresPath:   filepath.Join(qDir, "scores.json"),
		indexPath:    filepath.Join(runsDir, "index.json"),
		exitKeyPath:  filepath.Join(qDir, "exit.key"),
		historyToken: hex.EncodeToString(hb[:]),
		policy:       DefaultPolicy(defaults),
		scores:       map[string]NodeScore{},
		runIndex:     []QualityRun{},
	}
	if err := s.loadExitKey(); err != nil {
		return nil, err
	}
	s.loadPolicy()
	s.loadScores()
	s.loadRunIndex()
	return s, nil
}

func (s *Store) Dir() string { return s.dir }

// HistoryBinding returns the process-local, non-persisted binding token. After
// a restart a new token is generated, so persisted business history cannot be
// treated as current/ready until fresh samples are collected in memory.
func (s *Store) HistoryBinding() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.historyToken
}

func (s *Store) currentRevisionLocked() StoreRevision {
	return StoreRevision{Policy: s.policyRev, Scores: s.scoresRev, Runs: s.runsRev}
}

// Revision returns the current monotonic revision for policy, score/evidence
// and run-index state.
func (s *Store) Revision() StoreRevision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.currentRevisionLocked()
}

// TryRevision returns the current revision without waiting for any writer.
// ok is false while a policy/evidence/run mutation holds the store lock, so
// final commit checks can defer immediately instead of blocking.
// LockWriteForTest / UnlockWriteForTest let lock-contention tests hold the
// real quality store write lock across a non-blocking final commit check.
// Production code must not use these seams.
func (s *Store) LockWriteForTest()   { s.mu.Lock() }
func (s *Store) UnlockWriteForTest() { s.mu.Unlock() }

func (s *Store) TryRevision() (StoreRevision, bool) {
	if !s.mu.TryRLock() {
		return StoreRevision{}, false
	}
	defer s.mu.RUnlock()
	return s.currentRevisionLocked(), true
}

// PolicyRuns returns a consistent copy of the policy, run index and revision
// under one read lock.
func (s *Store) PolicyRuns() (Policy, []QualityRun, StoreRevision) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.policy
	cp.ScheduleWeekdays = append([]int(nil), s.policy.ScheduleWeekdays...)
	cp.BlackoutWindows = append([]string(nil), s.policy.BlackoutWindows...)
	cp.ExcludedAICountries = append([]string(nil), s.policy.ExcludedAICountries...)
	cp.PinnedAINodes = append([]string(nil), s.policy.PinnedAINodes...)
	runs := make([]QualityRun, len(s.runIndex))
	copy(runs, s.runIndex)
	return cp, runs, s.currentRevisionLocked()
}

// InvalidateBusinessHistory drops in-memory business evidence for one node
// identity (for example after an in-memory certificate mode change).
func (s *Store) InvalidateBusinessHistory(binding string) {
	if binding == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scoresRev++
	for name, n := range s.scores {
		if n.Binding == binding {
			n.Business = nil
			n.Evidence = nil
			n.BusinessReady = false
			n.CurrentBusinessObserved = false
			s.scores[name] = n
		}
	}
}

func (s *Store) loadExitKey() error {
	raw, err := os.ReadFile(s.exitKeyPath)
	if err == nil && len(raw) == 32 {
		s.exitKey = raw
		return nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if err := writeAtomic(s.exitKeyPath, key, 0o600); err != nil {
		return err
	}
	s.exitKey = key
	return nil
}

// HashExitIP computes a 16-hex HMAC-SHA256 digest of a parsed IP without exposing plaintext.
func (s *Store) HashExitIP(ipStr string) string {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return ""
	}
	s.mu.RLock()
	key := s.exitKey
	s.mu.RUnlock()
	mac := hmac.New(sha256.New, key)
	mac.Write(addr.Unmap().AsSlice())
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(perm); err != nil {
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

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, data, 0o600)
}

func (s *Store) loadPolicy() {
	raw, err := os.ReadFile(s.policyPath)
	if err != nil {
		return
	}
	var p Policy
	if json.Unmarshal(raw, &p) == nil {
		p.Normalize()
		if p.EvidenceGeneration == 0 {
			p.EvidenceGeneration = 1
			s.legacyGenerationReset = true
		}
		s.policy = p
	}
}

func clonePolicy(p Policy) Policy {
	cp := p
	cp.ScheduleWeekdays = append([]int(nil), p.ScheduleWeekdays...)
	cp.BlackoutWindows = append([]string(nil), p.BlackoutWindows...)
	cp.ExcludedAICountries = append([]string(nil), p.ExcludedAICountries...)
	cp.PinnedAINodes = append([]string(nil), p.PinnedAINodes...)
	return cp
}

func (s *Store) Policy() Policy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return clonePolicy(s.policy)
}

// UpdatePolicy atomically reads the latest policy under the store write lock,
// applies fn to a private copy, normalizes and advances EvidenceGeneration from
// the latest persisted generation, then writes and publishes the result. If fn
// returns an error (validation rejection), nothing is written or published.
func (s *Store) UpdatePolicy(fn func(*Policy) error) (Policy, error) {
	if fn == nil {
		return Policy{}, errors.New("nil policy update")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := clonePolicy(s.policy)
	if err := fn(&p); err != nil {
		return Policy{}, err
	}
	if err := s.savePolicyLocked(p); err != nil {
		return Policy{}, err
	}
	return clonePolicy(s.policy), nil
}

func (s *Store) SavePolicy(p Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.savePolicyLocked(p)
}

// Both write paths derive counters from the locked state. Only a tier
// change invalidates sampled history, while any consent change fences replays.
func (s *Store) savePolicyLocked(p Policy) error {
	p.Normalize()
	old := s.policy
	p.EvidenceGeneration = evidenceGenerationForPolicy(old)
	p.AuthRevision = max(old.AuthRevision, 1)
	tierChanged := strings.TrimSpace(p.EvidenceTier) != strings.TrimSpace(old.EvidenceTier)
	if tierChanged || p.PublishMode != old.PublishMode || p.EvidenceTierConfirmed != old.EvidenceTierConfirmed {
		if p.AuthRevision == ^uint64(0) {
			return errors.New("authorization revision exhausted")
		}
		p.AuthRevision++
	}
	if tierChanged {
		p.EvidenceGeneration++
	}
	if err := writeJSONAtomic(s.policyPath, p); err != nil {
		return err
	}
	s.policy = clonePolicy(p)
	s.policyRev++
	return nil
}

// The binding is stored only in local scores.json, never in an API response.
type storedScore struct {
	NodeScore
	Key     string          `json:"binding,omitempty"`
	Windows BusinessHistory `json:"business_windows,omitempty"`
}

func (s *Store) Binding(n FeedNode) string {
	uri, _, _ := strings.Cut(n.URI, "#")
	if n.SourceID == "" || uri == "" || len(n.Raw) == 0 {
		return ""
	}
	raw, err := json.Marshal([]any{"node-v1", n.SourceID, n.Proto, n.Server, n.Port, uri, n.Raw})
	if err != nil {
		return ""
	}
	h := hmac.New(sha256.New, s.exitKey)
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Store) loadScores() {
	raw, err := os.ReadFile(s.scoresPath)
	if err != nil {
		return
	}
	var list []storedScore
	if json.Unmarshal(raw, &list) == nil {
		m := make(map[string]NodeScore, len(list))
		for _, n := range list {
			n.Binding = n.Key
			if s.legacyGenerationReset {
				n.Windows = nil
			}
			n.Business = n.Windows
			n.HistoryBinding = ""
			n.CurrentBusinessObserved = false
			n.businessContext = nil
			m[n.Name] = n.NodeScore
		}
		s.scores = m
	}
}

func (s *Store) Scores() []NodeScore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]NodeScore, 0, len(s.scores))
	for _, n := range s.scores {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alive != out[j].Alive {
			return out[i].Alive
		}
		return out[i].GroupScores["proxy"] > out[j].GroupScores["proxy"]
	})
	return out
}

// EvidenceSnapshot reads all scoring inputs under one lock. Scores are replaced
// on update. Callers refresh assessment fields only on their private copies.
func (s *Store) EvidenceSnapshot() (Policy, []QualityRun, map[string]NodeScore, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	scores := make(map[string]NodeScore, len(s.scores))
	for k, v := range s.scores {
		scores[k] = v
	}
	return clonePolicy(s.policy), append([]QualityRun(nil), s.runIndex...), scores, s.historyToken
}

func (s *Store) ScoresMap() map[string]NodeScore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make(map[string]NodeScore, len(s.scores))
	for k, v := range s.scores {
		cp[k] = v
	}
	return cp
}

func storedScoreList(m map[string]NodeScore) []storedScore {
	list := make([]storedScore, 0, len(m))
	for _, n := range m {
		list = append(list, storedScore{n, n.Binding, n.Business})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

func (s *Store) SaveScores(m map[string]NodeScore) error {
	list := storedScoreList(m)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeJSONAtomic(s.scoresPath, list); err != nil {
		return err
	}
	s.scores = m
	s.scoresRev++
	return nil
}

// SaveScoresIfGeneration atomically persists a completed evaluation round only
// when the store's current evidence_tier generation still matches the
// generation captured by the in-flight round. A tier switch makes stale rounds
// discard without writing old-tier windows back.
func (s *Store) SaveScoresIfGeneration(m map[string]NodeScore, generation uint64) error {
	list := storedScoreList(m)
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation == 0 || evidenceGenerationForPolicy(s.policy) != generation {
		return ErrEvidenceGenerationChanged
	}
	if err := writeJSONAtomic(s.scoresPath, list); err != nil {
		return err
	}
	s.scores = m
	s.scoresRev++
	return nil
}

func (s *Store) loadRunIndex() {
	raw, err := os.ReadFile(s.indexPath)
	if err != nil {
		return
	}
	var idx []QualityRun
	if json.Unmarshal(raw, &idx) == nil {
		s.runIndex = idx
	}
}

func (s *Store) RunIndex() []QualityRun {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make([]QualityRun, len(s.runIndex))
	copy(cp, s.runIndex)
	return cp
}

func (s *Store) GetRun(id string) (*QualityRun, error) {
	if filepath.Base(id) != id || id == "" {
		return nil, fmt.Errorf("invalid run id")
	}
	raw, err := os.ReadFile(filepath.Join(s.runsDir, id+".json"))
	if err != nil {
		return nil, err
	}
	var r QualityRun
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) SaveRun(run QualityRun, maxRetained int) error {
	if maxRetained < 5 {
		maxRetained = 30
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeJSONAtomic(filepath.Join(s.runsDir, run.ID+".json"), run); err != nil {
		return err
	}
	summary := run
	summary.Nodes = nil
	updated := false
	for i := range s.runIndex {
		if s.runIndex[i].ID == run.ID {
			s.runIndex[i] = summary
			updated = true
			break
		}
	}
	if !updated {
		s.runIndex = append([]QualityRun{summary}, s.runIndex...)
	}
	if len(s.runIndex) > maxRetained {
		for _, old := range s.runIndex[maxRetained:] {
			_ = os.Remove(filepath.Join(s.runsDir, old.ID+".json"))
		}
		s.runIndex = s.runIndex[:maxRetained]
	}
	if err := writeJSONAtomic(s.indexPath, s.runIndex); err != nil {
		return err
	}
	s.runsRev++
	return nil
}
