package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

// ProductionOperationsPath is the fixed production operations.json location.
const ProductionOperationsPath = "/etc/daepulse/upgrade/operations.json"

// ProductionOperationsDir is the fixed parent directory (root:root 0700).
const ProductionOperationsDir = "/etc/daepulse/upgrade"

const productionOpsFileName = "operations.json"
const productionOpsLockName = "operations.lock"

// OpsDocument is the strict on-disk schema for production operations.json.
type OpsDocument struct {
	Seq    uint64            `json:"seq"`
	Phases map[string]string `json:"phases"`
}

// ProductionOpsStore performs strict fail-closed read/write of operations.json
// under a pinned directory fd with monotonic persisted sequence anti-rollback.
// Normal Open NEVER creates a missing file and NEVER accepts missing/corrupt
// state. Only explicit first-install InitFirstInstallOpsAt may create the file
// once (it refuses to overwrite an existing one). operations.json is excluded
// from first-install rollback restoration so rollback never rewinds seq.
type ProductionOpsStore struct {
	mu      sync.Mutex
	dir     *os.File
	path    string
	uid     uint32
	lastSeq uint64
}

var (
	ErrOpsCorrupt     = errors.New("operations.json corrupt or unsafe (fail-closed)")
	ErrOpsMissing     = errors.New("operations.json missing (fail-closed; first-install init required)")
	ErrOpsRollback    = errors.New("operations.json sequence rollback rejected")
	ErrOpsSeqStale    = errors.New("operations.json stale sequence")
	ErrOpsExists      = errors.New("operations.json already exists; refusing re-init")
	ErrOpsLockTimeout = errors.New("operations.lock acquire timeout (busy)")
)

// DefaultOpsLockTimeout is the bounded exclusive lock acquisition budget for
// Load/Update/Save paths (never blocks indefinitely on a wedged holder).
const DefaultOpsLockTimeout = 2 * time.Second

// prodVaultCleanIdleProbeFn, when bound by upgrade_prod_wiring.go init, returns
// true ONLY if the real vault currently has NO manual seal and clean Phase=idle.
var prodVaultCleanIdleProbeFn func() bool

// OpenProductionOpsStore opens the fixed production directory. Requires root.
func OpenProductionOpsStore() (*ProductionOpsStore, error) {
	return OpenOpsStoreAt(ProductionOperationsDir, 0)
}

// OpenOpsStoreAt opens an existing, valid operations.json in dirPath. Missing or
// corrupt files fail closed. Parent chain and directory must be uid==wantUID and
// mode 0700. Normal startup never auto-creates an empty file.
func OpenOpsStoreAt(dirPath string, wantUID uint32) (*ProductionOpsStore, error) {
	dir, err := upgrade.OpenChainDirUID(dirPath, 0700, wantUID)
	if err != nil {
		return nil, err
	}
	s := &ProductionOpsStore{dir: dir, path: dirPath + "/" + productionOpsFileName, uid: wantUID}
	doc, err := s.loadLocked()
	if err != nil {
		dir.Close()
		return nil, err
	}
	s.lastSeq = doc.Seq
	return s, nil
}

// InitFirstInstallOpsAt is the EXPLICIT first-install-only initializer. It
// creates operations.json atomically with initialSeq (refusing overwrite of an
// existing file) and returns a ready store handle. Rollback paths must NEVER
// call this or overwrite operations.json.
func InitFirstInstallOpsAt(dirPath string, wantUID uint32, initialSeq uint64) (*ProductionOpsStore, error) {
	dir, err := upgrade.OpenChainDirUID(dirPath, 0700, wantUID)
	if err != nil {
		return nil, err
	}
	s := &ProductionOpsStore{dir: dir, path: dirPath + "/" + productionOpsFileName, uid: wantUID}
	lf, lerr := s.lockOpsFile(syscall.LOCK_EX)
	if lerr != nil {
		dir.Close()
		return nil, lerr
	}
	defer lf.Close()

	// O_EXCL create of 0600 file then atomic content write prevents clobbering.
	raw, _ := json.Marshal(OpsDocument{Seq: initialSeq, Phases: map[string]string{}})
	fd, err := syscall.Openat(int(dir.Fd()), productionOpsFileName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) {
			// Concurrent writer already initialized: never clobber/reset it.
			// Report ErrOpsExists so callers explicitly OpenOpsStoreAt and read
			// the existing high-water mark (which may be higher than initialSeq).
			dir.Close()
			return nil, ErrOpsExists
		}
		dir.Close()
		return nil, err
	}
	f := os.NewFile(uintptr(fd), productionOpsFileName)
	_, werr := f.Write(raw)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		dir.Close()
		return nil, ErrOpsCorrupt
	}
	if err := upgrade.FsyncDir(dir); err != nil {
		dir.Close()
		return nil, err
	}
	doc, err := s.loadLocked()
	if err != nil || doc.Seq != initialSeq {
		dir.Close()
		return nil, ErrOpsCorrupt
	}
	s.lastSeq = doc.Seq
	return s, nil
}

// lockOpsFile flocks the persistent sibling lock inode (operations.lock). Unlike
// operations.json — whose inode is replaced by atomic renameat — operations.lock
// keeps a stable inode so flock serializes Save/Init across all handles/processes.
func (s *ProductionOpsStore) lockOpsFile(how int) (*os.File, error) {
	return s.lockOpsFileTimeout(how, DefaultOpsLockTimeout)
}

// lockOpsFileTimeout acquires operations.lock with LOCK_NB, polling on a short
// bounded backoff until timeout. Returns ErrOpsLockTimeout on deadline instead
// of blocking forever in kernel flock.
func (s *ProductionOpsStore) lockOpsFileTimeout(how int, timeout time.Duration) (*os.File, error) {
	fd, err := syscall.Openat(int(s.dir.Fd()), productionOpsLockName, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), productionOpsLockName)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || uint32(st.Uid) != s.uid || st.Mode&0777 != 0600 {
		f.Close()
		return nil, ErrOpsCorrupt
	}
	if timeout <= 0 {
		timeout = DefaultOpsLockTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(fd, how|syscall.LOCK_NB)
		if err == nil {
			if verr := upgrade.VerifyReopenedIdentityAt(s.dir, productionOpsLockName, f); verr != nil {
				f.Close()
				return nil, ErrOpsCorrupt
			}
			return f, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			f.Close()
			return nil, err
		}
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, ErrOpsLockTimeout
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// WithOpsLock executes fn under ONE bounded exclusive LOCK_EX on operations.lock
// (plus s.mu for this handle). The provided save callback writes a new sequence
// via non-reentrant unlocked helpers (NO nested flock, NO self-deadlock), and fn
// must ONLY use doc + save (never st.Load/st.SaveNext inside fn).
func (s *ProductionOpsStore) WithOpsLock(timeout time.Duration, fn func(doc OpsDocument, save func(map[string]string) (uint64, error)) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lf, err := s.lockOpsFileTimeout(syscall.LOCK_EX, timeout)
	if err != nil {
		return err
	}
	defer unlockOpsFile(lf)
	doc, err := s.loadUnlocked()
	if err != nil {
		return err
	}
	if doc.Seq < s.lastSeq {
		return ErrOpsRollback
	}
	s.lastSeq = doc.Seq
	save := func(phases map[string]string) (uint64, error) {
		return s.saveNextUnlocked(phases)
	}
	return fn(doc, save)
}

func unlockOpsFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
}

func (s *ProductionOpsStore) Close() {
	if s != nil && s.dir != nil {
		_ = s.dir.Close()
	}
}

func (s *ProductionOpsStore) Load() (OpsDocument, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lf, err := s.lockOpsFileTimeout(syscall.LOCK_SH, DefaultOpsLockTimeout)
	if err != nil {
		return OpsDocument{}, err
	}
	defer unlockOpsFile(lf)
	return s.loadUnlocked()
}

// loadUnlocked reads and validates operations.json. Caller MUST hold operations.lock
// (SH or EX) and s.mu, and must NOT call public Load/SaveNext.
func (s *ProductionOpsStore) loadUnlocked() (OpsDocument, error) {
	doc, err := s.loadLocked()
	if err != nil {
		return OpsDocument{}, err
	}
	if doc.Seq < s.lastSeq {
		return OpsDocument{}, ErrOpsRollback
	}
	s.lastSeq = doc.Seq
	return *doc, nil
}

// SaveNext atomically allocates and persists the next monotonic sequence number
// under the bounded cross-process LOCK_EX lock. Inside the lock it reloads the
// latest on-disk seq and computes next = cur.Seq+1.
func (s *ProductionOpsStore) SaveNext(phases map[string]string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lf, err := s.lockOpsFileTimeout(syscall.LOCK_EX, DefaultOpsLockTimeout)
	if err != nil {
		return 0, err
	}
	defer unlockOpsFile(lf)
	return s.saveNextUnlocked(phases)
}

// saveNextUnlocked persists next sequence. Caller MUST hold EX lock and s.mu.
func (s *ProductionOpsStore) saveNextUnlocked(phases map[string]string) (uint64, error) {
	if phases == nil {
		phases = map[string]string{}
	}
	cur, err := s.loadLocked()
	if err != nil {
		return 0, err
	}
	if cur.Seq < s.lastSeq || cur.Seq == math.MaxUint64 {
		return 0, ErrOpsRollback
	}
	next := cur.Seq + 1
	raw, err := marshalStrictOpsDoc(OpsDocument{Seq: next, Phases: phases})
	if err != nil {
		return 0, err
	}
	if err := upgrade.AtomicInstallAt(s.dir, productionOpsFileName, raw, 0600); err != nil {
		return 0, err
	}
	if err := upgrade.FsyncDir(s.dir); err != nil {
		return 0, err
	}
	s.lastSeq = next
	return next, nil
}

// Save writes doc atomically via dirfd temp O_CREAT|O_EXCL 0600 + fsync +
// renameat + dir fsync while holding an EXCLUSIVE lock on operations.lock.
// Inside that lock it reloads the latest on-disk sequence and refuses regression
// below max(disk.Seq, handle.lastSeq) so two handles can never clobber a newer
// write with a stale in-memory value.
func (s *ProductionOpsStore) Save(doc OpsDocument) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if doc.Phases == nil {
		doc.Phases = map[string]string{}
	}
	raw, err := marshalStrictOpsDoc(doc)
	if err != nil {
		return err
	}
	lf, err := s.lockOpsFile(syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlockOpsFile(lf)
	cur, err := s.loadLocked()
	if err != nil {
		return err
	}
	// A disk seq lower than this handle's known high-water mark is an anomalous
	// rollback of the persisted state — refuse Save fail-closed (never treat it
	// as a fresh starting floor).
	if cur.Seq < s.lastSeq {
		return ErrOpsRollback
	}
	s.lastSeq = cur.Seq
	floor := s.lastSeq
	if doc.Seq < floor {
		return ErrOpsRollback
	}
	if doc.Seq == floor {
		return ErrOpsSeqStale
	}
	if err := upgrade.AtomicInstallAt(s.dir, productionOpsFileName, raw, 0600); err != nil {
		return err
	}
	if err := upgrade.FsyncDir(s.dir); err != nil {
		return err
	}
	s.lastSeq = doc.Seq
	return nil
}

// marshalStrictOpsDoc marshals doc and validates it with the exact same strict
// parser used by Load() (size <= 64KiB, exact {seq, phases}, nested phases keys
// non-empty with no duplicate/case-folded keys, non-null values) BEFORE any
// bytes touch disk.
func marshalStrictOpsDoc(doc OpsDocument) ([]byte, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, ErrOpsCorrupt
	}
	if len(raw) == 0 || len(raw) > 64<<10 {
		return nil, ErrOpsCorrupt
	}
	fields, ok := strictOpsObject(raw)
	if !ok {
		return nil, ErrOpsCorrupt
	}
	if _, hasSeq := fields["seq"]; !hasSeq || doc.Phases == nil {
		return nil, ErrOpsCorrupt
	}
	if _, ok := strictPhasesObject(fields["phases"]); !ok {
		return nil, ErrOpsCorrupt
	}
	return raw, nil
}

func (s *ProductionOpsStore) loadLocked() (*OpsDocument, error) {
	raw, err := upgrade.ReadFileAtNoFollow(s.dir, productionOpsFileName, 64<<10, s.uid, 0600)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, ErrOpsMissing
		}
		return nil, ErrOpsCorrupt
	}
	fields, ok := strictOpsObject(raw)
	if !ok {
		return nil, ErrOpsCorrupt
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc OpsDocument
	if err := dec.Decode(&doc); err != nil {
		return nil, ErrOpsCorrupt
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrOpsCorrupt
	}
	if _, hasSeq := fields["seq"]; !hasSeq || doc.Phases == nil {
		return nil, ErrOpsCorrupt
	}
	return &doc, nil
}

// strictOpsObject rejects duplicate/case-folded duplicate/unknown keys and
// requires exact top-level keys {seq, phases} before typed decoding.
func strictOpsObject(raw []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return nil, false
	}
	seen := map[string]bool{}
	out := map[string]json.RawMessage{}
	for dec.More() {
		kt, err := dec.Token()
		ks, ok := kt.(string)
		if err != nil || !ok || (ks != "seq" && ks != "phases") {
			return nil, false
		}
		lower := strings.ToLower(ks)
		if seen[lower] {
			return nil, false
		}
		seen[lower] = true
		var v json.RawMessage
		if dec.Decode(&v) != nil || string(v) == "null" {
			return nil, false
		}
		if ks == "phases" {
			if _, ok := strictPhasesObject(v); !ok {
				return nil, false
			}
		}
		out[ks] = v
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, false
	}
	if t, err := dec.Token(); err != io.EOF || t != nil {
		return nil, false
	}
	return out, true
}

// strictPhasesObject validates the nested phases object: non-null object, no
// duplicate or ToLower-folded duplicate keys, and non-null string values only.
func strictPhasesObject(raw []byte) (map[string]string, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return nil, false
	}
	seen := map[string]bool{}
	out := map[string]string{}
	for dec.More() {
		kt, err := dec.Token()
		ks, ok := kt.(string)
		if err != nil || !ok || ks == "" || !opaqueID.MatchString(ks) {
			return nil, false
		}
		lower := strings.ToLower(ks)
		if seen[lower] {
			return nil, false
		}
		seen[lower] = true
		vt, err := dec.Token()
		vs, ok := vt.(string)
		if err != nil || !ok {
			return nil, false
		}
		out[ks] = vs
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return out, true
}
