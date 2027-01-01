package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"syscall"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

// ProductionOperationsPath is the fixed production operations.json location.
const ProductionOperationsPath = "/etc/daepulse/upgrade/operations.json"

// ProductionOperationsDir is the fixed parent directory (root:root 0700).
const ProductionOperationsDir = "/etc/daepulse/upgrade"

const productionOpsFileName = "operations.json"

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
	ErrOpsCorrupt  = errors.New("operations.json corrupt or unsafe (fail-closed)")
	ErrOpsMissing  = errors.New("operations.json missing (fail-closed; first-install init required)")
	ErrOpsRollback = errors.New("operations.json sequence rollback rejected")
	ErrOpsSeqStale = errors.New("operations.json stale sequence")
	ErrOpsExists   = errors.New("operations.json already exists; refusing re-init")
)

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
	// O_EXCL create of 0600 file then atomic content write prevents clobbering.
	raw, _ := json.Marshal(OpsDocument{Seq: initialSeq, Phases: map[string]string{}})
	fd, err := syscall.Openat(int(dir.Fd()), productionOpsFileName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		dir.Close()
		if errors.Is(err, syscall.EEXIST) {
			return nil, ErrOpsExists
		}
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

func (s *ProductionOpsStore) Close() {
	if s != nil && s.dir != nil {
		_ = s.dir.Close()
	}
}

func (s *ProductionOpsStore) Load() (OpsDocument, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.loadLocked()
	if err != nil {
		return OpsDocument{}, err
	}
	if doc.Seq < s.lastSeq {
		return OpsDocument{}, ErrOpsRollback
	}
	return *doc, nil
}

// Save writes doc atomically via dirfd temp O_CREAT|O_EXCL 0600 + fsync +
// renameat + dir fsync, refusing sequence regression below either the on-disk
// record or the highest persisted sequence observed by this handle. If the
// on-disk file disappeared or is corrupt, Save fails closed (ErrOpsMissing /
// ErrOpsCorrupt) and never silently re-creates it.
func (s *ProductionOpsStore) Save(doc OpsDocument) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if doc.Phases == nil {
		doc.Phases = map[string]string{}
	}
	cur, err := s.loadLocked()
	if err != nil {
		return err
	}
	floor := s.lastSeq
	if cur.Seq > floor {
		floor = cur.Seq
	}
	if doc.Seq < floor {
		return ErrOpsRollback
	}
	if doc.Seq == floor {
		return ErrOpsSeqStale
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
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

func (s *ProductionOpsStore) loadLocked() (*OpsDocument, error) {
	raw, err := upgrade.ReadFileAtNoFollow(s.dir, productionOpsFileName, 64<<10, s.uid, 0600)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, ErrOpsMissing
		}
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
	if doc.Phases == nil {
		return nil, ErrOpsCorrupt
	}
	return &doc, nil
}
