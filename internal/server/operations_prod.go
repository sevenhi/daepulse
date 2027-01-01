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

// OpsDocument is the strict on-disk schema for production operations.json.
type OpsDocument struct {
	Seq    uint64            `json:"seq"`
	Phases map[string]string `json:"phases"`
}

// ProductionOpsStore performs strict fail-closed read/write of operations.json
// under a pinned directory fd with monotonic sequence anti-rollback.
type ProductionOpsStore struct {
	mu      sync.Mutex
	dir     *os.File
	path    string
	uid     uint32
	lastSeq uint64
}

var (
	ErrOpsCorrupt  = errors.New("operations.json corrupt or unsafe (fail-closed)")
	ErrOpsRollback = errors.New("operations.json sequence rollback rejected")
	ErrOpsSeqStale = errors.New("operations.json stale sequence")
)

// OpenProductionOpsStore opens the fixed production directory. Requires root.
func OpenProductionOpsStore() (*ProductionOpsStore, error) {
	return OpenOpsStoreAt(ProductionOperationsDir, 0)
}

// OpenOpsStoreAt opens and validates an existing operations.json in dirPath, or
// creates the store handle for an existing directory without writing a file
// until the first Save. Parent chain and directory must be uid==wantUID, no
// group/world write, and mode 0700. Existing file (if present) must pass strict
// validation; corruption never resets silently.
func OpenOpsStoreAt(dirPath string, wantUID uint32) (*ProductionOpsStore, error) {
	dir, err := upgrade.OpenChainDirUID(dirPath, 0700, wantUID)
	if err != nil {
		return nil, err
	}
	s := &ProductionOpsStore{dir: dir, path: dirPath + "/operations.json", uid: wantUID}
	doc, err := s.loadLocked()
	if err != nil {
		dir.Close()
		return nil, err
	}
	if doc != nil {
		s.lastSeq = doc.Seq
	}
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
	if doc == nil {
		return OpsDocument{Seq: s.lastSeq, Phases: map[string]string{}}, nil
	}
	if doc.Seq < s.lastSeq {
		return OpsDocument{}, ErrOpsRollback
	}
	return *doc, nil
}

// Save writes doc atomically via dirfd temp O_CREAT|O_EXCL 0600 + fsync +
// renameat + dir fsync, refusing sequence regression below either the on-disk
// record or the highest sequence ever loaded/saved by this handle.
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
	if cur != nil && cur.Seq > floor {
		floor = cur.Seq
	}
	if doc.Seq < floor {
		return ErrOpsRollback
	}
	if doc.Seq == floor && cur != nil {
		return ErrOpsSeqStale
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := upgrade.AtomicInstallAt(s.dir, "operations.json", raw, 0600); err != nil {
		return err
	}
	if err := upgrade.FsyncDir(s.dir); err != nil {
		return err
	}
	s.lastSeq = doc.Seq
	return nil
}

func (s *ProductionOpsStore) loadLocked() (*OpsDocument, error) {
	raw, err := upgrade.ReadFileAtNoFollow(s.dir, "operations.json", 64<<10, s.uid, 0600)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, nil
		}
		return nil, ErrOpsCorrupt
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc OpsDocument
	if err := dec.Decode(&doc); err != nil {
		return nil, ErrOpsCorrupt
	}
	if dec.More() {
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
