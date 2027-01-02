package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

const (
	stateLayoutLegacy = "legacy"
	stateLayoutData   = "data"
	stateLayoutFile   = "state-layout.json"
	stateLayoutSHAKey = "__state_layout_sha__"
	policyRel         = "quality/policy.json"
	policyEvidenceDoc = "policy-evidence.json"
	// policyBackupFile is an independent, read-only (0400) copy of the original
	// /etc/daepulse/data/quality/policy.json kept outside the state archive. It
	// is evidence/preservation only: install never overwrites live policy and
	// rollback never restores from or overwrites live policy by default.
	policyBackupFile = "policy-backup.json"

	// Unified state archive limits: every state read/restore path shares one
	// per-file bound plus explicit total file-count and total-byte bounds.
	stateMaxFileBytes  = 16 << 20
	stateMaxTotalFiles = 1024
	stateMaxTotalBytes = 64 << 20

	// Capacity preflight fixed reserves (bytes/inodes) for metadata, temporary
	// files, directory entries and rollback headroom.
	capacityMetadataReserveBytes  = 2 << 20
	capacityMetadataReserveInodes = 64
	capacityDataReserveBytes      = 64 << 10
	capacityDataReserveInodes     = 8
)

var (
	ErrStateLayoutConflict  = errors.New("private state same-name conflict across legacy and data layouts")
	ErrStatePathOutOfBounds = errors.New("state path is outside the whitelisted private state layout")
	ErrStateHardlink        = errors.New("state file must not be a hardlink")
	ErrStateScanChanged     = errors.New("private state changed during scan")
	ErrStateLimitExceeded   = errors.New("private state exceeds per-file, total-file or total-byte limits")
	ErrPolicyProtected      = errors.New("quality/policy.json is protected: read-only evidence only; never overwritten")
	ErrPolicyMutated        = errors.New("quality/policy.json changed unexpectedly during operation")
	ErrInsufficientSpace    = errors.New("insufficient filesystem space or inodes")
)

type stateRoot struct {
	Layout string
	Path   string
}

// privateStateRoots returns the explicitly whitelisted private state roots:
// the legacy top-level <dataDir>/ layout and the panel /etc/daepulse/data/
// layout (<dataDir>/data/) when dataDir itself is not already the data dir.
func privateStateRoots(dataDir string) []stateRoot {
	clean := filepath.Clean(dataDir)
	roots := []stateRoot{{Layout: stateLayoutLegacy, Path: clean}}
	if filepath.Base(clean) != stateLayoutData {
		roots = append(roots, stateRoot{Layout: stateLayoutData, Path: filepath.Join(clean, stateLayoutData)})
	}
	return roots
}

func isPolicyStateRel(rel string) bool {
	return rel == policyRel
}

// isForbiddenDaeOrRuleRel strictly rejects dae configuration files and routing
// rule files/snapshots from any backup or restore path. They are protected live
// device state and must never be copied or restored by this helper.
func isForbiddenDaeOrRuleRel(rel string) bool {
	clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rel)), "./")
	base := filepath.Base(clean)
	if strings.HasSuffix(strings.ToLower(base), ".dae") || base == "rules.json" {
		return true
	}
	if strings.HasPrefix(clean, "studio/") &&
		(strings.HasPrefix(base, "route-") || strings.HasPrefix(base, "routing-")) {
		return true
	}
	return false
}

// isWhitelistedStateRel restricts archived/restored state to the fixed private
// state file allowlist plus direct whitelisted children of declared state
// directories. Protected runtime files, dae/rule files and traversal paths are
// always rejected.
func isWhitelistedStateRel(rel string) bool {
	if isReservedStateRel(rel) || isForbiddenDaeOrRuleRel(rel) {
		return false
	}
	for _, r := range privateStateRelPaths {
		if rel == r {
			return true
		}
	}
	for _, spec := range privateStateDirSpecs {
		dir := filepath.Clean(spec.dir)
		prefix := dir + "/"
		if !strings.HasPrefix(rel, prefix) {
			continue
		}
		name := strings.TrimPrefix(rel, prefix)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) ||
			strings.ContainsRune(name, 0) {
			return false
		}
		if strings.Contains(name, opsFileName) {
			return false
		}
		if spec.prefix != "" && !strings.HasPrefix(name, spec.prefix) {
			continue
		}
		return true
	}
	return false
}

// stateLivePath maps a canonical relative state path plus recorded layout to
// the concrete live path and rejects any out-of-bounds result.
func stateLivePath(dataDir, layout, rel string) (string, error) {
	if !isWhitelistedStateRel(rel) {
		return "", fmt.Errorf("%w: %s", ErrStatePathOutOfBounds, rel)
	}
	cleanData := filepath.Clean(dataDir)
	var root string
	switch layout {
	case stateLayoutLegacy:
		root = cleanData
	case stateLayoutData:
		root = filepath.Join(cleanData, stateLayoutData)
	default:
		return "", fmt.Errorf("%w: unknown state layout %q for %s", ErrStatePathOutOfBounds, layout, rel)
	}
	full := filepath.Join(root, rel)
	relBack, err := filepath.Rel(root, full)
	if err != nil || relBack == "" || relBack == "." || filepath.IsAbs(relBack) ||
		relBack == ".." || strings.HasPrefix(relBack, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %s", ErrStatePathOutOfBounds, rel)
	}
	return full, nil
}

type stateFileEntry struct {
	Rel      string
	Layout   string
	Path     string
	Dev      uint64
	Ino      uint64
	Size     int64
	RawMode  uint32
	UID      uint32
	GID      uint32
	Nlink    uint64
	MtimSec  int64
	MtimNsec int64
	CtimSec  int64
	CtimNsec int64
}

func entryFromStat(rel, layout, root string, st syscall.Stat_t) stateFileEntry {
	return stateFileEntry{
		Rel: rel, Layout: layout, Path: filepath.Join(root, rel),
		Dev: uint64(st.Dev), Ino: uint64(st.Ino), Size: st.Size,
		RawMode: uint32(st.Mode), UID: uint32(st.Uid), GID: uint32(st.Gid),
		Nlink:   uint64(st.Nlink),
		MtimSec: st.Mtim.Sec, MtimNsec: st.Mtim.Nsec,
		CtimSec: st.Ctim.Sec, CtimNsec: st.Ctim.Nsec,
	}
}

func sameStateEntry(a, b stateFileEntry) bool {
	return a.Rel == b.Rel && a.Layout == b.Layout && a.Dev == b.Dev && a.Ino == b.Ino &&
		a.Size == b.Size && a.RawMode == b.RawMode && a.UID == b.UID && a.GID == b.GID &&
		a.Nlink == b.Nlink && a.MtimSec == b.MtimSec && a.MtimNsec == b.MtimNsec &&
		a.CtimSec == b.CtimSec && a.CtimNsec == b.CtimNsec
}

// verifyStateScanUnchanged fails closed if two scans of the live state differ.
func verifyStateScanUnchanged(before, after map[string]stateFileEntry) error {
	if len(before) != len(after) {
		return fmt.Errorf("%w: entry count changed %d -> %d", ErrStateScanChanged, len(before), len(after))
	}
	for rel, b := range before {
		a, ok := after[rel]
		if !ok {
			return fmt.Errorf("%w: state entry disappeared: %s", ErrStateScanChanged, rel)
		}
		if !sameStateEntry(b, a) {
			return fmt.Errorf("%w: state entry changed during scan: %s", ErrStateScanChanged, rel)
		}
	}
	for rel := range after {
		if _, ok := before[rel]; !ok {
			return fmt.Errorf("%w: new state entry appeared: %s", ErrStateScanChanged, rel)
		}
	}
	return nil
}

func validateStateStat(rel string, st syscall.Stat_t) error {
	if !isWhitelistedStateRel(rel) {
		return fmt.Errorf("%w: %s", ErrStatePathOutOfBounds, rel)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fmt.Errorf("%w: state path %s is not a regular file", ErrStatePathOutOfBounds, rel)
	}
	if st.Nlink != 1 {
		return fmt.Errorf("%w: %s nlink=%d", ErrStateHardlink, rel, st.Nlink)
	}
	if st.Size < 0 || st.Size > stateMaxFileBytes {
		return fmt.Errorf("%w: state file %s size=%d exceeds per-file limit %d", ErrStateLimitExceeded, rel, st.Size, stateMaxFileBytes)
	}
	return nil
}

func openRelDirFD(rootFD int, parts []string) (int, bool, error) {
	if len(parts) == 0 {
		return rootFD, false, nil
	}
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	cur, err := syscall.Openat(rootFD, parts[0], flags, 0)
	if err != nil {
		return -1, false, err
	}
	for _, part := range parts[1:] {
		next, err := syscall.Openat(cur, part, flags, 0)
		_ = syscall.Close(cur)
		if err != nil {
			return -1, false, err
		}
		cur = next
	}
	return cur, true, nil
}

func statRelWithinRoot(rootFD int, rel string) (syscall.Stat_t, bool, error) {
	var st syscall.Stat_t
	parts := strings.Split(rel, "/")
	if len(parts) == 0 || rel == "" {
		return st, false, ErrStatePathOutOfBounds
	}
	dirFD, opened, err := openRelDirFD(rootFD, parts[:len(parts)-1])
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return st, false, nil
		}
		return st, false, err
	}
	if opened {
		defer syscall.Close(dirFD)
	}
	if err := fstatatNoFollowLocal(dirFD, parts[len(parts)-1], &st); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return st, false, nil
		}
		return st, false, err
	}
	return st, true, nil
}

func readDirNamesFD(fd int) ([]string, error) {
	dup, err := syscall.Dup(fd)
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(dup)
	f := os.NewFile(uintptr(dup), "")
	names, rerr := f.Readdirnames(-1)
	cerr := f.Close()
	if rerr != nil {
		return nil, rerr
	}
	if cerr != nil {
		return nil, cerr
	}
	return names, nil
}

// scanPrivateStateEntries enumerates all whitelisted private state files across
// both supported layouts using Go Fstatat/Fstat identity (no shell/applets).
// Same-name entries in both layouts, hardlinks, symlinks/non-regular nodes and
// out-of-bounds names fail closed.
func scanPrivateStateEntries(dataDir string) (map[string]stateFileEntry, error) {
	out := map[string]stateFileEntry{}
	totalBytes := uint64(0)
	add := func(e stateFileEntry) error {
		if old, ok := out[e.Rel]; ok {
			if old.Layout != e.Layout {
				return fmt.Errorf("%w: %s exists in both %s and %s layouts", ErrStateLayoutConflict, e.Rel, old.Layout, e.Layout)
			}
			if old.Dev != e.Dev || old.Ino != e.Ino {
				return fmt.Errorf("%w: state entry %s identity changed during scan", ErrStateScanChanged, e.Rel)
			}
			return nil
		}
		if len(out) >= stateMaxTotalFiles {
			return fmt.Errorf("%w: state file count exceeds limit %d", ErrStateLimitExceeded, stateMaxTotalFiles)
		}
		if e.Size < 0 || e.Size > stateMaxFileBytes {
			return fmt.Errorf("%w: state file %s size=%d exceeds per-file limit %d", ErrStateLimitExceeded, e.Rel, e.Size, stateMaxFileBytes)
		}
		totalBytes += uint64(e.Size)
		if totalBytes > stateMaxTotalBytes {
			return fmt.Errorf("%w: total state bytes exceeds limit %d", ErrStateLimitExceeded, stateMaxTotalBytes)
		}
		out[e.Rel] = e
		return nil
	}
	for _, root := range privateStateRoots(dataDir) {
		if _, lerr := os.Lstat(root.Path); lerr != nil {
			if errors.Is(lerr, syscall.ENOENT) {
				continue
			}
			return nil, lerr
		}
		rootFile, err := upgrade.OpenDirWalkNoFollow(root.Path)
		if err != nil {
			return nil, fmt.Errorf("open state root %s (%s): %w", root.Path, root.Layout, err)
		}
		rootFD := int(rootFile.Fd())
		for _, rel := range privateStateRelPaths {
			if !isWhitelistedStateRel(rel) {
				_ = rootFile.Close()
				return nil, fmt.Errorf("%w: fixed state rel %s", ErrStatePathOutOfBounds, rel)
			}
			st, ok, serr := statRelWithinRoot(rootFD, rel)
			if serr != nil {
				_ = rootFile.Close()
				return nil, fmt.Errorf("stat state %s (%s): %w", rel, root.Layout, serr)
			}
			if !ok {
				continue
			}
			if err := validateStateStat(rel, st); err != nil {
				_ = rootFile.Close()
				return nil, err
			}
			if err := add(entryFromStat(rel, root.Layout, root.Path, st)); err != nil {
				_ = rootFile.Close()
				return nil, err
			}
		}
		for _, spec := range privateStateDirSpecs {
			dirParts := strings.Split(filepath.Clean(spec.dir), "/")
			dirFD, opened, oerr := openRelDirFD(rootFD, dirParts)
			if oerr != nil {
				if errors.Is(oerr, syscall.ENOENT) {
					continue
				}
				_ = rootFile.Close()
				return nil, fmt.Errorf("open state dir %s (%s): %w", spec.dir, root.Layout, oerr)
			}
			names, rerr := readDirNamesFD(dirFD)
			if rerr != nil {
				if opened {
					_ = syscall.Close(dirFD)
				}
				_ = rootFile.Close()
				return nil, fmt.Errorf("read state dir %s (%s): %w", spec.dir, root.Layout, rerr)
			}
			for _, name := range names {
				if name == "" || name == "." || name == ".." {
					continue
				}
				if spec.prefix != "" && !strings.HasPrefix(name, spec.prefix) {
					continue
				}
				if name == opsFileName || strings.Contains(name, opsFileName) {
					continue
				}
				rel := filepath.Join(spec.dir, name)
				if !isWhitelistedStateRel(rel) {
					if opened {
						_ = syscall.Close(dirFD)
					}
					_ = rootFile.Close()
					return nil, fmt.Errorf("%w: %s", ErrStatePathOutOfBounds, rel)
				}
				var st syscall.Stat_t
				if err := fstatatNoFollowLocal(dirFD, name, &st); err != nil {
					if opened {
						_ = syscall.Close(dirFD)
					}
					_ = rootFile.Close()
					if errors.Is(err, syscall.ENOENT) {
						return nil, fmt.Errorf("%w: state entry %s vanished during scan", ErrStateScanChanged, rel)
					}
					return nil, fmt.Errorf("stat state %s: %w", rel, err)
				}
				if err := validateStateStat(rel, st); err != nil {
					if opened {
						_ = syscall.Close(dirFD)
					}
					_ = rootFile.Close()
					return nil, err
				}
				if err := add(entryFromStat(rel, root.Layout, root.Path, st)); err != nil {
					if opened {
						_ = syscall.Close(dirFD)
					}
					_ = rootFile.Close()
					return nil, err
				}
			}
			if opened {
				_ = syscall.Close(dirFD)
			}
		}
		if err := rootFile.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func sortedStateRels(entries map[string]stateFileEntry) []string {
	rels := make([]string, 0, len(entries))
	for rel := range entries {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	return rels
}

// readStateEntryChecked opens the scanned entry with O_NOFOLLOW, verifies its
// Fstat identity against the scan snapshot, rejects hardlinks/unsafe ownership
// or writable modes, and returns exact bytes.
func readStateEntryChecked(entry stateFileEntry) ([]byte, error) {
	dir, err := upgrade.OpenDirWalkNoFollow(filepath.Dir(entry.Path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	// O_NONBLOCK prevents a FIFO/device node from blocking open; the Fstat
	// regular-file check below then rejects it fail-closed.
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(entry.Path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, fmt.Errorf("%w: %s disappeared", ErrStateScanChanged, entry.Rel)
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Base(entry.Path))
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%w: state path %s is not a regular file", ErrStatePathOutOfBounds, entry.Rel)
	}
	if uint64(st.Dev) != entry.Dev || uint64(st.Ino) != entry.Ino || st.Size != entry.Size ||
		uint32(st.Mode) != entry.RawMode || uint64(st.Nlink) != entry.Nlink ||
		st.Mtim.Sec != entry.MtimSec || st.Mtim.Nsec != entry.MtimNsec ||
		st.Ctim.Sec != entry.CtimSec || st.Ctim.Nsec != entry.CtimNsec {
		return nil, fmt.Errorf("%w: identity changed for %s", ErrStateScanChanged, entry.Rel)
	}
	if st.Nlink != 1 {
		return nil, fmt.Errorf("%w: %s nlink=%d", ErrStateHardlink, entry.Rel, st.Nlink)
	}
	if uint32(st.Uid) != uint32(os.Geteuid()) || st.Mode&0022 != 0 || st.Size < 0 || st.Size > stateMaxFileBytes {
		return nil, fmt.Errorf("%w: unsafe state file attributes for %s", upgrade.ErrUnsafeFS, entry.Rel)
	}
	buf := make([]byte, st.Size)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", upgrade.ErrUnsafeFS, entry.Rel, err)
	}
	// Re-Fstat after read and fail closed if mutated while reading.
	var st2 syscall.Stat_t
	if err := syscall.Fstat(fd, &st2); err != nil {
		return nil, err
	}
	if st2.Size != st.Size || st2.Mtim != st.Mtim || st2.Ctim != st.Ctim || st2.Nlink != 1 {
		return nil, fmt.Errorf("%w: %s changed while reading", ErrStateScanChanged, entry.Rel)
	}
	return buf, nil
}

type policySnapshot struct {
	Present bool   `json:"present"`
	Rel     string `json:"rel"`
	Layout  string `json:"layout,omitempty"`
	Path    string `json:"path,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
	UID     uint32 `json:"uid,omitempty"`
	GID     uint32 `json:"gid,omitempty"`
	Dev     uint64 `json:"dev,omitempty"`
	Ino     uint64 `json:"ino,omitempty"`
	Nlink   uint64 `json:"nlink,omitempty"`
}

type policyEvidence struct {
	Schema       int             `json:"schema"`
	Rel          string          `json:"rel"`
	Boundary     string          `json:"boundary"`
	BackupFile   string          `json:"backup_file,omitempty"`
	BackupSHA256 string          `json:"backup_sha256,omitempty"`
	BackupMode   uint32          `json:"backup_mode,omitempty"`
	Before       policySnapshot  `json:"before"`
	After        *policySnapshot `json:"after,omitempty"`
	Unchanged    *bool           `json:"unchanged,omitempty"`
}

func policySnapshotFromEntry(entry stateFileEntry, data []byte) policySnapshot {
	return policySnapshot{
		Present: true, Rel: policyRel, Layout: entry.Layout, Path: entry.Path,
		SHA256: shaHex(data), Size: entry.Size, Mode: entry.RawMode & 0777,
		UID: entry.UID, GID: entry.GID, Dev: entry.Dev, Ino: entry.Ino, Nlink: entry.Nlink,
	}
}

func policySnapshotsEqual(a, b policySnapshot) bool {
	return a.Present == b.Present && a.Rel == b.Rel && a.Layout == b.Layout &&
		a.SHA256 == b.SHA256 && a.Size == b.Size && a.Mode == b.Mode &&
		a.UID == b.UID && a.GID == b.GID && a.Dev == b.Dev && a.Ino == b.Ino && a.Nlink == b.Nlink
}

// capturePolicySnapshot reads quality/policy.json strictly read-only from
// either whitelisted layout and records presence + Fstat identity. It never
// creates, modifies, or deletes the policy file.
func capturePolicySnapshot(dataDir string) (policySnapshot, error) {
	entries, err := scanPrivateStateEntries(dataDir)
	if err != nil {
		return policySnapshot{}, err
	}
	entry, ok := entries[policyRel]
	if !ok {
		return policySnapshot{Present: false, Rel: policyRel}, nil
	}
	b, err := readStateEntryChecked(entry)
	if err != nil {
		return policySnapshot{}, err
	}
	return policySnapshotFromEntry(entry, b), nil
}

func writePolicyEvidence(bdir *os.File, doc policyEvidence) error {
	if doc.Schema == 0 {
		doc.Schema = 1
	}
	if doc.Rel == "" {
		doc.Rel = policyRel
	}
	if doc.Boundary == "" {
		doc.Boundary = "/etc/daepulse/data/quality/policy.json"
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return upgrade.AtomicInstallAt(bdir, policyEvidenceDocName(), raw, permState)
}

// writeReadOnlyPolicyBackup stores an independent 0400 copy of the original
// policy bytes in the generation backup dir, outside state/ and its manifest.
func writeReadOnlyPolicyBackup(bdir *os.File, data []byte) error {
	if len(data) > stateMaxFileBytes {
		return fmt.Errorf("%w: policy size=%d exceeds per-file limit %d", ErrStateLimitExceeded, len(data), stateMaxFileBytes)
	}
	if err := upgrade.AtomicInstallAt(bdir, policyBackupFile, data, permReadOnly); err != nil {
		return err
	}
	got, err := upgrade.ReadFileAtNoFollow(bdir, policyBackupFile, stateMaxFileBytes, uint32(os.Geteuid()), permReadOnly)
	if err != nil || shaHex(got) != shaHex(data) {
		return fmt.Errorf("%w: read-only policy backup verification failed: %v", ErrPolicyProtected, err)
	}
	return nil
}

// verifyReadOnlyPolicyBackup validates the independent read-only policy copy
// against policy-evidence.json when present. Old legacy backups without
// evidence are accepted read-only; backups claiming a present policy must carry
// the exact 0400 copy and matching SHA-256.
func verifyReadOnlyPolicyBackup(bdir *os.File) error {
	ev, ok, err := readPolicyEvidence(bdir)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	recordsBackup := ev.BackupFile != "" || ev.BackupSHA256 != "" || ev.BackupMode != 0
	// Metadata that records ANY policy-backup field commits the backup to the
	// independent 0400 copy. A missing/unreadable copy must fail immediately
	// instead of being mistaken for "no policy was present".
	if recordsBackup {
		if ev.BackupFile != policyBackupFile || ev.BackupSHA256 != ev.Before.SHA256 ||
			ev.BackupMode != permReadOnly || ev.Before.Present == false {
			return fmt.Errorf("%w: policy-evidence backup metadata mismatch", ErrFingerprint)
		}
		b, rerr := upgrade.ReadFileAtNoFollow(bdir, policyBackupFile, stateMaxFileBytes, uint32(os.Geteuid()), permReadOnly)
		if rerr != nil {
			return fmt.Errorf("%w: read-only policy backup missing/unsafe: %v", ErrFingerprint, rerr)
		}
		if int64(len(b)) != ev.Before.Size || shaHex(b) != ev.Before.SHA256 {
			return fmt.Errorf("%w: read-only policy backup content mismatch", ErrFingerprint)
		}
		return nil
	}
	if !ev.Before.Present {
		// No backup metadata means no policy existed before install. An
		// unexpected copy is still verified read-only if present.
		if _, rerr := upgrade.ReadFileAtNoFollow(bdir, policyBackupFile, stateMaxFileBytes, uint32(os.Geteuid()), permReadOnly); rerr != nil && !errors.Is(rerr, syscall.ENOENT) {
			return fmt.Errorf("%w: unexpected policy backup copy: %v", ErrFingerprint, rerr)
		}
		return nil
	}
	return fmt.Errorf("%w: policy evidence records present policy without backup metadata", ErrFingerprint)
}

func policyEvidenceDocName() string { return policyEvidenceDoc }

func readPolicyEvidence(bdir *os.File) (policyEvidence, bool, error) {
	var doc policyEvidence
	raw, err := upgrade.ReadFileAtNoFollow(bdir, policyEvidenceDoc, 16<<20, uint32(os.Geteuid()), permState)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return doc, false, nil
		}
		return doc, false, err
	}
	if json.Unmarshal(raw, &doc) != nil {
		return doc, false, ErrFingerprint
	}
	return doc, true, nil
}

// finalizePolicyEvidenceAfterInstall compares the post-install read-only policy
// snapshot with the before snapshot captured during backup, records After and
// Unchanged in policy-evidence.json, and fails closed if policy changed.
func finalizePolicyEvidenceAfterInstall(bdir *os.File, dataDir string) error {
	doc, ok, err := readPolicyEvidence(bdir)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: missing policy-evidence.json in generation backup", ErrFingerprint)
	}
	after, err := capturePolicySnapshot(dataDir)
	if err != nil {
		return err
	}
	unchanged := policySnapshotsEqual(doc.Before, after)
	doc.After = &after
	doc.Unchanged = &unchanged
	if werr := writePolicyEvidence(bdir, doc); werr != nil {
		return werr
	}
	if !unchanged {
		return fmt.Errorf("%w: before=%s after=%s", ErrPolicyMutated, doc.Before.SHA256, after.SHA256)
	}
	return nil
}

// readStateLayoutMetadata strictly validates state-layout.json when present.
// Legacy backups created before dual-layout support have no layout file and
// default all manifest keys to the legacy top-level layout.
func readStateLayoutMetadata(bdir *os.File, manifest map[string]string) (map[string]string, error) {
	raw, err := upgrade.ReadFileAtNoFollow(bdir, stateLayoutFile, 16<<20, uint32(os.Geteuid()), permState)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			out := make(map[string]string, len(manifest))
			for rel := range manifest {
				out[rel] = stateLayoutLegacy
			}
			return out, nil
		}
		return nil, fmt.Errorf("read state-layout.json: %w", err)
	}
	var layouts map[string]string
	if json.Unmarshal(raw, &layouts) != nil || layouts == nil {
		return nil, fmt.Errorf("%w: state-layout.json is not a JSON string map", ErrFingerprint)
	}
	if len(layouts) != len(manifest) {
		return nil, fmt.Errorf("%w: state-layout.json key count %d != state manifest %d", ErrFingerprint, len(layouts), len(manifest))
	}
	for rel, layout := range layouts {
		if _, ok := manifest[rel]; !ok {
			return nil, fmt.Errorf("%w: state-layout.json key %s not in state manifest", ErrFingerprint, rel)
		}
		if !isWhitelistedStateRel(rel) {
			return nil, fmt.Errorf("%w: state-layout.json path %s", ErrStatePathOutOfBounds, rel)
		}
		if layout != stateLayoutLegacy && layout != stateLayoutData {
			return nil, fmt.Errorf("%w: invalid state layout %q for %s", ErrFingerprint, layout, rel)
		}
	}
	for rel := range manifest {
		if _, ok := layouts[rel]; !ok {
			return nil, fmt.Errorf("%w: state-layout.json missing layout for %s", ErrFingerprint, rel)
		}
	}
	return layouts, nil
}

func readStateLayoutDigest(bdir *os.File) (string, error) {
	raw, err := upgrade.ReadFileAtNoFollow(bdir, stateLayoutFile, 16<<20, uint32(os.Geteuid()), permState)
	if err != nil {
		return "", err
	}
	return shaHex(raw), nil
}

// --- Fstat/Fstatat/Fstatfs helpers (no BusyBox df/stat dependency) ---

type filesystemCapacity struct {
	Path        string
	Dev         uint64
	BlockSize   uint64
	TotalBlocks uint64
	FreeBlocks  uint64
	AvailBlocks uint64
	TotalBytes  uint64
	FreeBytes   uint64
	AvailBytes  uint64
	TotalInodes uint64
	FreeInodes  uint64
	AvailInodes uint64
}

func saturatingMul(a, b uint64) uint64 {
	if a != 0 && b > ^uint64(0)/a {
		return ^uint64(0)
	}
	return a * b
}

func saturatingAdd(a, b uint64) uint64 {
	if b > ^uint64(0)-a {
		return ^uint64(0)
	}
	return a + b
}

// validateStatfsCounts rejects abnormal filesystem counters where a filesystem
// reports zero total inodes but positive free inodes; capacity math must fail
// closed rather than treating that as ample free inode space.
func validateStatfsCounts(files, ffree uint64) error {
	if files == 0 && ffree > 0 {
		return fmt.Errorf("abnormal fstatfs inode counts: files=0 ffree=%d", ffree)
	}
	return nil
}

// filesystemCapacityAt measures available blocks and inodes using Go Fstat,
// Fstatat and Fstatfs on a directory FD. If path does not exist yet, it walks
// up to the nearest existing ancestor directory.
func filesystemCapacityAt(path string) (filesystemCapacity, error) {
	p := filepath.Clean(path)
	for {
		dir, err := upgrade.OpenDirWalkNoFollow(p)
		if err == nil {
			defer dir.Close()
			var st syscall.Stat_t
			if err := syscall.Fstat(int(dir.Fd()), &st); err != nil {
				return filesystemCapacity{}, err
			}
			var fs syscall.Statfs_t
			if err := syscall.Fstatfs(int(dir.Fd()), &fs); err != nil {
				return filesystemCapacity{}, err
			}
			if err := validateStatfsCounts(fs.Files, fs.Ffree); err != nil {
				return filesystemCapacity{}, err
			}
			bsize := uint64(fs.Bsize)
			if bsize == 0 {
				bsize = uint64(fs.Frsize)
			}
			return filesystemCapacity{
				Path: p, Dev: uint64(st.Dev), BlockSize: bsize,
				TotalBlocks: fs.Blocks, FreeBlocks: fs.Bfree, AvailBlocks: fs.Bavail,
				TotalBytes:  saturatingMul(fs.Blocks, bsize),
				FreeBytes:   saturatingMul(fs.Bfree, bsize),
				AvailBytes:  saturatingMul(fs.Bavail, bsize),
				TotalInodes: fs.Files, FreeInodes: fs.Ffree, AvailInodes: fs.Ffree,
			}, nil
		}
		if !errors.Is(err, syscall.ENOENT) {
			return filesystemCapacity{}, fmt.Errorf("open directory for Fstatfs %s: %w", p, err)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filesystemCapacity{}, err
		}
		p = parent
	}
}

type capacityDemand struct {
	Path   string
	Bytes  uint64
	Inodes uint64
}

// roundUpBlock rounds a byte demand up to the filesystem block size so a
// preflight never accepts a demand that cannot be allocated in whole blocks.
func roundUpBlock(n, blockSize uint64) uint64 {
	if n == 0 || blockSize == 0 {
		return n
	}
	rem := n % blockSize
	if rem == 0 {
		return n
	}
	add := blockSize - rem
	if n > ^uint64(0)-add {
		return ^uint64(0)
	}
	return n + add
}

type capacityLookupFunc func(string) (filesystemCapacity, error)

var capacityLookupFn capacityLookupFunc = filesystemCapacityAt

// preflightCapacityDemands aggregates all byte and inode demands that land on
// the same underlying filesystem (st_dev) and checks each filesystem once.
// Separate paths sharing a device are summed, never checked independently.
func preflightCapacityDemands(demands []capacityDemand) error {
	type agg struct {
		cap        filesystemCapacity
		needBytes  uint64
		needInodes uint64
		hasDemand  bool
	}
	perDev := map[uint64]*agg{}
	var devs []uint64
	for _, d := range demands {
		if strings.TrimSpace(d.Path) == "" {
			continue
		}
		cap, err := capacityLookupFn(d.Path)
		if err != nil {
			return err
		}
		a := perDev[cap.Dev]
		if a == nil {
			a = &agg{cap: cap}
			perDev[cap.Dev] = a
			devs = append(devs, cap.Dev)
		} else {
			if cap.AvailBytes < a.cap.AvailBytes {
				a.cap.AvailBytes = cap.AvailBytes
			}
			if cap.AvailInodes < a.cap.AvailInodes {
				a.cap.AvailInodes = cap.AvailInodes
			}
		}
		a.needBytes = saturatingAdd(a.needBytes, d.Bytes)
		a.needInodes = saturatingAdd(a.needInodes, d.Inodes)
		a.hasDemand = true
	}
	if len(perDev) == 0 {
		return errors.New("no filesystem paths supplied for capacity preflight")
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i] < devs[j] })
	for _, dev := range devs {
		a := perDev[dev]
		if !a.hasDemand {
			continue
		}
		needBytes := roundUpBlock(a.needBytes, a.cap.BlockSize)
		if a.cap.AvailBytes < needBytes || a.cap.AvailInodes < a.needInodes {
			return fmt.Errorf("%w: filesystem dev=%d avail_bytes=%d need_bytes=%d avail_inodes=%d need_inodes=%d",
				ErrInsufficientSpace, a.cap.Dev, a.cap.AvailBytes, needBytes, a.cap.AvailInodes, a.needInodes)
		}
	}
	return nil
}

// preflightFilesystemSpace checks available blocks and inodes on every distinct
// filesystem containing the supplied paths using Fstatfs. It fails closed when
// the required bytes or inodes are unavailable.
func preflightFilesystemSpace(paths []string, needBytes, needInodes uint64) error {
	seen := map[uint64]filesystemCapacity{}
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		cap, err := capacityLookupFn(p)
		if err != nil {
			return err
		}
		if prev, ok := seen[cap.Dev]; ok {
			if cap.AvailBytes < prev.AvailBytes {
				prev.AvailBytes = cap.AvailBytes
			}
			if cap.AvailInodes < prev.AvailInodes {
				prev.AvailInodes = cap.AvailInodes
			}
			seen[cap.Dev] = prev
			continue
		}
		seen[cap.Dev] = cap
	}
	if len(seen) == 0 {
		return errors.New("no filesystem paths supplied for capacity preflight")
	}
	for _, cap := range seen {
		rounded := roundUpBlock(needBytes, cap.BlockSize)
		if cap.AvailBytes < rounded || cap.AvailInodes < needInodes {
			return fmt.Errorf("%w: filesystem dev=%d avail_bytes=%d need_bytes=%d avail_inodes=%d need_inodes=%d",
				ErrInsufficientSpace, cap.Dev, cap.AvailBytes, rounded, cap.AvailInodes, needInodes)
		}
	}
	return nil
}

func stateRelDirCount(rels []string) uint64 {
	dirs := map[string]struct{}{}
	for _, rel := range rels {
		parts := strings.Split(filepath.ToSlash(filepath.Clean(rel)), "/")
		cur := ""
		for i := 0; i < len(parts)-1; i++ {
			if parts[i] == "" || parts[i] == "." {
				continue
			}
			if cur == "" {
				cur = parts[i]
			} else {
				cur = cur + "/" + parts[i]
			}
			dirs[cur] = struct{}{}
		}
	}
	return uint64(len(dirs))
}

// stateEntriesCapacityUsage sums private state bytes/inodes from a scan.
// policy.json is reported separately because its independent read-only backup
// copy is written outside state/ and never restored into live state.
func stateEntriesCapacityUsage(entries map[string]stateFileEntry) (stateBytes, stateInodes, policyBytes, policyInodes uint64) {
	var rels []string
	for rel, e := range entries {
		if rel == policyRel {
			if e.Size > 0 {
				policyBytes = uint64(e.Size)
			}
			policyInodes = 1
			continue
		}
		if e.Size > 0 {
			stateBytes = saturatingAdd(stateBytes, uint64(e.Size))
		}
		rels = append(rels, rel)
	}
	stateInodes = uint64(len(rels)) + stateRelDirCount(rels)
	return
}

// stateArchiveCapacityUsage sums bytes/inodes of non-policy files that a
// rollback may write back into the live private state layout.
func stateArchiveCapacityUsage(bdir *os.File, manifest map[string]string) (stateBytes, stateInodes uint64, err error) {
	stateRoot, oerr := upgrade.OpenDirAt(bdir, "state")
	if oerr != nil {
		if errors.Is(oerr, syscall.ENOENT) {
			return 0, 0, nil
		}
		return 0, 0, oerr
	}
	defer stateRoot.Close()
	var rels []string
	for rel := range manifest {
		if strings.HasPrefix(rel, "__") || rel == policyRel {
			continue
		}
		if len(rels) >= stateMaxTotalFiles {
			return 0, 0, fmt.Errorf("%w: state manifest file count exceeds limit %d", ErrStateLimitExceeded, stateMaxTotalFiles)
		}
		b, rerr := readBackupStateFile(stateRoot, rel)
		if rerr != nil {
			return 0, 0, rerr
		}
		stateBytes = saturatingAdd(stateBytes, uint64(len(b)))
		if stateBytes > stateMaxTotalBytes {
			return 0, 0, fmt.Errorf("%w: archived state total bytes exceeds limit %d", ErrStateLimitExceeded, stateMaxTotalBytes)
		}
		rels = append(rels, rel)
	}
	stateInodes = uint64(len(rels)) + stateRelDirCount(rels)
	return stateBytes, stateInodes, nil
}

// stateEntriesCapacityUsageByLayout splits scanned private state by source
// layout so a standalone /etc/daepulse/data mount is charged its own st_dev.
func stateEntriesCapacityUsageByLayout(entries map[string]stateFileEntry) (legacyBytes, legacyInodes, dataBytes, dataInodes, policyBytes, policyInodes uint64) {
	var legacyRels, dataRels []string
	for rel, e := range entries {
		if rel == policyRel {
			if e.Size > 0 {
				policyBytes = uint64(e.Size)
			}
			policyInodes = 1
			continue
		}
		if e.Layout == stateLayoutData {
			if e.Size > 0 {
				dataBytes = saturatingAdd(dataBytes, uint64(e.Size))
			}
			dataRels = append(dataRels, rel)
		} else {
			if e.Size > 0 {
				legacyBytes = saturatingAdd(legacyBytes, uint64(e.Size))
			}
			legacyRels = append(legacyRels, rel)
		}
	}
	legacyInodes = uint64(len(legacyRels)) + stateRelDirCount(legacyRels)
	dataInodes = uint64(len(dataRels)) + stateRelDirCount(dataRels)
	return
}

// installCapacityDemands aggregates by target filesystem at preflight time:
// old target backup copy + new payload + state backup + read-only policy copy +
// rollback reserve (second target/state copy) + fixed metadata reserves.
func installCapacityDemands(parentDir, effectiveData string, payloadLen, oldTargetSize int64, entries map[string]stateFileEntry) []capacityDemand {
	if payloadLen < 0 {
		payloadLen = 0
	}
	if oldTargetSize < 0 {
		oldTargetSize = 0
	}
	legacyBytes, legacyInodes, dataBytes, dataInodes, policyBytes, policyInodes := stateEntriesCapacityUsageByLayout(entries)
	stateBytes, stateInodes, _, _ := stateEntriesCapacityUsage(entries)
	oldBytes := uint64(oldTargetSize)
	newBytes := uint64(payloadLen)
	dataRoot := filepath.Join(effectiveData, stateLayoutData)
	demands := []capacityDemand{
		{Path: parentDir, Bytes: oldBytes, Inodes: 1},               // old artifact backup copy
		{Path: parentDir, Bytes: oldBytes, Inodes: 1},               // rollback reserve: restore original target
		{Path: parentDir, Bytes: newBytes, Inodes: 1},               // new target atomic temporary file
		{Path: parentDir, Bytes: stateBytes, Inodes: stateInodes},   // private state backup archive
		{Path: parentDir, Bytes: policyBytes, Inodes: policyInodes}, // independent read-only policy copy
		{Path: parentDir, Bytes: capacityMetadataReserveBytes, Inodes: capacityMetadataReserveInodes},
	}
	if legacyInodes > 0 || (dataInodes == 0 && legacyBytes == 0) {
		demands = append(demands,
			capacityDemand{Path: effectiveData, Bytes: legacyBytes, Inodes: legacyInodes}, // rollback reserve: restore legacy live state
			capacityDemand{Path: effectiveData, Bytes: capacityDataReserveBytes, Inodes: capacityDataReserveInodes},
		)
	}
	if dataInodes > 0 || dataBytes > 0 {
		demands = append(demands,
			capacityDemand{Path: dataRoot, Bytes: dataBytes, Inodes: dataInodes}, // standalone data-layout mount
			capacityDemand{Path: dataRoot, Bytes: capacityDataReserveBytes, Inodes: capacityDataReserveInodes},
		)
	}
	return demands
}

// rollbackCapacityDemands aggregates target restore + live private state
// restore + fixed rollback reserve by shared st_dev.
func rollbackCapacityDemands(parentDir, effectiveData string, targetBackupSize int64, stateBytes, stateInodes uint64) []capacityDemand {
	if targetBackupSize < 0 {
		targetBackupSize = 0
	}
	return []capacityDemand{
		{Path: parentDir, Bytes: uint64(targetBackupSize), Inodes: 1},
		{Path: parentDir, Bytes: capacityMetadataReserveBytes, Inodes: capacityMetadataReserveInodes},
		{Path: effectiveData, Bytes: stateBytes, Inodes: stateInodes},
		{Path: effectiveData, Bytes: capacityDataReserveBytes, Inodes: capacityDataReserveInodes},
	}
}

// stateArchiveCapacityUsageByLayout validates and sums archived state entries
// split by recorded layout. It enforces the same per-file/total limits as the
// legacy aggregate helper.
func stateArchiveCapacityUsageByLayout(bdir *os.File, manifest map[string]string, layouts map[string]string) (legacyBytes, legacyInodes, dataBytes, dataInodes uint64, err error) {
	stateRoot, oerr := upgrade.OpenDirAt(bdir, "state")
	if oerr != nil {
		if errors.Is(oerr, syscall.ENOENT) {
			return 0, 0, 0, 0, nil
		}
		return 0, 0, 0, 0, oerr
	}
	defer stateRoot.Close()
	var legacyRels, dataRels []string
	var totalFiles int
	var totalBytes uint64
	for rel := range manifest {
		if strings.HasPrefix(rel, "__") || rel == policyRel {
			continue
		}
		totalFiles++
		if totalFiles > stateMaxTotalFiles {
			return 0, 0, 0, 0, fmt.Errorf("%w: state manifest file count exceeds limit %d", ErrStateLimitExceeded, stateMaxTotalFiles)
		}
		b, rerr := readBackupStateFile(stateRoot, rel)
		if rerr != nil {
			return 0, 0, 0, 0, rerr
		}
		totalBytes = saturatingAdd(totalBytes, uint64(len(b)))
		if totalBytes > stateMaxTotalBytes {
			return 0, 0, 0, 0, fmt.Errorf("%w: archived state total bytes exceeds limit %d", ErrStateLimitExceeded, stateMaxTotalBytes)
		}
		if layouts[rel] == stateLayoutData {
			dataBytes = saturatingAdd(dataBytes, uint64(len(b)))
			dataRels = append(dataRels, rel)
		} else {
			legacyBytes = saturatingAdd(legacyBytes, uint64(len(b)))
			legacyRels = append(legacyRels, rel)
		}
	}
	legacyInodes = uint64(len(legacyRels)) + stateRelDirCount(legacyRels)
	dataInodes = uint64(len(dataRels)) + stateRelDirCount(dataRels)
	return legacyBytes, legacyInodes, dataBytes, dataInodes, nil
}

// rollbackCapacityDemandsForLayouts charges legacy entries to effectiveData and
// data-layout entries to <effectiveData>/data (which may be an independent mount).
func rollbackCapacityDemandsForLayouts(parentDir, effectiveData string, targetBackupSize int64, legacyBytes, legacyInodes, dataBytes, dataInodes uint64) []capacityDemand {
	if targetBackupSize < 0 {
		targetBackupSize = 0
	}
	demands := []capacityDemand{
		{Path: parentDir, Bytes: uint64(targetBackupSize), Inodes: 1},
		{Path: parentDir, Bytes: capacityMetadataReserveBytes, Inodes: capacityMetadataReserveInodes},
	}
	if legacyInodes > 0 || dataInodes == 0 {
		demands = append(demands,
			capacityDemand{Path: effectiveData, Bytes: legacyBytes, Inodes: legacyInodes},
			capacityDemand{Path: effectiveData, Bytes: capacityDataReserveBytes, Inodes: capacityDataReserveInodes},
		)
	}
	if dataInodes > 0 || dataBytes > 0 {
		dataRoot := filepath.Join(effectiveData, stateLayoutData)
		demands = append(demands,
			capacityDemand{Path: dataRoot, Bytes: dataBytes, Inodes: dataInodes},
			capacityDemand{Path: dataRoot, Bytes: capacityDataReserveBytes, Inodes: capacityDataReserveInodes},
		)
	}
	return demands
}

func targetExistingSize(pdir *os.File, base string) (int64, error) {
	var st syscall.Stat_t
	if err := fstatatNoFollowLocal(int(pdir.Fd()), base, &st); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return 0, nil
		}
		return 0, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Size < 0 {
		return 0, fmt.Errorf("%w: existing target %s is unsafe", upgrade.ErrUnsafeFS, base)
	}
	return st.Size, nil
}

func collectPrivateStateFiles(dataDir string) ([]string, error) {
	entries, err := scanPrivateStateEntries(dataDir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(entries)+len(privateStateRelPaths))
	for _, rel := range privateStateRelPaths {
		if !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	for _, rel := range sortedStateRels(entries) {
		if !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out, nil
}
