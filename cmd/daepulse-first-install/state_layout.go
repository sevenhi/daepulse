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
)

var (
	ErrStateLayoutConflict  = errors.New("private state same-name conflict across legacy and data layouts")
	ErrStatePathOutOfBounds = errors.New("state path is outside the whitelisted private state layout")
	ErrStateHardlink        = errors.New("state file must not be a hardlink")
	ErrStateScanChanged     = errors.New("private state changed during scan")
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

// isWhitelistedStateRel restricts archived/restored state to the fixed private
// state file allowlist plus direct whitelisted children of declared state
// directories. Protected runtime files and traversal paths are always rejected.
func isWhitelistedStateRel(rel string) bool {
	if isReservedStateRel(rel) {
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
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(entry.Path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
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
	if uint64(st.Dev) != entry.Dev || uint64(st.Ino) != entry.Ino || st.Size != entry.Size ||
		uint32(st.Mode) != entry.RawMode || uint64(st.Nlink) != entry.Nlink ||
		st.Mtim.Sec != entry.MtimSec || st.Mtim.Nsec != entry.MtimNsec ||
		st.Ctim.Sec != entry.CtimSec || st.Ctim.Nsec != entry.CtimNsec {
		return nil, fmt.Errorf("%w: identity changed for %s", ErrStateScanChanged, entry.Rel)
	}
	if st.Nlink != 1 {
		return nil, fmt.Errorf("%w: %s nlink=%d", ErrStateHardlink, entry.Rel, st.Nlink)
	}
	if uint32(st.Uid) != uint32(os.Geteuid()) || st.Mode&0022 != 0 || st.Size < 0 || st.Size > 64<<20 {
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
	Schema    int             `json:"schema"`
	Rel       string          `json:"rel"`
	Boundary  string          `json:"boundary"`
	Before    policySnapshot  `json:"before"`
	After     *policySnapshot `json:"after,omitempty"`
	Unchanged *bool           `json:"unchanged,omitempty"`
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

// preflightFilesystemSpace checks available blocks and inodes on every distinct
// filesystem containing the supplied paths using Fstatfs. It fails closed when
// the required bytes or inodes are unavailable.
func preflightFilesystemSpace(paths []string, needBytes, needInodes uint64) error {
	seen := map[uint64]filesystemCapacity{}
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		cap, err := filesystemCapacityAt(p)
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
		if cap.AvailBytes < needBytes || cap.AvailInodes < needInodes {
			return fmt.Errorf("%w: filesystem dev=%d avail_bytes=%d need_bytes=%d avail_inodes=%d need_inodes=%d",
				ErrInsufficientSpace, cap.Dev, cap.AvailBytes, needBytes, cap.AvailInodes, needInodes)
		}
	}
	return nil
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
