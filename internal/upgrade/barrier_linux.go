//go:build linux

package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ProductionVaultDir is the fixed production vault location. On a fresh install
// where this directory does not exist, the startup barrier permits normal open.
const ProductionVaultDir = "/etc/daepulse/upgrade/vault"

// VaultPhaseProbe reports the outcome of the startup vault barrier probe.
//   - Allowed=true: normal startup (vault absent or phase.open() under lock).
//   - Allowed=false with Restricted=true: startup pre-Open restricted mode is
//     permitted for verified local loopback health/signed web assets ONLY
//     (phases verifying / rollback_verifying / armed with valid witness, valid
//     non-manual state, and no failed seal; or shared lock contention by a live
//     exclusive writer during verifying/rollback_verifying).
//   - Allowed=false and Restricted=false: caller still fails closed by serving
//     ONLY the minimal loopback health/static handler without state.Open, never
//     opening normal routes; Restricted flag signals failed/manual/corrupt state.
type VaultPhaseProbe struct {
	Exists        bool
	Allowed       bool
	Restricted    bool
	Phase         string
	Reason        string
	Job           string
	Fencing       bool
	ExpectedWeb   map[string]string
	ExpectedPanel string // expected sha256 of /proc/self/exe if verified
	ExpectedVer   string // expected version reported on /api/health
}

// ProbeVaultPhaseReadOnly performs lock-before-read strictly read-only inspection.
//   - Opens upgrade.lock via Openat(O_RDONLY|O_NOFOLLOW|O_CLOEXEC) (never O_CREAT)
//     and acquires LOCK_SH|LOCK_NB BEFORE reading state from disk.
//   - If shared lock is contended (an active exclusive vault writer holds flock),
//     re-verifies witness/seal/failed status and permits restricted loopback mode
//     ONLY for verifying / rollback_verifying / armed phases; failed_manual_required,
//     seal markers, pending vetoes or witness corruption never pass.
//   - Never writes, never acquires exclusive locks, never calls startup/persist.
func ProbeVaultPhaseReadOnly(vaultDir string) (VaultPhaseProbe, error) {
	return probeVaultPhaseReadOnlyOpts(vaultDir, true)
}

// InspectVaultDirReadOnly is for pinned dirfd callers (tests/tools). It also
// takes LOCK_SH|LOCK_NB before reading.
func InspectVaultDirReadOnly(dir *os.File) VaultPhaseProbe {
	return inspectVaultReadOnly(dir)
}

func probeVaultPhaseReadOnlyOpts(vaultDir string, checkParentPerms bool) (VaultPhaseProbe, error) {
	clean := filepath.Clean(vaultDir)
	if !filepath.IsAbs(clean) {
		return VaultPhaseProbe{Allowed: false, Reason: "vault path not absolute"}, ErrUnsafeFS
	}
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return VaultPhaseProbe{Allowed: false, Reason: "open root failed"}, err
	}
	defer syscall.Close(rootFD)
	curFD := rootFD
	owned := true
	defer func() {
		if owned {
			_ = syscall.Close(curFD)
		}
	}()
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	lastIdx := -1
	for i, p := range parts {
		if p != "" {
			lastIdx = i
		}
	}
	for idx, part := range parts {
		if part == "" {
			continue
		}
		next, oerr := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if oerr != nil {
			if errors.Is(oerr, syscall.ENOENT) {
				return VaultPhaseProbe{Exists: false, Allowed: true, Phase: "absent"}, nil
			}
			return VaultPhaseProbe{Allowed: false, Reason: "openat failed"}, oerr
		}
		_ = syscall.Close(curFD)
		curFD = next
		var st syscall.Stat_t
		if syscall.Fstat(curFD, &st) != nil {
			return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "fstat failed"}, ErrUnsafeFS
		}
		uid := uint32(st.Uid)
		if idx == lastIdx {
			if uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
				return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "vault dir mode/uid mismatch"}, ErrUnsafeFS
			}
		} else if (uid != 0 && uid != uint32(os.Geteuid())) || (st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0) {
			return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "untrusted ancestor dir"}, ErrUnsafeFS
		}
	}
	owned = false
	dir := os.NewFile(uintptr(curFD), vaultDir)
	defer dir.Close()
	return inspectVaultReadOnly(dir), nil
}

// inspectVaultReadOnly locks BEFORE reading disk.
func inspectVaultReadOnly(dir *os.File) VaultPhaseProbe {
	fail := func(phase, reason string) VaultPhaseProbe {
		return VaultPhaseProbe{Exists: true, Allowed: false, Phase: phase, Reason: reason}
	}
	var dst syscall.Stat_t
	if syscall.Fstat(int(dir.Fd()), &dst) != nil {
		return fail("", "vault fstat failed")
	}
	uid := uint32(os.Geteuid())
	if dst.Uid != uid || dst.Mode&0777 != 0700 {
		return fail("", "vault ownership/mode mismatch")
	}

	// 1. Open existing lock file read-only (never O_CREAT, never O_WRONLY).
	lfd, err := syscall.Openat(int(dir.Fd()), lockName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fail("", "lock open ro failed")
	}
	lf := os.NewFile(uintptr(lfd), lockName)
	defer lf.Close()
	var lst syscall.Stat_t
	if syscall.Fstat(lfd, &lst) != nil || lst.Mode&syscall.S_IFMT != syscall.S_IFREG || lst.Nlink != 1 || uint32(lst.Uid) != uid || lst.Mode&0777 != 0600 {
		return fail("", "lock file unsafe")
	}

	// 2. Acquire LOCK_SH|LOCK_NB BEFORE any state read. On EWOULDBLOCK (exclusive
	// writer active) we must NOT trust unlocked disk: re-check below with
	// non-locking read still gated by failed/seal/witness and strict phase set.
	lockErr := flockNb(int(lfd), syscall.LOCK_SH)
	locked := lockErr == nil
	if !locked {
		if !errors.Is(lockErr, syscall.EWOULDBLOCK) && !errors.Is(lockErr, syscall.EAGAIN) {
			return fail("", "flock LOCK_SH failed non-contention")
		}
	}
	if locked {
		defer func() { _ = syscall.Flock(lfd, syscall.LOCK_UN) }()
	}

	// 3. Now read disk inside lock (or contended state with strict fail-closed gates).
	b, sid, err := readAtROFull(dir, stateName, 0600, uid)
	if err != nil {
		return fail("", "state unreadable")
	}
	lb := make([]byte, lst.Size)
	if len(lb) == 0 || len(lb) > 4096 {
		return fail("", "lock witness size invalid")
	}
	n, rerr := lf.ReadAt(lb, 0)
	if rerr != nil && !errors.Is(rerr, io.EOF) || n != len(lb) {
		return fail("", "lock witness read short")
	}
	if !bytes.Equal(lb, witness(sid, b)) {
		return fail("", "commit witness mismatch")
	}
	// Check pending-<witness> veto (exact marker matching committed witness).
	if _, _, perr := readAtROFull(dir, "pending-"+string(lb), 0600, uid); perr == nil {
		return fail("", "pending witness veto present")
	}
	entries, rerr := dir.Readdirnames(0)
	if rerr != nil {
		return fail("", "readdir failed")
	}
	for _, name := range entries {
		if strings.HasPrefix(name, "pending-") {
			return fail("", "pending witness veto present")
		}
	}
	var s record
	if json.Unmarshal(b, &s) != nil {
		return fail("", "state json corrupt")
	}
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(b, canonical) || !s.valid() {
		return fail(string(s.Phase), "invalid state record")
	}
	sum := s.Checksum
	s.Checksum = ""
	body, _ := json.Marshal(s)
	if sum != digest(body) {
		return fail(string(s.Phase), "checksum mismatch")
	}
	if s.Nonce != "" {
		if _, _, ferr := readAtROFull(dir, "failed-"+s.Nonce, 0600, uid); ferr == nil {
			return fail(string(manual), "failed seal marker present")
		} else if !errors.Is(ferr, syscall.ENOENT) {
			return fail(string(manual), "failed seal probe error")
		}
	}
	if s.Phase == manual {
		return fail(string(manual), "phase failed_manual_required closed")
	}
	s.Phase = phase(s.Phase)
	out := VaultPhaseProbe{
		Exists: true, Phase: string(s.Phase), Job: s.Job,
	}
	if s.Phase.open() && locked {
		out.Allowed = true
		return out
	}
	// Non-open phases (verifying, rollback_verifying, armed, switching, etc.)
	// trigger startup pre-Open restricted handler. Only verified healthy
	// verifying/rollback_verifying/armed phases are marked Restricted (expected
	// restricted serving), others carry Restricted=false (still fail-closed
	// restricted HTTP, never normal startup).
	out.Restricted = s.Phase == verifying || s.Phase == restoring || s.Phase == armed
	if out.Restricted {
		p := s.Next
		if s.Phase == armed || s.Phase == restoring && s.Live != s.Stage {
			p = s.Old
		}
		out.ExpectedPanel = p.SHA
		out.ExpectedVer = p.Version
		if web, ok := verifiedVaultWeb(dir, p, uid); ok {
			out.ExpectedWeb = web
		}
	}
	if !locked && !out.Restricted {
		out.Reason = "phase not open under exclusive lock"
	} else if out.Restricted {
		out.Reason = "phase " + string(s.Phase) + " requires restricted verification serving"
	} else {
		out.Reason = "phase is not open"
	}
	return out
}

func statAtRO(dir *os.File, name string, perm uint32, uid uint32) (int, fileID, error) {
	var st syscall.Stat_t
	if err := vmFstatat(int(dir.Fd()), name, &st); err != nil {
		return 0, fileID{}, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || uint32(st.Uid) != uid || st.Mode&0777 != perm {
		return 0, fileID{}, ErrUnsafeFS
	}
	return 0, fileID{st.Dev, st.Ino}, nil
}

func readAtROFull(dir *os.File, name string, perm uint32, uid uint32) ([]byte, fileID, error) {
	fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fileID{}, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || uint32(st.Uid) != uid || st.Mode&0777 != perm || st.Size > 1<<20 {
		return nil, fileID{}, ErrUnsafeFS
	}
	b, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	if err != nil || int64(len(b)) != st.Size {
		return nil, fileID{}, ErrUnsafeFS
	}
	return b, fileID{st.Dev, st.Ino}, nil
}

func verifiedVaultWeb(dir *os.File, p proof, uid uint32) (map[string]string, bool) {
	data, _, err := readAtROFull(dir, "panel", 0555, uid)
	if err != nil || p.Raw == nil || p.Sig == nil {
		return nil, false
	}
	arch := "arm64"
	web, err := p.check(productionKeys(), data, "0.0.0", arch)
	if err != nil {
		return nil, false
	}
	return web, true
}
