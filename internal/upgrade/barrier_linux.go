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

// VaultPhaseProbe reports the outcome of a strictly read-only startup barrier
// probe. It never creates files, never acquires exclusive write locks, never
// persists, and never invokes startup/fail/process spawn logic.
type VaultPhaseProbe struct {
	Exists  bool
	Allowed bool
	Phase   string
	Reason  string
	Job     string
	Fencing bool
}

// ProbeVaultPhaseReadOnly performs a strict read-only inspection of vaultDir
// (e.g. /overlay/daepulse-vm/vault or a configured production vault path).
//   - Vault directory absent (ENOENT): fresh install -> Allowed=true.
//   - Vault present: opens directory O_RDONLY|O_DIRECTORY|O_NOFOLLOW, verifies
//     root uid and exact mode 0700, reads upgrade-state.json via O_RDONLY|O_NOFOLLOW
//     and verifies the lock-file commit witness, checksum, canonical JSON and
//     s.valid(), checks absence of pending-<witness> markers and failed-<nonce>
//     seal, and probes lock occupancy with a non-blocking SHARED flock on the
//     existing lock file (never O_CREAT).
//   - Any error, torn state, unexpected permission, or non-open phase returns
//     Allowed=false (fail-closed).
func ProbeVaultPhaseReadOnly(vaultDir string) (VaultPhaseProbe, error) {
	// Walk component-by-component with O_RDONLY|O_DIRECTORY|O_NOFOLLOW to open vaultDir.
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
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for idx, part := range parts {
		if part == "" {
			continue
		}
		next, oerr := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if curFD != rootFD {
			syscall.Close(curFD)
		}
		if oerr != nil {
			if errors.Is(oerr, syscall.ENOENT) && idx >= len(parts)-2 {
				return VaultPhaseProbe{Exists: false, Allowed: true, Phase: "absent"}, nil
			}
			return VaultPhaseProbe{Allowed: false, Reason: "openat failed"}, oerr
		}
		curFD = next
		var st syscall.Stat_t
		if syscall.Fstat(curFD, &st) != nil {
			syscall.Close(curFD)
			return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "fstat failed"}, ErrUnsafeFS
		}
		uid := uint32(st.Uid)
		if idx == len(parts)-1 {
			if uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
				syscall.Close(curFD)
				return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "vault dir mode/uid mismatch"}, ErrUnsafeFS
			}
		} else if (uid != 0 && uid != uint32(os.Geteuid())) || (st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0) {
			syscall.Close(curFD)
			return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "untrusted ancestor dir"}, ErrUnsafeFS
		}
	}
	dir := os.NewFile(uintptr(curFD), vaultDir)
	defer dir.Close()
	out := inspectVaultReadOnly(dir)
	return out, nil
}

func parentDir(p string) string { return filepath.Dir(p) }

func baseName(p string) string { return filepath.Base(filepath.Clean(p)) }

// InspectVaultDirReadOnly runs the pure read-only check on an already-pinned dir
// (separated from path walking so unit tests can pass a TempDir file handle).
func InspectVaultDirReadOnly(dir *os.File) VaultPhaseProbe { return inspectVaultReadOnly(dir) }

func inspectVaultReadOnly(dir *os.File) VaultPhaseProbe {
	var dst syscall.Stat_t
	if syscall.Fstat(int(dir.Fd()), &dst) != nil {
		return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "vault fstat failed"}
	}
	// In production vault must be root-owned 0700. When running unit tests as
	// non-root on temp dirs (euid != 0), allow current euid only when not root,
	// matching vaultDirPerm defaults but never loosening production root checks.
	uid := uint32(os.Geteuid())
	if dst.Uid != uid || dst.Mode&0777 != 0700 {
		return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "vault ownership/mode mismatch"}
	}
	b, _, err := readAtROFull(dir, stateName, 0600, dst.Uid)
	if err != nil {
		return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "state unreadable"}
	}
	lb, lid, lerr := readAtROFull(dir, lockName, 0600, dst.Uid)
	if lerr != nil {
		return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "lock unreadable"}
	}
	_, sid, _ := statAtRO(dir, stateName, 0600, dst.Uid)
	if !bytes.Equal(lb, witness(sid, b)) {
		return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "commit witness mismatch"}
	}
	_ = lid
	// Check pending-* veto markers: directory scan for any pending- prefix fails closed.
	entries, rerr := dir.Readdirnames(0)
	if rerr != nil {
		return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "readdir failed"}
	}
	for _, n := range entries {
		if len(n) > 8 && n[:8] == "pending-" {
			return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "pending witness veto present"}
		}
	}
	var s record
	if json.Unmarshal(b, &s) != nil {
		return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "state json corrupt"}
	}
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(b, canonical) || !s.valid() {
		return VaultPhaseProbe{Exists: true, Allowed: false, Phase: string(s.Phase), Reason: "invalid state record"}
	}
	sum := s.Checksum
	s.Checksum = ""
	body, _ := json.Marshal(s)
	if sum != digest(body) {
		return VaultPhaseProbe{Exists: true, Allowed: false, Phase: string(s.Phase), Reason: "checksum mismatch"}
	}
	if s.Job != "" {
		if _, _, e := readAtROFull(dir, "failed-"+s.Nonce, 0600, dst.Uid); e == nil {
			return VaultPhaseProbe{Exists: true, Allowed: false, Phase: "failed_manual_required", Reason: "sealed failed marker present"}
		}
	}
	// Non-blocking SHARED lock probe on the existing lock file: never O_CREAT,
	// never exclusive write lock. If an exclusive writer holds flock, refuse.
	lfd, err := syscall.Openat(int(dir.Fd()), lockName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return VaultPhaseProbe{Exists: true, Allowed: false, Reason: "lock open ro failed"}
	}
	defer syscall.Close(lfd)
	if err := syscall.Flock(lfd, syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return VaultPhaseProbe{Exists: true, Allowed: false, Phase: string(s.Phase), Reason: "vault locked by active writer"}
	}
	defer syscall.Flock(lfd, syscall.LOCK_UN)
	s.Phase = phase(s.Phase)
	if !s.Phase.open() {
		return VaultPhaseProbe{Exists: true, Allowed: false, Phase: string(s.Phase), Job: s.Job, Reason: "phase is not open"}
	}
	return VaultPhaseProbe{Exists: true, Allowed: true, Phase: string(s.Phase), Job: s.Job}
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
	var buf bytes.Buffer
	chunk := make([]byte, 4096)
	for {
		n, rerr := f.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
			if int64(buf.Len()) > st.Size {
				return nil, fileID{}, ErrUnsafeFS
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, fileID{}, rerr
		}
	}
	if int64(buf.Len()) != st.Size {
		return nil, fileID{}, ErrUnsafeFS
	}
	return buf.Bytes(), fileID{st.Dev, st.Ino}, nil
}
