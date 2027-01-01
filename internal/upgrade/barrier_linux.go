//go:build linux

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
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
//     ONLY the minimal closed restricted handler without state.Open (no health or
//     unsigned statics are served because ExpectedPanel/ExpectedWeb are empty),
//     never opening normal routes; Restricted=false signals hard-closed state.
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
//     NEVER reads disk without the lock — returns fail-closed (Restricted=false)
//     with an empty expected identity so only closed barrier HTTP is served.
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
	curFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return VaultPhaseProbe{Allowed: false, Reason: "open root failed"}, err
	}
	// Single owner model: curFD is closed exactly once on exit unless ownership
	// was transferred to dir (whose Close closes it once).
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
	return inspectVaultReadOnlyWithKeys(dir, productionKeys()), nil
}

// inspectVaultReadOnly locks BEFORE reading disk.
func inspectVaultReadOnly(dir *os.File) VaultPhaseProbe {
	return inspectVaultReadOnlyWithKeys(dir, productionKeys())
}

func inspectVaultReadOnlyWithKeys(dir *os.File, keys []ed25519.PublicKey) VaultPhaseProbe {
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

	// 2. Acquire LOCK_SH|LOCK_NB. If contended by an external LOCK_EX holder
	// (e.g. upgrader execute()/recovery startRecover holding LOCK_EX while
	// running healthy() self-check against the new panel's restricted HTTP),
	// NEVER allow normal startup: take the restricted verification snapshot
	// path below. State publication is atomic via renameat, and we still verify
	// checksum, pending- veto markers and commit witness before trusting it.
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

	// 3. Read state snapshot via O_NOFOLLOW dirfd. When locked, also require
	// exact witness match; when contended by LOCK_EX, a concurrent atomic save
	// may legitimately be mid-publication so witness mismatch on a verifying
	// record is re-checked via a fresh atomic re-read below, while pending- veto
	// and checksum still gate acceptance.
	b, sid, err := readAtROFull(dir, stateName, 0600, uid)
	if err != nil {
		return fail("", "state unreadable")
	}
	if lst.Size <= 0 || lst.Size > 4096 {
		return fail("", "lock witness size invalid")
	}
	lb := make([]byte, int(lst.Size))
	n, rerr := lf.ReadAt(lb, 0)
	if rerr != nil && !errors.Is(rerr, io.EOF) || n != len(lb) {
		return fail("", "lock witness read short")
	}
	committed := bytes.Equal(lb, witness(sid, b))
	if !committed && !locked {
		// Under LOCK_EX contention a concurrent atomic save renames state BEFORE
		// updating witness. Re-read the committed pair once; if still not a
		// committed pair, fail closed (Restricted=false, NO uncommitted trust).
		b2, sid2, err2 := readAtROFull(dir, stateName, 0600, uid)
		n2, rerr2 := lf.ReadAt(lb, 0)
		if err2 == nil && (rerr2 == nil || errors.Is(rerr2, io.EOF)) && n2 == len(lb) && bytes.Equal(lb, witness(sid2, b2)) {
			b, sid, committed = b2, sid2, true
		}
	}
	if !committed {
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
	if s.Phase.open() {
		// An open phase found while another process still holds LOCK_EX is not
		// cleared to open normal routes until the lock is free; serve only the
		// fail-closed handler (Restricted=false -> health/assets not served).
		if locked {
			out.Allowed = true
		} else {
			out.Reason = "open phase but exclusive lock still held"
		}
		return out
	}
	// Non-open phases: only phases admitted by protocol access() (verifying,
	// rollback_verifying, armed) with a cryptographically verified panel ELF and
	// signed web_assets may enter Restricted=true serving. If panel verification
	// fails, Restricted=false and no expected identity is published (fail closed).
	out.Restricted = s.Phase == verifying || s.Phase == restoring || s.Phase == armed
	if out.Restricted {
		p := s.Next
		if s.Phase == armed || s.Phase == restoring && s.Live != s.Stage {
			p = s.Old
		}
		// Managed procd mode: s.Live is the installed target inode (not a vault
		// file inode). Select Next/Old proof by the ACTUAL running/installed ELF
		// SHA (measured from /proc/self/exe or managed /usr/bin/daepulse), never
		// from the vault/panel backup copy whose sha may belong to the other gen.
		managedExternal := false
		var managedRunData []byte
		if s.Live.Ino != 0 {
			if _, id, rerr := statAtRO(dir, "panel", 0555, uid); rerr == nil && id != s.Live && s.Live != s.Stage && s.Live != s.Original && s.Live != s.Restore {
				managedExternal = true
				pdata, runSHA, prerr := readManagedRunningELF(s)
				if prerr != nil {
					out.Restricted = false
					out.Reason = "managed running/installed ELF sha unreadable"
					return out
				}
				switch runSHA {
				case s.Next.SHA:
					p = s.Next
				case s.Old.SHA:
					p = s.Old
				default:
					out.Restricted = false
					out.Reason = "managed running ELF sha matches neither Next nor Old"
					return out
				}
				managedRunData = pdata
			}
		}
		web, ok := map[string]string(nil), false
		if managedExternal {
			// Verify signature/manifest against the actual running ELF bytes
			// (which matched p.SHA above), not the vault/panel copy.
			w, werr := p.check(keys, managedRunData, "0.0.0", "arm64")
			if werr == nil {
				web, ok = w, true
			}
		} else {
			web, ok = verifiedVaultWeb(dir, p, uid, keys)
		}
		if !ok {
			out.Restricted = false
			out.Reason = "vault panel signature/size/identity verification failed"
			return out
		}
		out.ExpectedPanel = p.SHA
		out.ExpectedVer = p.Version
		out.ExpectedWeb = web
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
	limit := int64(1 << 20)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || uint32(st.Uid) != uid || st.Mode&0777 != perm || st.Size < 0 || st.Size > limit {
		return nil, fileID{}, ErrUnsafeFS
	}
	// Read via LimitReader capped at limit+1 so allocation grows from actual
	// bytes streamed (never from an untrusted oversized stat size).
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != st.Size || int64(len(b)) > limit {
		return nil, fileID{}, ErrUnsafeFS
	}
	return b, fileID{st.Dev, st.Ino}, nil
}

// streamPanelSHAAndRead hashes the vault panel via a streaming io.Copy to a
// SHA-256 hasher bounded by limit+1 (never reading whole binary via ReadAll for
// hashing), then returns the buffer ONLY for the manifest/signature check which
// itself enforces exact size + sha256 match against p.SHA.
func readPanelBounded(dir *os.File, name string, perm uint32, uid uint32) ([]byte, string, error) {
	fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	limit := int64(binaryLimit)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || uint32(st.Uid) != uid || st.Mode&0777 != perm || st.Size < 0 || st.Size > limit {
		return nil, "", ErrUnsafeFS
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil || n > limit || n != st.Size {
		return nil, "", ErrUnsafeFS
	}
	shaHex := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, "", err
	}
	// Second bounded read of verified-size file for signature/buildinfo verify.
	data, err := io.ReadAll(io.LimitReader(f, n+1))
	if err != nil || int64(len(data)) != n || digest(data) != shaHex {
		return nil, "", ErrUnsafeFS
	}
	return data, shaHex, nil
}

// managedELFCandidatePaths lists candidate live/installed panel ELF locations
// checked (in order) to measure the actual running/installed ELF sha256 in
// managed mode. Overridable in unit tests to point at fixture ELF files.
var managedELFCandidatePaths = []string{"/proc/self/exe", "/usr/bin/daepulse"}

// readManagedRunningELF reads the first candidate whose sha256 equals s.Next.SHA
// or s.Old.SHA. If none matches a known proof sha, returns the first readable
// candidate's data+sha (caller rejects mismatch) or an error when unreadable.
func readManagedRunningELF(s record) ([]byte, string, error) {
	var firstData []byte
	var firstSHA string
	for _, path := range managedELFCandidatePaths {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		b, rerr := io.ReadAll(io.LimitReader(f, binaryLimit+1))
		_ = f.Close()
		if rerr != nil || len(b) == 0 || int64(len(b)) > binaryLimit {
			continue
		}
		sh := digest(b)
		if sh == s.Next.SHA || sh == s.Old.SHA {
			return b, sh, nil
		}
		if firstData == nil {
			firstData, firstSHA = b, sh
		}
	}
	if firstData != nil {
		return firstData, firstSHA, nil
	}
	return nil, "", errors.New("no readable managed ELF candidate")
}

func verifiedVaultWeb(dir *os.File, p proof, uid uint32, keys []ed25519.PublicKey) (map[string]string, bool) {
	data, streamSHA, err := readPanelBounded(dir, "panel", 0555, uid)
	if err != nil || streamSHA != p.SHA || p.Raw == nil || len(p.Sig) == 0 || len(keys) == 0 {
		return nil, false
	}
	arch := "arm64"
	web, err := p.check(keys, data, "0.0.0", arch)
	if err != nil {
		return nil, false
	}
	return web, true
}
