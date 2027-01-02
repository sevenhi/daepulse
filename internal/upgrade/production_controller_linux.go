//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ProductionPaths bundles the live root paths used by the production upgrader
// controller. Production returns fixed constants; tests may redirect all paths
// into t.TempDir() so unit tests never touch real /etc/daepulse or /usr.
type ProductionPaths struct {
	VaultDir   string
	Enablement string
	PanelBin   string
	Upgrader   string
	InitScript string
	// MaterialDir is the operator-staged signed material directory for the
	// current release (13 release assets + receipt.json). FloorMaterialDir is
	// the independently preserved signed 0.4.0 release material used to land
	// the rollback floor. Empty values default relative to VaultDir for test
	// roots and to /etc/daepulse/upgrade/{material,material-0.4.0} in production.
	MaterialDir      string
	FloorMaterialDir string
}

func DefaultProductionPaths() ProductionPaths {
	return ProductionPaths{
		VaultDir:         ProductionVaultDir,
		Enablement:       ProductionEnablementPath,
		PanelBin:         "/usr/bin/daepulse",
		Upgrader:         EnablementTargetUpgraderPath,
		InitScript:       EnablementTargetInitPath,
		MaterialDir:      "/etc/daepulse/upgrade/material",
		FloorMaterialDir: "/etc/daepulse/upgrade/material-0.4.0",
	}
}

const (
	defaultMaterialDir      = "/etc/daepulse/upgrade/material"
	defaultFloorMaterialDir = "/etc/daepulse/upgrade/material-0.4.0"
)

func (p ProductionPaths) materialDir() string {
	if p.MaterialDir != "" {
		return p.MaterialDir
	}
	if p.VaultDir != "" && p.VaultDir != ProductionVaultDir {
		return filepath.Join(filepath.Dir(p.VaultDir), "material")
	}
	return defaultMaterialDir
}

func (p ProductionPaths) panelBinPath() string {
	if p.PanelBin != "" {
		return p.PanelBin
	}
	return "/usr/bin/daepulse"
}

func (p ProductionPaths) floorMaterialDir() string {
	if p.FloorMaterialDir != "" {
		return p.FloorMaterialDir
	}
	if p.VaultDir != "" && p.VaultDir != ProductionVaultDir {
		return filepath.Join(filepath.Dir(p.VaultDir), "material-0.4.0")
	}
	return defaultFloorMaterialDir
}

// ErrInFlightMismatch indicates a --job/--nonce pair that does NOT match the
// current armed/in-flight job on disk (never treated as fresh admission).
var ErrInFlightMismatch = errors.New("job/nonce does not match an armed or in-flight task on disk")

// ProdStatus is the coarse state reported by the production controller.
type ProdStatus struct {
	Phase     string
	Job       string
	Nonce     string
	From      string
	To        string
	Attempts  int
	VaultOpen bool
}

// ProdMachineController wraps the real upgrade state machine (vault + machine)
// for non-harness production execution. New business admission is never
// permitted without the caller's enablement gate passing first. Recovery
// methods never consult enablement and strictly bind job/nonce identity.
type ProdMachineController struct {
	paths ProductionPaths
	mu    sync.Mutex
}

func NewProdMachineController(paths ProductionPaths) *ProdMachineController {
	return &ProdMachineController{paths: paths}
}

// verifyVaultDirChain walks from "/" with O_DIRECTORY|O_NOFOLLOW dirfds,
// requiring every ancestor directory to be uid 0 (or current test euid for
// non-root test roots) and NOT group/world writable (sticky /tmp allowed for
// ancestors), and the leaf vault directory to be exact mode&07777==0700 owned
// by euid. Returns a pinned *os.File to the verified vault directory.
func verifyVaultDirChain(vaultDir string) (*os.File, error) {
	clean := filepath.Clean(vaultDir)
	if !filepath.IsAbs(clean) || clean == "/" || clean != vaultDir {
		return nil, denied
	}
	euid := uint32(os.Geteuid())
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	cur := os.NewFile(uintptr(rootFD), "/")
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		nextFD, oerr := syscall.Openat(int(cur.Fd()), part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = cur.Close()
		if oerr != nil {
			return nil, oerr
		}
		cur = os.NewFile(uintptr(nextFD), clean)
		var st syscall.Stat_t
		if syscall.Fstat(nextFD, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			_ = cur.Close()
			return nil, denied
		}
		isLeaf := i == len(parts)-1
		if isLeaf {
			if uint32(st.Uid) != euid || st.Mode&07777 != 0700 {
				_ = cur.Close()
				return nil, fmt.Errorf("vault dir mode/uid unsafe (mode=%o uid=%d): %w", st.Mode&07777, st.Uid, denied)
			}
		} else {
			// Ancestors: root-owned (or test euid), never group/world writable
			// unless sticky bit set (e.g. /tmp).
			if (uint32(st.Uid) != 0 && uint32(st.Uid) != euid) ||
				(st.Mode&0022 != 0 && st.Mode&syscall.S_ISVTX == 0) ||
				(st.Mode&0700 != 0700) {
				_ = cur.Close()
				return nil, fmt.Errorf("untrusted ancestor dir %s (uid=%d mode=%o): %w", part, st.Uid, st.Mode, denied)
			}
		}
	}
	return cur, nil
}

// openPinnedVaultFile opens name inside a pinned vault dirfd with O_NONBLOCK and
// validates regular file, nlink==1, uid, exact mode and dev+ino against fstatat.
func openPinnedVaultFile(dir *os.File, name string, flags int, mode uint32) (*os.File, fileID, error) {
	fullFlags := flags | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	fd, err := syscall.Openat(int(dir.Fd()), name, fullFlags, mode)
	if err != nil {
		return nil, fileID{}, err
	}
	f := os.NewFile(uintptr(fd), name)
	var fst, lst syscall.Stat_t
	if syscall.Fstat(fd, &fst) != nil || fstatatNoFollow(int(dir.Fd()), name, &lst) != nil {
		_ = f.Close()
		return nil, fileID{}, denied
	}
	dfst, _ := fstatFD(int(dir.Fd()))
	if fst.Mode&syscall.S_IFMT != syscall.S_IFREG || fst.Nlink != 1 ||
		fst.Mode&07777 != mode || fst.Uid != dfst.Uid ||
		fst.Dev != lst.Dev || fst.Ino != lst.Ino {
		_ = f.Close()
		return nil, fileID{}, denied
	}
	return f, fileID{fst.Dev, fst.Ino}, nil
}

// openVaultLocked opens the verified vault dir, pins upgrade.lock via O_NONBLOCK
// read-write open (never O_CREAT for recovery/snapshot), acquires LOCK_EX or
// LOCK_SH non-blocking and keeps it HELD until the returned release func runs.
func (c *ProdMachineController) openVaultLocked(how int) (*vault, *os.File, error) {
	dir, err := verifyVaultDirChain(c.paths.VaultDir)
	if err != nil {
		return nil, nil, err
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(dir.Fd()), &st) != nil {
		_ = dir.Close()
		return nil, nil, denied
	}
	lf, lockID, err := openPinnedVaultFile(dir, lockName, syscall.O_RDWR, 0600)
	if err != nil {
		_ = dir.Close()
		return nil, nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), how|syscall.LOCK_NB); err != nil {
		_ = lf.Close()
		_ = dir.Close()
		return nil, nil, busy
	}
	// Re-verify lock inode identity while holding flock.
	var lst syscall.Stat_t
	if syscall.Fstat(int(lf.Fd()), &lst) != nil || (fileID{lst.Dev, lst.Ino}) != lockID {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		_ = lf.Close()
		_ = dir.Close()
		return nil, nil, denied
	}
	v := &vault{dir: dir, pin: lf, dev: uint64(st.Dev), lockID: lockID}
	return v, lf, nil
}

// loadLocked reads state under an already-held vault lock, never without lock.
func (c *ProdMachineController) loadLocked(v *vault) (record, error) {
	return v.load()
}

// SnapshotRO reads current phase/job without creating vault, files or locks.
func (c *ProdMachineController) SnapshotRO() (ProdStatus, error) {
	if _, err := os.Lstat(c.paths.VaultDir); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			// Missing vault is NOT a proven clean idle vault (fail-closed).
			return ProdStatus{Phase: "unknown", VaultOpen: false}, fmt.Errorf("vault dir missing: %w", syscall.ENOENT)
		}
		return ProdStatus{Phase: "unknown", VaultOpen: false}, fmt.Errorf("vault dir lstat failed: %w", err)
	}
	v, lf, err := c.openVaultLocked(syscall.LOCK_SH)
	if err != nil {
		return ProdStatus{Phase: "unknown", VaultOpen: true}, err
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		v.close()
	}()
	s, err := c.loadLocked(v)
	if err != nil {
		return ProdStatus{Phase: "unknown", VaultOpen: true}, err
	}
	st := ProdStatus{Phase: string(s.Phase), Job: s.Job, Nonce: s.Nonce, From: s.Old.Version, To: s.Next.Version, Attempts: s.Attempts, VaultOpen: true}
	// Fail-closed recovery contract: a surviving failed-<nonce> seal (e.g.
	// power loss after saving idle BEFORE unlinking the seal) keeps the manual
	// lock closed even if Phase on disk is already idle (barrier_linux.go:225).
	if s.Nonce != "" {
		sealedNow, serr := c.sealStatus(v, s.Nonce)
		if serr != nil {
			return ProdStatus{Phase: "unknown", VaultOpen: true}, serr
		}
		if sealedNow {
			st.Phase = string(manual)
		}
	}
	return st, nil
}

// sealStatus probes failed-<nonce> strictly: ENOENT -> (false, nil); any
// other open/stat/read error, non-regular/unsafe metadata, or corrupted seal
// content (not exact string(manual)) returns a non-nil error (never swallowed
// as "no seal").
func (c *ProdMachineController) sealStatus(v *vault, nonce string) (bool, error) {
	if nonce == "" {
		return false, nil
	}
	name := "failed-" + nonce
	b, _, err := v.read(name, 0600)
	if errors.Is(err, syscall.ENOENT) {
		// Also guard against an entry existing but replaced between opens:
		// fstatat check for non-ENOENT failures is handled inside v.open.
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed seal %s read error (fail-closed): %w", name, err)
	}
	if string(b) != string(manual) {
		return false, fmt.Errorf("failed seal %s content corrupt: %w", name, denied)
	}
	return true, nil
}

func phaseIsActiveInFlight(p phase) bool {
	switch p {
	case preparing, prepared, armed, switching, verifying, rolling, restoring, boot:
		return true
	}
	return false
}

// HasInFlightMatching checks (under ONE LOCK_SH held from load through decision)
// whether disk holds an active armed/in-flight job matching wantJob/wantNonce.
// On active in-flight phase, a wrong --job OR wrong --nonce BOTH return
// ErrInFlightMismatch. Only absence of an active in-flight phase returns (false, nil).
func (c *ProdMachineController) HasInFlightMatching(_ string, wantJob, wantNonce string) (bool, ProdStatus, error) {
	if _, err := os.Lstat(c.paths.VaultDir); errors.Is(err, syscall.ENOENT) {
		return false, ProdStatus{Phase: string(idle)}, nil
	}
	v, lf, err := c.openVaultLocked(syscall.LOCK_SH)
	if err != nil {
		return false, ProdStatus{Phase: "unknown"}, err
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		v.close()
	}()
	s, err := c.loadLocked(v)
	if err != nil {
		return false, ProdStatus{Phase: "unknown", VaultOpen: true}, err
	}
	st := ProdStatus{Phase: string(s.Phase), Job: s.Job, Nonce: s.Nonce, From: s.Old.Version, To: s.Next.Version, Attempts: s.Attempts, VaultOpen: true}
	if sealed, serr := c.sealStatus(v, s.Nonce); serr != nil {
		return false, st, serr
	} else if sealed {
		return false, st, nil
	}
	if !phaseIsActiveInFlight(s.Phase) {
		return false, st, nil
	}
	if (wantJob != "" && st.Job != wantJob) || (wantNonce != "" && st.Nonce != wantNonce) {
		return false, st, ErrInFlightMismatch
	}
	return true, st, nil
}

// HasInFlightJob wrapper: same strict semantics (wrong job/nonce -> ErrInFlightMismatch).
func (c *ProdMachineController) HasInFlightJob(job, nonce string) (bool, ProdStatus, error) {
	return c.HasInFlightMatching("", job, nonce)
}

// openRWVaultExisting opens an existing vault WITHOUT creating files/dirs.
func (c *ProdMachineController) openRWVaultExisting() (*vault, error) {
	dir, err := verifyVaultDirChain(c.paths.VaultDir)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(dir.Fd()), &st) != nil {
		_ = dir.Close()
		return nil, denied
	}
	pin, lockID, err := openPinnedVaultFile(dir, lockName, syscall.O_RDWR, 0600)
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	return &vault{dir: dir, pin: pin, dev: uint64(st.Dev), lockID: lockID}, nil
}

func (c *ProdMachineController) newMachine(v *vault, env environment) *machine {
	m := &machine{
		v:            v,
		keys:         prodReleaseKeys(),
		recoveryKeys: prodRecoveryAnchorKeys(),
		arch:         runtime.GOARCH,
		env:          env,
	}
	// dispatch is never invoked by recover(); bare fresh worker spawn from
	// recovery is refused so recovery cannot start an un-admitted business job.
	m.dispatch = func(loc locator, a ack) error {
		return errors.New("dispatch refused: fresh business admission required")
	}
	return m
}

// prodRecoverStepHook is a test-only hook invoked at the top of each recovery
// loop iteration before stepRecoverOnce (nil in production).
var prodRecoverStepHook func(iter int)

// RecoverInFlight drives an existing armed/in-flight job matching (job, nonce)
// through machine.recover under per-transition vault locks. With no in-flight
// job on disk and no explicit --job/--nonce, returns (false, st, nil) ("nothing
// to recover") without creating any vault/files. If the caller explicitly
// specified a job/nonce that mismatches disk (or matches an open/manual phase),
// returns ErrInFlightMismatch (fail closed, never recover a different job).
func (c *ProdMachineController) RecoverInFlight(ctx context.Context, job, nonce string, timeout time.Duration) (bool, ProdStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Phase-1 decision under LOCK_SH held from read to lock release.
	ok, st, err := c.HasInFlightMatching("", job, nonce)
	if err != nil {
		return false, st, err
	}
	if !ok {
		// No active in-flight job on disk: return (false, st, nil) ("nothing to
		// recover") for boot-recover; RunJob separately refuses with ErrInFlightMismatch.
		// Exception: if disk HAS an active in-flight job but our explicit identity
		// mismatched it, HasInFlightMatching already returned ErrInFlightMismatch
		// above and never reaches here.
		return false, st, nil
	}
	// Pin BOTH job and nonce from this initial snapshot (including argument-less
	// boot-recover where nonce was ""). Every recovery step re-verifies BOTH under
	// the same held LOCK_EX so a generation change between steps returns
	// ErrInFlightMismatch instead of recovering a newer generation's job.
	targetJob := st.Job
	targetNonce := st.Nonce

	m := c.newMachine(nil, newProdRecoverEnv(c.paths))

	if timeout <= 0 || timeout > 120*time.Second {
		timeout = 75 * time.Second
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	// Stable self-executor identity across retries: m.recover recognizes
	// s.Phase == boot && s.Worker == x as resume; changing UUID would make
	// subsequent iterations treat our own live process as an external worker
	// and return busy forever.
	x := prodSelfExecutor()
	for iter := 0; ; iter++ {
		if prodRecoverStepHook != nil {
			prodRecoverStepHook(iter)
		}
		doneNow, curPhase, cerr := c.stepRecoverOnce(m, targetJob, targetNonce, x, &lastErr)
		if cerr != nil {
			return true, st, cerr
		}
		if doneNow {
			cst := ProdStatus{Phase: curPhase, Job: targetJob, VaultOpen: true}
			if curPhase == string(manual) {
				return true, cst, errors.New("recovery transitioned to failed_manual_required")
			}
			return true, cst, nil
		}
		if time.Now().After(deadline) {
			return true, st, fmt.Errorf("in-flight recovery timeout (last=%v): %w", lastErr, lastErr)
		}
		select {
		case <-ctx.Done():
			return true, st, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// stepRecoverOnce holds ONE continuous LOCK_EX on the vault from the moment
// disk state is read through identity verification AND the entire
// recoverUnderLock state transition + seal/persist writes (m.recoverUnderLock
// does NOT re-flock). Any job/nonce mismatch — even if the job changed between
// an earlier snapshot and lock acquisition — returns ErrInFlightMismatch
// without touching state.
func (c *ProdMachineController) stepRecoverOnce(m *machine, job, nonce string, x executor, lastErr *error) (done bool, phaseStr string, err error) {
	v, lf, lerr := c.openVaultLocked(syscall.LOCK_EX)
	if lerr != nil {
		// Fail closed: vault lock file missing (ENOENT), deleted/replaced
		// (nlink==0 or inode mismatch), non-regular or unreadable -> error, never
		// "nothing to recover / success".
		*lastErr = lerr
		return true, "unknown", fmt.Errorf("vault lock acquire/open failed (fail-closed): %w", lerr)
	}
	unlocked := false
	defer func() {
		if !unlocked {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		}
		v.close()
	}()
	m.v = v
	s, loadErr := v.load()
	if loadErr != nil {
		// load() folds seal to manual; if raw read failed we must not proceed.
		*lastErr = loadErr
		return false, "", loadErr
	}
	// Seal presence check is fail-closed for IO/permission/corrupt errors.
	if sealed, serr := c.sealStatus(v, s.Nonce); serr != nil {
		return true, "", serr
	} else if sealed && s.Phase != manual {
		s.Phase = manual
	}
	if (job != "" && s.Job != job) || (nonce != "" && s.Nonce != nonce) {
		return true, "", ErrInFlightMismatch
	}
	if s.Phase == manual {
		return true, string(manual), nil
	}
	if s.Phase.open() {
		return true, string(s.Phase), nil
	}
	// Re-verify generation identity on the exact loaded record under THIS lock
	// right before running recovery (job AND pinned nonce must both match).
	if (job != "" && s.Job != job) || (nonce != "" && s.Nonce != nonce) {
		return true, "", ErrInFlightMismatch
	}
	// Full recovery transition under THIS SAME held LOCK_EX.
	rerr := m.recoverUnderLock(s.Job, x)
	*lastErr = rerr
	// After recoverUnderLock completes, check phase and generation under the SAME lock.
	s2, lerr2 := v.load()
	if lerr2 != nil {
		return true, "", lerr2
	}
	if (job != "" && s2.Job != job) || (nonce != "" && s2.Nonce != nonce) {
		return true, "", ErrInFlightMismatch
	}
	if s2.Phase.open() || s2.Phase == manual {
		// If verifyLive persisted an open terminal phase and scheduled a
		// procd restart handoff, release vault LOCK_EX FIRST so the restarted
		// panel's startup barrier can acquire LOCK_SH and open normal routes.
		if _, pend := m.runPendingManagedHandoffPeek(); pend {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			unlocked = true
			if _, herr := m.runPendingManagedHandoff(); herr != nil {
				return true, string(s2.Phase), herr
			}
		}
		return true, string(s2.Phase), rerrIfFatal(rerr)
	}
	return false, "", nil
}

func rerrIfFatal(err error) error {
	// busy/deferred are expected transient retries, not terminal errors.
	if errors.Is(err, busy) || errors.Is(err, deferred) || errors.Is(err, vaultLockBusy) {
		return nil
	}
	return err
}

// RunJob strictly binds (job, nonce): requires an existing active in-flight job
// on disk with EXACTLY matching Job and Nonce. For a prepared production job it
// acts as the S95/procd worker: writes the pre-ACK handoff (lock-free by
// machine contract while the parent holds the lock), waits for the parent's
// armed transition, then drives execute. If the worker respawns after ACK it
// falls back to strict recovery using the same job/nonce identity.
func (c *ProdMachineController) RunJob(ctx context.Context, job, nonce string, timeout time.Duration) (bool, ProdStatus, error) {
	ok, st, err := c.HasInFlightMatching("", job, nonce)
	if err != nil {
		return false, st, err
	}
	if !ok {
		return false, st, ErrInFlightMismatch
	}
	if job == "" && nonce == "" {
		// Legacy boot/worker recovery without identity: recover matched in-flight job.
		return c.RecoverInFlight(ctx, st.Job, st.Nonce, timeout)
	}
	// Worker invocation must supply the full exact identity; a partial/mismatched
	// identity is never treated as a fresh or recoverable job.
	if job != st.Job || nonce != st.Nonce {
		return false, st, ErrInFlightMismatch
	}
	if !identifier.MatchString(job) || !identifier.MatchString(nonce) {
		return false, st, ErrInFlightMismatch
	}
	if timeout <= 0 || timeout > 120*time.Second {
		timeout = 60 * time.Second
	}
	deadline := time.Now().Add(timeout)
	env := newProdRecoverEnv(c.paths)
	m := c.newMachine(nil, env)
	self := prodSelfExecutorFor(job, nonce)
	a := ack{job, nonce, self}
	acked := false
	for {
		if ctx != nil && ctx.Err() != nil {
			return true, st, ctx.Err()
		}
		if time.Now().After(deadline) {
			return true, st, fmt.Errorf("RunJob timeout for %s", job)
		}
		v, oerr := c.openRWVaultExisting()
		if oerr != nil {
			return true, st, oerr
		}
		cur, lerr := v.load()
		v.close()
		if lerr != nil {
			return true, st, lerr
		}
		if cur.Job != job || cur.Nonce != nonce {
			return true, st, ErrInFlightMismatch
		}
		switch cur.Phase {
		case prepared:
			if !acked {
				v2, oerr := c.openRWVaultExisting()
				if oerr != nil {
					return true, st, oerr
				}
				m.v = v2
				_, aerr := m.acknowledge(a)
				v2.close()
				if aerr == nil {
					acked = true
				} else if errors.Is(aerr, denied) {
					// If the ACK already exists from this same worker identity
					// (procd respawn during handshake), continue waiting for armed.
					if !c.ackMatches(job, nonce, self) {
						return true, st, fmt.Errorf("worker acknowledge denied: %w", aerr)
					}
					acked = true
				} else {
					return true, st, aerr
				}
			}
		case armed:
			if cur.Worker != self {
				// Respawned worker process changed PID; recover under strict identity.
				return c.RecoverInFlight(ctx, job, nonce, time.Until(deadline))
			}
			v2, oerr := c.openRWVaultExisting()
			if oerr != nil {
				return true, st, oerr
			}
			m.v = v2
			eerr := m.execute(a)
			v2.close()
			if eerr == nil {
				nst, _ := c.SnapshotRO()
				return true, nst, nil
			}
			if errors.Is(eerr, busy) || errors.Is(eerr, vaultLockBusy) {
				// Parent still holds the lock while flushing 202/grace; retry.
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if errors.Is(eerr, denied) {
				// State may have advanced (terminal) or worker identity changed.
				nowSt, serr := c.SnapshotRO()
				if serr == nil && nowSt.Job == job && nowSt.Nonce == nonce {
					if nowSt.Phase == string(armed) {
						return c.RecoverInFlight(ctx, job, nonce, time.Until(deadline))
					}
					if !phaseIsActiveInFlight(phase(nowSt.Phase)) || nowSt.Phase == string(manual) {
						return true, nowSt, nil
					}
				}
			}
			return true, st, eerr
		case switching, verifying, rolling, restoring, boot:
			return c.RecoverInFlight(ctx, job, nonce, time.Until(deadline))
		case manual:
			return true, ProdStatus{Phase: string(manual), Job: job, Nonce: nonce, VaultOpen: true}, errors.New("job requires manual recovery")
		default:
			// Terminal phase: nothing more to execute.
			nst, _ := c.SnapshotRO()
			return true, nst, nil
		}
		select {
		case <-ctx.Done():
			return true, st, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (c *ProdMachineController) ackMatches(job, nonce string, x executor) bool {
	v, lf, err := c.openVaultLocked(syscall.LOCK_SH)
	if err != nil {
		return false
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		v.close()
	}()
	raw, _, rerr := v.read("handoff."+job+".ack", 0600)
	if rerr != nil {
		return false
	}
	var a ack
	return json.Unmarshal(raw, &a) == nil && a == (ack{job, nonce, x})
}

func prodSelfExecutorFor(job, nonce string) executor {
	bid := readBootIDBounded()
	if bid == "" {
		bid = "unknown-boot"
	}
	t := int64(1)
	if p, err := procProcess(os.Getpid()); err == nil && p.Ticks > 0 {
		t = p.Ticks
	}
	uuid := randomID()
	if identifier.MatchString(job) && identifier.MatchString(nonce) {
		uuid = workerUUIDFor(job, nonce)
	}
	return executor{Proc: process{Boot: bid, PID: int64(os.Getpid()), Ticks: t}, UUID: uuid}
}

func prodSelfExecutor() executor {
	bid := readBootIDBounded()
	if bid == "" {
		bid = "unknown-boot"
	}
	t := int64(1)
	if p, err := procProcess(os.Getpid()); err == nil && p.Ticks > 0 {
		t = p.Ticks
	}
	return executor{Proc: process{Boot: bid, PID: int64(os.Getpid()), Ticks: t}, UUID: randomID()}
}

// ClearManualFailure atomically (under ONE exclusive vault lock from read to
// write-back) clears failed_manual_required ONLY when the recorded worker
// process is dead (fail-closed process probe), the managed panel and vault
// panel are both present and verify as the signed current/old image, and seal
// metadata/content is valid (fail-closed seal probe).
// ORDER (power-loss safe): FIRST persist the redacted audit; then
// v.save(record{Phase: idle, ManualJob: s.Job, Nonce: s.Nonce}) — Job cleared
// (satisfies record.valid()) while retaining both Nonce and job identity — and
// fsync completes; THEN unlink failed-<nonce> seal. If power is lost between
// those two steps, disk holds idle + ManualJob + surviving failed-<nonce> seal,
// which load/SnapshotRO/HasInFlightMatching restore to failed_manual_required
// with the same Job, so the same targeted --job retry converges safely.
// Seals and state are all written strictly inside ONE held LOCK_EX.
var (
	// prodProcessProbe injectable for unit tests of I/O fail-closed behavior.
	prodProcessProbe = func(pid int) (process, error) { return procProcess(pid) }
	// clearManualBeforeUnlinkHook (tests only) runs AFTER idle is durably saved
	// and BEFORE unlinking the seal; returning an error simulates power-loss
	// interruption at that exact window (seal is left intact).
	clearManualBeforeUnlinkHook func() error
	// prodClearReadDir (tests only) can override directory listing to inject
	// read failures; failures always fail closed and keep the manual lock.
	prodClearReadDir = os.ReadDir
	// prodProbeStat (tests only) can override stat calls in the live-worker
	// probe to inject indeterminate failures; failures always fail closed.
	prodProbeStat = syscall.Stat
)

// clearAcceptedPhase reports whether p is a converged recovery terminal phase
// from which the local root CLI may explicitly clear a manual/operation lock.
func clearAcceptedPhase(p phase) bool {
	switch p {
	case manual, idle, recovered, dead:
		return true
	}
	return p == phase("aborted_rejected")
}

func procPID(name string) (int, bool) {
	if name == "" {
		return 0, false
	}
	pid := 0
	for _, c := range name {
		if c < '0' || c > '9' {
			return 0, false
		}
		pid = pid*10 + int(c-'0')
	}
	return pid, pid > 0
}

func procCommMatchesUpgrader(pid int, wantComm string) (bool, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH) {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(string(raw)) == wantComm, nil
}

// rejectLiveUpgraderWorker probes /proc for any live process running the
// installed daepulse-upgrader executable. It runs even when the persisted
// record has no Worker executor and fails closed on probe errors.
func (c *ProdMachineController) rejectLiveUpgraderWorker() error {
	upgrader := c.paths.Upgrader
	if upgrader == "" {
		upgrader = EnablementTargetUpgraderPath
	}
	var want syscall.Stat_t
	if err := prodProbeStat(upgrader, &want); err != nil {
		return fmt.Errorf("upgrader binary stat failed (fail-closed); refuse clear: %w", err)
	}
	wantComm := filepath.Base(upgrader)
	if len(wantComm) > 15 {
		wantComm = wantComm[:15]
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return fmt.Errorf("process probe /proc read failed (fail-closed); refuse clear: %w", err)
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, ok := procPID(ent.Name())
		if !ok || pid == os.Getpid() {
			continue
		}
		candidate, cerr := procCommMatchesUpgrader(pid, wantComm)
		if cerr != nil {
			return fmt.Errorf("process probe comm read failed for pid %d (fail-closed); refuse clear: %w", pid, cerr)
		}
		if !candidate {
			continue
		}
		var ex syscall.Stat_t
		if err := prodProbeStat(fmt.Sprintf("/proc/%d/exe", pid), &ex); err != nil {
			if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH) {
				continue
			}
			return fmt.Errorf("process probe exe stat failed for pid %d (fail-closed); refuse clear: %w", pid, err)
		}
		if ex.Dev == want.Dev && ex.Ino == want.Ino {
			return errors.New("live daepulse-upgrader worker process is still running; refuse clear")
		}
	}
	return nil
}

func clearAuditMatchesJob(v *vault, expectedJob string) bool {
	raw, _, err := v.read("manual-clear-audit.json", 0600)
	if err != nil {
		return false
	}
	var doc struct {
		Action string `json:"action"`
		Job    string `json:"job_id"`
	}
	return json.Unmarshal(raw, &doc) == nil && doc.Job == expectedJob && doc.Action == "clear-manual-failure-vault"
}

func clearManualProbeDead(p process) error {
	if !p.valid() {
		return nil
	}
	q, err := prodProcessProbe(int(p.PID))
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH) || os.IsNotExist(err) {
			return nil // process genuinely absent
		}
		// EIO / EACCES / EPERM / parse failure: fail-closed, never assume dead.
		return fmt.Errorf("worker process probe failed (fail-closed, refusing clear): %w", err)
	}
	if q.Ticks == p.Ticks && (p.Boot == "" || q.Boot == p.Boot || q.Boot == readBootID()) {
		return errors.New("worker process still alive")
	}
	return nil
}

// verifyClearPanels strictly requires BOTH the managed installed panel and the
// vault panel to exist and hold byte-identical, cryptographically verifiable
// signed release bytes. Missing (ENOENT) managed panel or vault panel always
// fails closed. For a signed old proof, verification uses that proof; for a
// clean idle vault with no retained proof, the panel must match a verified
// persisted per-version material set (or the verified persisted 0.4.0 floor).
func (c *ProdMachineController) verifyClearPanels(v *vault, s record) ([]byte, error) {
	pb, _, perr := v.read("panel", 0555)
	if perr != nil {
		return nil, fmt.Errorf("vault panel read failed (fail-closed); refuse clear: %w", perr)
	}
	mb, merr := readManagedPanelBinary(c.paths.panelBinPath())
	if merr != nil {
		return nil, fmt.Errorf("managed panel read failed (fail-closed); refuse clear: %w", merr)
	}
	if !bytes.Equal(mb, pb) {
		return nil, errors.New("installed panel differs from vault panel; incomplete component swap")
	}
	if len(s.Old.Raw) > 0 {
		if len(s.Old.SHA) == 64 && digest(pb) != s.Old.SHA {
			return nil, errors.New("vault panel digest differs from signed old image; incomplete swap")
		}
		if _, cerr := s.Old.check(prodReleaseKeys(), pb, "0.0.0", runtime.GOARCH); cerr != nil {
			return nil, errors.New("vault panel does not verify as signed old image; incomplete swap")
		}
		return pb, nil
	}
	mats, ferr := findPersistedVersionMaterialsForPanel(v, pb)
	if errors.Is(ferr, errNoPersistedVersionPanel) {
		floor, floerr := VerifyPersistedRollbackFloor(v)
		if floerr == nil && bytes.Equal(floor.PanelBytes, pb) {
			return pb, nil
		}
	}
	if ferr != nil {
		return nil, fmt.Errorf("cannot verify clean-idle panel against persisted signed material: %w", ferr)
	}
	if mats.PanelSHA != digest(pb) || len(mats.PanelBytes) == 0 {
		return nil, errors.New("clean-idle panel does not match persisted signed material")
	}
	return pb, nil
}

func (c *ProdMachineController) ClearManualFailure() error {
	st, err := c.SnapshotRO()
	if err != nil {
		return err
	}
	if st.Job == "" {
		return errors.New("clear-manual-failure requires explicit expected job id")
	}
	return c.ClearManualFailureForJob(st.Job)
}

func (c *ProdMachineController) ClearManualFailureForJob(expectedJob string) error {
	if !identifier.MatchString(expectedJob) {
		return errors.New("clear-manual-failure requires full 32-hex expected job id")
	}
	return c.clearManualFailureWithExpected(expectedJob, clearManualBeforeUnlinkHook)
}

func (c *ProdMachineController) clearManualFailureWithHook(hook func() error) error {
	st, err := c.SnapshotRO()
	if err != nil {
		return err
	}
	if st.Job == "" {
		return errors.New("manual clear requires explicit expected job id")
	}
	return c.clearManualFailureWithExpected(st.Job, hook)
}

func (c *ProdMachineController) clearManualFailureWithExpected(expectedJob string, hook func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, err := c.openRWVaultExisting()
	if err != nil {
		return err
	}
	defer v.close()
	lf, err := v.lock() // ONE LOCK_EX held across read-verify-save-unlink.
	if err != nil {
		return err
	}
	defer lf.Close()
	s, err := v.load()
	if err != nil {
		return err
	}
	sealOK, serr := c.sealStatus(v, s.Nonce)
	if serr != nil {
		return serr // seal IO / permission / corrupt content -> fail closed
	}
	if !clearAcceptedPhase(s.Phase) {
		return fmt.Errorf("state phase %s is not a clearable terminal phase", s.Phase)
	}
	cleanIdle := s.Phase == idle && s.Job == "" && !sealOK
	// Strict job binding: whenever the persisted state still carries a job id,
	// the caller's explicit expected job must match it exactly.
	if s.Job != "" && s.Job != expectedJob {
		return fmt.Errorf("expected failed job %s does not match vault job %s", expectedJob, s.Job)
	}
	if s.Phase == manual && s.Job == "" {
		return errors.New("manual state missing job binding")
	}
	if cleanIdle {
		// Clean idle may be cleared ONLY by an explicit targeted --job request
		// (the local root CLI path). The Web API never calls this path.
		if expectedJob == "" {
			return errors.New("clean idle manual clear requires explicit expected job id")
		}
		if s.ManualJob != "" && s.ManualJob != expectedJob {
			return fmt.Errorf("expected failed job %s does not match retained job %s", expectedJob, s.ManualJob)
		}
	}
	if err := clearManualProbeDead(s.Worker.Proc); err != nil {
		return err
	}
	// Confirm no live daepulse-upgrader worker instance remains, even when the
	// persisted record has no Worker executor (e.g. aborted_recovered).
	if err := c.rejectLiveUpgraderWorker(); err != nil {
		return err
	}
	// Confirm neither restore nor stage residue remains. Stale inode fields in
	// the terminal record are harmless once the corresponding file is gone.
	names, derr := prodClearReadDir(fmt.Sprintf("/proc/self/fd/%d", v.fd()))
	if derr != nil {
		return fmt.Errorf("vault directory read failed (fail-closed); refuse clear: %w", derr)
	}
	for _, ent := range names {
		name := ent.Name()
		if strings.HasPrefix(name, "restore-") || strings.HasPrefix(name, "new-") || strings.HasPrefix(name, "stage-") {
			return errors.New("incomplete restore/stage artifact present; refuse clear")
		}
	}
	if _, perr := c.verifyClearPanels(v, s); perr != nil {
		return perr
	}
	if s.Backup.Ino != 0 {
		jobKey := s.Job
		if jobKey == "" {
			jobKey = s.ManualJob
		}
		if jobKey == "" {
			return errors.New("post-recovery backup missing job binding; refuse clear")
		}
		if jobKey != expectedJob {
			return fmt.Errorf("expected failed job %s does not match retained job %s", expectedJob, jobKey)
		}
		backupBytes, backupID, berr := v.read("backup-"+jobKey, 0555)
		if berr != nil || backupID != s.Backup {
			return fmt.Errorf("post-recovery backup missing/unsafe; refuse clear: %w", berr)
		}
		if len(s.Old.Raw) == 0 {
			return errors.New("post-recovery backup cannot be verified without signed old proof; refuse clear")
		}
		if digest(backupBytes) != s.Old.SHA {
			return errors.New("post-recovery backup content does not match signed old image; refuse clear")
		}
		if _, cerr := s.Old.check(prodReleaseKeys(), backupBytes, "0.0.0", runtime.GOARCH); cerr != nil {
			return fmt.Errorf("post-recovery backup signature verification failed; refuse clear: %w", cerr)
		}
	}
	name := "failed-" + s.Nonce
	var sealID fileID
	if sealOK {
		_, sealID, err = v.read(name, 0600)
		if err != nil {
			return fmt.Errorf("failed seal vanished during clear: %w", err)
		}
	}
	// Idempotent retry after a partially completed CLI clear: vault is already
	// clean idle and the audit already records this same job. Verify panel and
	// safety preconditions above first, then finish any leftover clean-state
	// cleanup without duplicating the audit record.
	if cleanIdle && clearAuditMatchesJob(v, expectedJob) {
		if s.ManualJob != "" || s.Nonce != "" {
			if err := v.save(record{Phase: idle}); err != nil {
				return err
			}
			if err := v.dir.Sync(); err != nil {
				return err
			}
		}
		return nil
	}
	auditJob := s.Job
	if auditJob == "" {
		auditJob = s.ManualJob
	}
	if auditJob == "" {
		auditJob = expectedJob
	}
	prevPhase := string(s.Phase)
	// 0. Persist the redacted audit INTENT/RECORD durably FIRST, while holding
	// the exclusive vault lock and BEFORE releasing the manual lock state. An
	// audit write failure therefore leaves state+seal untouched (safe retry).
	audit, _ := json.Marshal(struct {
		Schema        string `json:"schema"`
		Action        string `json:"action"`
		Job           string `json:"job_id"`
		PreviousPhase string `json:"previous_phase"`
		NewPhase      string `json:"new_phase"`
		NonceSHA256   string `json:"nonce_sha256_prefix"`
		ClearedAt     string `json:"cleared_at"`
	}{"manual-clear-audit-v1", "clear-manual-failure-vault", auditJob, prevPhase, string(idle), digest([]byte(s.Nonce))[:16], time.Now().UTC().Format(time.RFC3339Nano)})
	if err := AtomicInstallAt(v.dir, "manual-clear-audit.json", audit, 0600); err != nil {
		return fmt.Errorf("vault manual failure clear audit persist failed (lock retained): %w", err)
	}
	if err := v.dir.Sync(); err != nil {
		return fmt.Errorf("vault manual failure clear audit sync failed (lock retained): %w", err)
	}
	if cleanIdle {
		// Already idle; only drop any retained crash-recovery metadata after the
		// audit is durable. There is no seal to unlink on this path.
		if s.ManualJob != "" || s.Nonce != "" {
			if err := v.save(record{Phase: idle}); err != nil {
				return err
			}
			if err := v.dir.Sync(); err != nil {
				return err
			}
		}
		return nil
	}
	// 1. Persist + fsync clean idle. ManualJob+Nonce are retained ONLY until
	// seal removal so an intervening power cut cannot lose the manual lock or
	// its verifiable job identity; v.load restores them to manual state.
	clean := s
	clean.Phase = idle
	clean.Job = ""
	clean.ManualJob = s.Job
	clean.Checksum = ""
	if err := v.save(clean); err != nil {
		return err
	}
	if err := v.dir.Sync(); err != nil {
		return err
	}
	// Simulated power-loss / failure window between save(idle) and unlink(seal):
	if hook != nil {
		if herr := hook(); herr != nil {
			return herr // returns WITHOUT deleting the seal: failure lock retained
		}
	}
	// 2. Unlink seal second, inside the SAME exclusive lock.
	if sealOK {
		if err := v.remove(name, sealID, 0600); err != nil {
			return err
		}
	}
	// Drop the temporary ManualJob+Nonce anchor once seal is gone (clean canonical idle).
	if err := v.save(record{Phase: idle}); err != nil {
		return err
	}
	// Read-back verification before releasing the same exclusive lock.
	back, err := v.load()
	if err != nil || back.Phase != idle || back.Job != "" {
		return fmt.Errorf("post-ClearManualFailure reload verification failed: phase=%s job=%q err=%v", back.Phase, back.Job, err)
	}
	return nil
}
