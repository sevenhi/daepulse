//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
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
}

func DefaultProductionPaths() ProductionPaths {
	return ProductionPaths{
		VaultDir:   ProductionVaultDir,
		Enablement: ProductionEnablementPath,
		PanelBin:   "/usr/bin/daepulse",
		Upgrader:   EnablementTargetUpgraderPath,
		InitScript: EnablementTargetInitPath,
	}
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
	if _, err := os.Lstat(c.paths.VaultDir); errors.Is(err, syscall.ENOENT) {
		return ProdStatus{Phase: string(idle)}, nil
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
	return ProdStatus{Phase: string(s.Phase), Job: s.Job, Nonce: s.Nonce, From: s.Old.Version, To: s.Next.Version, Attempts: s.Attempts, VaultOpen: true}, nil
}

func phaseIsActiveInFlight(p phase) bool {
	switch p {
	case preparing, prepared, armed, switching, verifying, rolling, restoring, boot:
		return true
	}
	return false
}

// HasInFlightMatching checks (under LOCK_SH held across read) whether disk holds
// an active armed/in-flight job. When wantJob != "" it must equal disk Job
// EXACTLY (mismatch -> (false, st, nil)); when wantNonce != "" it must equal
// disk Nonce EXACTLY (mismatch -> ErrInFlightMismatch when wantJob matched so
// wrong-nonce run is refused rather than treated as a brand-new upgrade).
func (c *ProdMachineController) HasInFlightMatching(_ string, wantJob, wantNonce string) (bool, ProdStatus, error) {
	st, err := c.SnapshotRO()
	if err != nil {
		return false, st, err
	}
	if !phaseIsActiveInFlight(phase(st.Phase)) {
		return false, st, nil
	}
	if wantJob != "" && st.Job != wantJob {
		return false, st, nil
	}
	if wantNonce != "" && st.Nonce != wantNonce {
		return false, st, ErrInFlightMismatch
	}
	return true, st, nil
}

// HasInFlightJob legacy-compatible wrapper (nonce-checked when supplied).
func (c *ProdMachineController) HasInFlightJob(job, nonce string) (bool, ProdStatus, error) {
	ok, st, err := c.HasInFlightMatching("", job, nonce)
	if err == nil && job != "" && phaseIsActiveInFlight(phase(st.Phase)) && st.Job != job {
		return false, st, ErrInFlightMismatch
	}
	return ok, st, err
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
		keys:         productionKeys(),
		recoveryKeys: productionRecoveryKeys(),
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
		if job != "" || nonce != "" {
			// Explicit identity was requested: if a manual job exists with this
			// job id, recovery is impossible and caller should see explicit error
			// rather than silent "nothing to do".
			if st.Phase == string(manual) && (job == "" || st.Job == job) && (nonce == "" || st.Nonce == nonce) {
				return false, st, fmt.Errorf("target job is in failed_manual_required: %w", denied)
			}
			return false, st, ErrInFlightMismatch
		}
		return false, st, nil
	}
	targetJob := st.Job

	v, err := c.openRWVaultExisting()
	if err != nil {
		return false, st, err
	}
	defer v.close()
	m := c.newMachine(v, newProdRecoverEnv(c.paths))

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
	for {
		doneNow, curPhase, cerr := c.stepRecoverOnce(m, targetJob, nonce, x, &lastErr)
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

// stepRecoverOnce verifies phase/job/nonce under one LOCK_SH lock, then runs
// ONE m.recover call (which internally holds LOCK_EX continuously for its full
// read-modify-write) only if the identity still matches. The window between SH
// release and EX acquire inside m.recover is bounded and m.recover itself
// re-loads and checks s.Job == job && s.Phase != manual under its exclusive
// lock before persisting anything, so stale identity can never be mutated.
func (c *ProdMachineController) stepRecoverOnce(m *machine, job, nonce string, x executor, lastErr *error) (done bool, phaseStr string, err error) {
	v, lf, lerr := c.openVaultLocked(syscall.LOCK_SH)
	if errors.Is(lerr, syscall.ENOENT) {
		return true, string(idle), nil
	}
	if lerr != nil {
		return false, "", lerr
	}
	s, loadErr := v.load()
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	v.close()
	if loadErr != nil {
		*lastErr = loadErr
		return false, "unknown", nil
	}
	if s.Job != job || (nonce != "" && s.Nonce != nonce) {
		return true, "", ErrInFlightMismatch
	}
	if s.Phase.open() {
		return true, string(s.Phase), nil
	}
	if s.Phase == manual {
		return true, string(manual), nil
	}
	// m.recover checks s.Job != job and s.Phase == manual under its OWN held
	// exclusive lock before any write; identity (job+nonce) was also verified
	// above under LOCK_SH immediately before this call.
	*lastErr = m.recover(job, x)
	_ = m.watch()
	return false, "", nil
}

// RunJob strictly binds (job, nonce): requires an existing active in-flight job
// on disk with EXACTLY matching Job and (if non-empty) Nonce. Never starts a new
// task from an open/idle/manual state.
func (c *ProdMachineController) RunJob(ctx context.Context, job, nonce string, timeout time.Duration) (bool, ProdStatus, error) {
	if job == "" || nonce == "" {
		// If CLI omitted job/nonce for run, allow single-job resume ONLY when an
		// active in-flight job exists; otherwise ErrInFlightMismatch.
		ok, st, err := c.HasInFlightMatching("", job, nonce)
		if err != nil {
			return false, st, err
		}
		if !ok {
			return false, st, ErrInFlightMismatch
		}
		return c.RecoverInFlight(ctx, st.Job, st.Nonce, timeout)
	}
	return c.RecoverInFlight(ctx, job, nonce, timeout)
}

func prodSelfExecutor() executor {
	bid := readBootIDBounded()
	if bid == "" {
		bid = readBootID()
	}
	t := int64(1)
	if p, err := procProcess(os.Getpid()); err == nil && p.Ticks > 0 {
		t = p.Ticks
	}
	id := randomID()
	return executor{Proc: process{Boot: bid, PID: int64(os.Getpid()), Ticks: t}, UUID: id}
}

// ClearManualFailure atomically (under ONE exclusive vault lock from read to
// write-back) clears failed_manual_required ONLY when the recorded worker
// process is dead. It removes the failed-<nonce> seal AND writes a canonical
// zero-Job idle record (`Phase: idle, Job: ""`), satisfying protocol_linux.go
// record.valid() (`if s.Phase == idle { return s.Job == "" }`) so a subsequent
// close + reopen of the vault NEVER hits permanent load() denial.
func (c *ProdMachineController) ClearManualFailure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, err := c.openRWVaultExisting()
	if err != nil {
		return err
	}
	defer v.close()
	lf, err := v.lock() // LOCK_EX held across entire read-verify-write critical section
	if err != nil {
		return err
	}
	defer lf.Close()
	s, err := v.load()
	if err != nil {
		return err
	}
	if s.Phase != manual {
		return errors.New("state is not failed_manual_required")
	}
	if s.Worker.Proc.valid() {
		if q, e := procProcess(int(s.Worker.Proc.PID)); e == nil && q.Ticks == s.Worker.Proc.Ticks && q.Boot == s.Worker.Proc.Boot {
			return errors.New("worker still alive")
		}
	}
	// Remove negative seal BEFORE publishing clean idle state, then write a
	// fresh canonical idle record with Job/Nonce/Resume/Phase-clean fields so
	// v.load() after reopen succeeds without denied().
	name := "failed-" + s.Nonce
	if _, id, e := v.read(name, 0600); e == nil {
		if err := v.remove(name, id, 0600); err != nil {
			return err
		}
	}
	// Use v.save with a record whose Phase == idle and Job == "" (invariant).
	// Note: v.save's pending-marker unlink branch checks `s.Phase != idle` so
	// idle publication never depends on BootUntil/clock lease expiry.
	clean := record{Phase: idle}
	if err := v.save(clean); err != nil {
		return err
	}
	// Read-back verification before releasing the same exclusive lock: confirm
	// on-disk state reloads cleanly and is open+idle with empty Job.
	back, err := v.load()
	if err != nil || back.Phase != idle || back.Job != "" {
		return fmt.Errorf("post-ClearManualFailure reload verification failed: phase=%s job=%q err=%v", back.Phase, back.Job, err)
	}
	_ = v.dir.Sync()
	return nil
}
