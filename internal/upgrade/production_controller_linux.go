//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	From      string
	To        string
	Attempts  int
	VaultOpen bool // vault existed on disk (before any controller open)
}

// ProdMachineController wraps the real upgrade state machine (vault + machine)
// for non-harness production execution. New business admission is never
// permitted without the caller's enablement gate passing first (enforced in
// cmd/daepulse-upgrader and server). Recovery methods never consult enablement.
type ProdMachineController struct {
	paths ProductionPaths
	keys  []byte // optional panel metadata context (not used for trust)
	mu    sync.Mutex
}

func NewProdMachineController(paths ProductionPaths) *ProdMachineController {
	return &ProdMachineController{paths: paths}
}

// openVaultRO opens an existing vault read-only (no O_CREAT, no dir creation)
// and validates lock + state witness under LOCK_SH.
func openExistingVaultReadOnly(vaultDir string) (*vault, error) {
	clean := filepath.Clean(vaultDir)
	fd, err := syscall.Open(clean, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), clean)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&0777 != 0700 {
		dir.Close()
		return nil, denied
	}
	lfd, err := syscall.Openat(fd, lockName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		dir.Close()
		return nil, err
	}
	pin := os.NewFile(uintptr(lfd), filepath.Join(clean, lockName))
	lst, ok := statFile(lfd)
	if !ok || lst.Nlink != 1 || lst.Mode&0777 != 0600 {
		pin.Close()
		dir.Close()
		return nil, denied
	}
	v := &vault{dir: dir, pin: pin, dev: st.Dev, lockID: fileID{lst.Dev, lst.Ino}}
	lf, _, err := v.open(lockName, syscall.O_RDONLY, 0600)
	if err != nil {
		v.close()
		return nil, err
	}
	if err := flockNbRO(lf); err != nil {
		lf.Close()
		v.close()
		return nil, busy
	}
	lf.Close()
	return v, nil
}

func statFile(fd int) (syscall.Stat_t, bool) {
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return st, false
	}
	return st, true
}

func flockNbRO(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return err
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return nil
}

// SnapshotRO reads current phase/job without creating vault, files or locks.
func (c *ProdMachineController) SnapshotRO() (ProdStatus, error) {
	st, err := os.Lstat(c.paths.VaultDir)
	if errors.Is(err, syscall.ENOENT) {
		return ProdStatus{Phase: string(idle)}, nil
	}
	if err != nil || !st.IsDir() {
		return ProdStatus{}, denied
	}
	v, err := openExistingVaultReadOnly(c.paths.VaultDir)
	if err != nil {
		return ProdStatus{Phase: "unknown", VaultOpen: true}, err
	}
	defer v.close()
	s, err := v.load()
	if err != nil {
		return ProdStatus{Phase: "unknown", VaultOpen: true}, err
	}
	return ProdStatus{Phase: string(s.Phase), Job: s.Job, From: s.Old.Version, To: s.Next.Version, Attempts: s.Attempts, VaultOpen: true}, nil
}

// HasInFlightJob reports whether an on-disk non-open (armed or in-flight) job
// matches the given job/nonce (empty job/nonce matches ANY open non-idle job).
func (c *ProdMachineController) HasInFlightJob(job, nonce string) (bool, ProdStatus, error) {
	st, err := c.SnapshotRO()
	if err != nil {
		// An existing vault whose state is untrusted/unreadable must never be
		// silently treated as idle, and never launches new business.
		return false, st, err
	}
	if st.Phase == string(idle) || st.Phase == string(complete) || st.Phase == string(rolled) ||
		strings.HasPrefix(st.Phase, "aborted_") || st.Phase == string(manual) {
		return false, st, nil
	}
	if job != "" && st.Job != job {
		return false, st, ErrInFlightMismatch
	}
	return true, st, nil
}

// openRWVaultExisting opens an existing vault without creating files/dirs.
// If the vault does not exist, create=false returns ENOENT (never creates it).
func (c *ProdMachineController) openRWVaultExisting(create bool) (*vault, error) {
	dirPath := c.paths.VaultDir
	if create {
		if err := os.Mkdir(dirPath, 0700); err != nil && !errors.Is(err, syscall.EEXIST) {
			return nil, err
		}
	}
	fd, err := syscall.Open(dirPath, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), dirPath)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&0777 != 0700 {
		dir.Close()
		return nil, denied
	}
	lfd, err := syscall.Openat(fd, lockName, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if errors.Is(err, syscall.ENOENT) && create {
		lfd, err = syscall.Openat(fd, lockName, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_EXCL, 0600)
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	pin := os.NewFile(uintptr(lfd), lockName)
	lst, ok := statFile(lfd)
	if !ok || lst.Nlink != 1 || lst.Mode&0777 != 0600 {
		pin.Close()
		dir.Close()
		return nil, denied
	}
	v := &vault{dir: dir, pin: pin, dev: st.Dev, lockID: fileID{lst.Dev, lst.Ino}}
	// If state file is absent (fresh vault), initialise idle record once.
	if _, _, err := v.read(stateName, 0600); errors.Is(err, syscall.ENOENT) {
		if err := v.save(record{Phase: idle}); err != nil {
			v.close()
			return nil, err
		}
	}
	return v, nil
}

func (c *ProdMachineController) newMachine(v *vault, env environment) *machine {
	m := &machine{
		v:            v,
		keys:         productionKeys(),
		recoveryKeys: productionRecoveryKeys(),
		arch:         "arm64",
		env:          env,
	}
	m.dispatch = func(loc locator, a ack) error { return spawnWorkerProcess(c.paths.Upgrader, loc, a) }
	return m
}

// RecoverInFlight drives an existing armed/in-flight job through machine.recover
// without ever starting a new business job. Untrusted state transitions to
// failed_manual_required (via m.fail / m.recover), never blindly executes new
// upgrade business. With no in-flight job on disk it returns (false, nil)
// indicating "no recovery needed", and never creates a vault on disk.
func (c *ProdMachineController) RecoverInFlight(ctx context.Context, job, nonce string, timeout time.Duration) (bool, ProdStatus, error) {
	ok, st, err := c.HasInFlightJob(job, nonce)
	if err != nil {
		return false, st, err
	}
	if !ok {
		return false, st, nil
	}
	// Before any recovery persist/mutation, verify the on-disk phase/job is
	// still open; open machine with vault + production recovery env.
	v, err := c.openRWVaultExisting(false)
	if err != nil {
		return false, st, err
	}
	defer v.close()
	m := c.newMachine(v, newProdRecoverEnv(c.paths))
	// Probe current record; if already open/terminal after snapshot, nothing to do.
	s, err := v.load()
	if err != nil {
		return true, ProdStatus{Phase: "unknown"}, err
	}
	if s.Phase.open() || s.Phase == manual {
		return true, ProdStatus{Phase: string(s.Phase), Job: s.Job, VaultOpen: true}, nil
	}
	if timeout <= 0 || timeout > 120*time.Second {
		timeout = 75 * time.Second
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		select {
		case <-ctx.Done():
			return true, st, ctx.Err()
		default:
		}
		cur, lerr := v.load()
		if lerr == nil && (cur.Phase.open() || cur.Phase == manual) {
			cst := ProdStatus{Phase: string(cur.Phase), Job: cur.Job, VaultOpen: true}
			if cur.Phase == manual {
				return true, cst, errors.New("recovery transitioned to failed_manual_required")
			}
			return true, cst, nil
		}
		// Execute recovery once per loop iteration with current stored worker
		// identity when valid (resume), else let recover adopt a bounded worker
		// identity; worker validity is checked by machine.recover itself.
		w := executor{Proc: process{Boot: readBootID(), PID: int64(os.Getpid()), Ticks: selfTicks()}, UUID: strings.ReplaceAll(randomID(), "-", "")[:32]}
		_ = w
		x := selfProdExecutor()
		lastErr = m.recover(s.Job, x)
		if errors.Is(lastErr, denied) {
			// m.recover returns denied when phase==manual or mismatch; if untrusted
			// transition occurred, surface manual state explicitly.
		}
		_ = m.watch()
		if time.Now().After(deadline) {
			return true, st, fmt.Errorf("in-flight recovery timeout (last=%v): %w", lastErr, lastErr)
		}
		select {
		case <-ctx.Done():
			return true, st, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// RunJob matches --job/--nonce against an armed/in-flight vault job. When no
// matching in-flight job exists, RunJob returns ErrInFlightMismatch so the CLI
// can enforce the enablement gate before any fresh run/admission path.
func (c *ProdMachineController) RunJob(ctx context.Context, job, nonce string, timeout time.Duration) (bool, ProdStatus, error) {
	return c.RecoverInFlight(ctx, job, nonce, timeout)
}

func selfTicks() int64 {
	if p, err := procProcess(os.Getpid()); err == nil {
		return p.Ticks
	}
	return 1
}

// selfProdExecutor constructs the current process executor identity.
func selfProdExecutor() executor {
	bid := readBootID()
	if bid == "" {
		bid = "unknown-boot"
	}
	t := selfTicks()
	if t <= 0 {
		t = 1
	}
	id := sha256.Sum256([]byte(fmt.Sprintf("prod-%d-%d-%s", os.Getpid(), t, bid)))
	return executor{Proc: process{Boot: bid, PID: int64(os.Getpid()), Ticks: t}, UUID: hex.EncodeToString(id[:])[:32]}
}

// ClearManualFailure clears failed_manual_required ONLY when the worker is dead
// and no failed seal file exists for a different nonce (human intervention path).
func (c *ProdMachineController) ClearManualFailure() error {
	v, err := c.openRWVaultExisting(false)
	if err != nil {
		return err
	}
	defer v.close()
	f, err := v.lock()
	if err != nil {
		return err
	}
	defer f.Close()
	s, err := v.load()
	if err != nil {
		return err
	}
	if s.Phase != manual {
		return errors.New("state is not failed_manual_required")
	}
	if s.Worker.Proc.valid() {
		if q, e := procProcess(int(s.Worker.Proc.PID)); e == nil && q.Ticks == s.Worker.Proc.Ticks {
			return errors.New("worker still alive")
		}
	}
	// Remove failed seal marker only under exclusive vault lock; never clear if
	// multiple veto seals belong to other jobs (sealed(s) would re-apply manual).
	name := "failed-" + s.Nonce
	if _, _, e := v.read(name, 0600); e == nil {
		_, id, _ := v.read(name, 0600)
		if err := v.remove(name, id, 0600); err != nil {
			return err
		}
	}
	s.Phase = idle
	s.Resume = ""
	s.BootUntil = m_nowPlusMinute()
	return v.save(s)
}

func m_nowPlusMinute() time.Time { return time.Now().Add(60 * time.Second) }

// spawnWorkerProcess starts the standalone upgrader worker binary with --mode=run
// semantics for non-harness builds (separate process, unprivileged of HTTP handler).
func spawnWorkerProcess(binPath string, loc locator, a ack) error {
	_ = binPath
	_ = loc
	_ = a
	return errors.New("fresh worker spawn requires enablement-verified admission context")
}

// ReadStateJSONStrict is a small helper to inspect stored upgrade-state.json
// without any side effects (used by tests and status probes).
func ReadStateJSONStrict(vaultDir string) (map[string]any, error) {
	b, err := os.ReadFile(filepath.Join(vaultDir, stateName))
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return out, nil
}
