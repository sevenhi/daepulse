package upgrade

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var denied = errors.New("unsafe upgrade operation")
var busy = errors.New("upgrade in progress")

// ErrVaultLockBusy marks PURE vault lock contention (flock could not be
// acquired). Lease expiry, cross-domain conflicts, precondition denials and
// timeouts never carry ErrVaultLockBusy, so callers can distinguish pure lock
// contention with errors.Is(err, ErrVaultLockBusy).
var ErrVaultLockBusy = errors.New("vault lock busy")

// vaultLockBusyError wraps ErrVaultLockBusy while keeping `errors.Is(err, busy)`
// true for legacy in-process callers.
type vaultLockBusyError struct{}

func (vaultLockBusyError) Error() string        { return busy.Error() }
func (vaultLockBusyError) Is(target error) bool { return target == ErrVaultLockBusy || target == busy }

var vaultLockBusy = vaultLockBusyError{}

// flockNb is injectable for unit tests of non-EWOULDBLOCK flock failures.
var flockNb = func(fd int, mode int) error {
	return syscall.Flock(fd, mode|syscall.LOCK_NB)
}

func randomID() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

type fileID struct{ Dev, Ino uint64 }
type vault struct {
	syncFault    func(phase) error
	witnessFault func(phase) error
	pin          *os.File
	dir          *os.File
	lockID       fileID
	dev          uint64
}

const lockName = "upgrade.lock"
const stateName = "upgrade-state.json"

// The only constructor creates a fresh private temporary namespace.
// All state, backup and staging names are single components on one device.
func newVault() (*vault, error) {
	path, e := os.MkdirTemp("", "upgrade-")
	if e != nil {
		return nil, e
	}
	if abs, aerr := filepath.Abs(path); aerr == nil {
		path = abs
	}
	dirFile, e := openConfinedDir(path)
	if e != nil {
		return nil, e
	}
	v := &vault{dir: dirFile}
	var st syscall.Stat_t
	if syscall.Fstat(v.fd(), &st) != nil || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		v.dir.Close()
		return nil, denied
	}
	v.dev = st.Dev
	f, id, e := v.open(lockName, syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR, 0600)
	if e != nil {
		v.dir.Close()
		return nil, e
	}
	v.lockID = id
	v.pin = f
	if f.Sync() != nil || v.dir.Sync() != nil || v.save(record{Phase: idle}) != nil {
		f.Close()
		v.dir.Close()
		return nil, denied
	}
	return v, nil
}
func (v *vault) fd() int { return int(v.dir.Fd()) }
func (v *vault) open(name string, flags int, mode uint32) (*os.File, fileID, error) {
	var d, s syscall.Stat_t
	info, e := os.Lstat(v.dir.Name())
	if e != nil || !info.IsDir() || syscall.Fstat(v.fd(), &d) != nil || !vaultDirPerm(d) || info.Sys().(*syscall.Stat_t).Ino != d.Ino || info.Sys().(*syscall.Stat_t).Dev != v.dev || !safeName.MatchString(name) || strings.Contains(name, "..") {
		return nil, fileID{}, denied
	}
	fd, e := openConfinedEntryFD(v.fd(), name, flags|syscall.O_NONBLOCK, mode)
	if e != nil {
		return nil, fileID{}, e
	}
	f := os.NewFile(uintptr(fd), name)
	if flags&syscall.O_CREAT != 0 && f.Chmod(os.FileMode(mode)) != nil {
		f.Close()
		return nil, fileID{}, denied
	}
	if syscall.Fstat(fd, &s) != nil || s.Uid != d.Uid || s.Nlink != 1 || s.Mode&syscall.S_IFMT != syscall.S_IFREG || s.Mode&07777 != mode {
		f.Close()
		return nil, fileID{}, denied
	}
	if e := verifySameMount(d, s, v.fd(), fd); e != nil {
		f.Close()
		return nil, fileID{}, e
	}
	return f, fileID{s.Dev, s.Ino}, nil
}

func (v *vault) lock() (*os.File, error) { return v.acquire(syscall.LOCK_EX) }
func (v *vault) acquire(mode int) (*os.File, error) {
	f, id, e := v.open(lockName, syscall.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if ferr := flockNb(int(f.Fd()), mode); ferr != nil {
		f.Close()
		// ONLY contention errors (EWOULDBLOCK/EAGAIN) are classified as pure
		// lock-busy retryable errors; EBADF/EINVAL/ENOLCK/EIO etc. return the
		// raw syscall error so callers never retry them as lock busy.
		if errors.Is(ferr, syscall.EWOULDBLOCK) || errors.Is(ferr, syscall.EAGAIN) {
			return nil, vaultLockBusy
		}
		return nil, ferr
	}
	if e := VerifyReopenedIdentityAt(v.dir, lockName, f, uint32(os.Geteuid()), 0600); e != nil {
		f.Close()
		return nil, denied
	}
	if e := lockSafetyCheck(f, v.dir); e != nil {
		f.Close()
		return nil, e
	}
	// Reopen with NOFOLLOW after flock to compare the directory entry.
	g, now, e := v.open(lockName, 0, 0600)
	if e == nil {
		g.Close()
	}
	if e != nil || id != now || id != v.lockID {
		f.Close()
		return nil, denied
	}
	return f, nil
}
func (v *vault) read(name string, mode uint32) ([]byte, fileID, error) {
	f, id, e := v.open(name, 0, mode)
	if e != nil {
		return nil, id, e
	}
	defer f.Close()
	limit := int64(binaryLimit)
	if mode == 0600 {
		limit = 1 << 20
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, id, denied
	}
	return b, id, e
}
func (v *vault) create(name string, data []byte, mode uint32) (fileID, error) {
	f, id, e := v.open(name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, mode)
	if e != nil {
		return id, e
	}
	defer f.Close()
	if _, e = f.Write(data); e != nil || f.Sync() != nil || v.dir.Sync() != nil {
		return id, denied
	}
	return id, nil
}
func (v *vault) remove(name string, id fileID, mode uint32) error {
	f, got, e := v.open(name, 0, mode)
	if errors.Is(e, syscall.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	defer f.Close()
	if got != id || name == lockName || syscall.Unlinkat(v.fd(), name) != nil {
		return denied
	}
	return syncAfterDirChange(v.dir)
}

// This deadline is published before preparing and remains readable through
// every subsequent state/witness transition, including the final rename.
type deadlineRecord struct {
	Nonce  string
	Until  time.Time
	BootID string `json:",omitempty"`
}

const deadlineName = "job-deadline"

func (v *vault) deadline() (deadlineRecord, error) {
	var d deadlineRecord
	raw, _, err := v.read(deadlineName, 0600)
	if err != nil || json.Unmarshal(raw, &d) != nil || !identifier.MatchString(d.Nonce) || d.Until.IsZero() {
		return d, denied
	}
	return d, nil
}

// leaseBoot returns the boot_id domain bound to s's persisted lease deadline.
// Empty (untrusted domain) unless the durable job-deadline record matches BOTH
// s.Nonce AND s.BootUntil exactly and carries a non-empty BootID. Matching only
// Nonce would wrongly bind a new boot's BootID (already renamed into
// job-deadline before a crash) to an old state's pre-crash Until value.
func (v *vault) leaseBoot(s record) string {
	if nowBootID() == "" {
		return ""
	}
	d, err := v.deadline()
	return leaseBootDomain(d, err == nil, s)
}

// leaseBootDomain enforces strong (Nonce, Until) <-> BootID binding: a deadline
// record proves the clock domain of an in-memory BootUntil only when Nonce and
// Until are both identical. Any mismatch (interrupted rebind that wrote the new
// deadline file before persisting the new state record) returns "" so callers
// treat the domain as torn/cross-domain and never compare old Until against
// the new BootID's CLOCK_BOOTTIME values.
func leaseBootDomain(d deadlineRecord, ok bool, s record) string {
	if !ok || d.Nonce != s.Nonce || !d.Until.Equal(s.BootUntil) {
		return ""
	}
	return d.BootID
}

// rebindDeadline re-anchors the persisted lease deadline to the current boot's
// monotonic clock. It validates monotonic clock health with a single read
// BEFORE creating any file so a clock fault produces zero disk writes. It
// atomically replaces job-deadline and updates s.BootUntil in memory; the
// caller persists state under the same lock so (Nonce, Until) <-> BootID become
// consistent once published. If a crash happens between the deadline rename
// and state persist, leaseBoot's strict Nonce+Until check detects the torn
// state and triggers a fresh rebind instead of mixing old Until with new BootID.
func (v *vault) rebindDeadline(s *record, until time.Time) error {
	bid := nowBootID()
	if bid != "" {
		// Stateless single clock sample before creating any file: on clock
		// fault refuse with ErrMonoClockRead and zero disk writes. An explicit
		// past Until (deadline-inversion test injection) is still valid to
		// persist, but must be non-zero and sampled with a healthy clock.
		if _, err := sampleMonoNow(); err != nil {
			return err
		}
		if until.IsZero() {
			return ErrMonoClockRead
		}
	}
	d := deadlineRecord{s.Nonce, until, bid}
	raw, _ := json.Marshal(d)
	tmp := "deadline-" + randomID()
	if _, err := v.create(tmp, raw, 0600); err != nil {
		return err
	}
	if syscall.Renameat(v.fd(), tmp, v.fd(), deadlineName) != nil || syncAfterDirChange(v.dir) != nil {
		return denied
	}
	s.BootUntil = until
	return nil
}

func (v *vault) save(s record) error {
	return v.saveWithClock(s, nil)
}
func (v *vault) saveWithClock(s record, now func() time.Time) error {
	// Stateless pre-write clock health check (no package-level latch/depth):
	// on CLOCK_BOOTTIME read failure refuse BEFORE creating tmp state or
	// pending marker files so zero filesystem changes occur. Untagged
	// builds (nowBootID()=="") skip this guard entirely.
	if s.Phase != idle && nowBootID() != "" {
		if _, err := sampleMonoNow(); err != nil {
			return err
		}
	}
	if s.Phase == preparing {
		d := deadlineRecord{s.Nonce, s.BootUntil, nowBootID()}
		if prev, e := v.deadline(); e != nil || prev.Nonce != s.Nonce {
			raw, _ := json.Marshal(d)
			tmp := "deadline-" + randomID()
			if _, e := v.create(tmp, raw, 0600); e != nil {
				return e
			}
			if syscall.Renameat(v.fd(), tmp, v.fd(), deadlineName) != nil || syncAfterDirChange(v.dir) != nil {
				return denied
			}
		} else if !prev.Until.Equal(d.Until) {
			return denied
		}
	}
	s.Checksum = ""
	body, _ := json.Marshal(s)
	s.Checksum = digest(body)
	raw, e := json.Marshal(s)
	if e != nil {
		return e
	}
	tmp := "state-" + randomID()
	id, e := v.create(tmp, raw, 0600)
	if e != nil {
		return e
	}
	// A durable negative marker precedes publication. Readers cannot accept
	// even a byte-perfect visible witness while its Sync is pending or failed.
	pending := "pending-" + string(witness(id, raw))
	marker, e := v.create(pending, nil, 0600)
	if e != nil {
		return e
	}
	if e = syscall.Renameat(v.fd(), tmp, v.fd(), stateName); e != nil {
		v.remove(tmp, id, 0600)
		return e
	}
	// Publish a commit witness only after the directory entry is durable.
	if v.syncFault != nil && v.syncFault(s.Phase) != nil {
		return denied
	}
	if e = syncAfterDirChange(v.dir); e != nil {
		return e
	}
	if _, e = v.pin.WriteAt(witness(id, raw), 0); e != nil {
		return e
	}
	if v.witnessFault != nil && v.witnessFault(s.Phase) != nil {
		return denied
	}
	if e = v.pin.Sync(); e != nil {
		return e
	}
	// All data required to authorize access is already durable. Unlink is
	// the publication point. A lost unlink can only restore the veto, never
	// turn an unconfirmed write into an authorized one.
	f, got, err := v.open(pending, 0, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if got != marker {
		return denied
	}
	// Sync can outlast the job even if the watchdog has not polled.
	// Check the original deadline last, after all blocking verification.
	// Initialization and closed recovery states need no admission clock.
	// On clock read failure or torn/cross-domain deadline we refuse publication
	// (return non-nil error) WITHOUT unlinking pending and without rewriting
	// state/deadline files.
	if nowBootID() == "" {
		// Untagged path: exact legacy condition (nowBootID()=="" inside
		// bootLeaseExpired makes this identical to !now().Before(BootUntil)).
		if s.Phase != idle && s.Phase.open() && (now == nil || v.sealed(s) || bootLeaseExpired(now(), v.leaseBoot(s), s.BootUntil)) {
			return denied
		}
	} else if s.Phase != idle && s.Phase.open() {
		if v.sealed(s) {
			return denied
		}
		// Stateless FRESH checkpoint sample (never reuse a frozen or outer
		// clock value after blocking fsync work): on clock read failure return
		// ErrMonoClockRead without unlinking pending or advancing state.
		// Cross-boot/torn domains refuse publication here and are handled by
		// recover() rebind under lock. Untagged path above is unchanged.
		freshNow, err := sampleMonoNow()
		if err != nil {
			return fmt.Errorf("%w (saveWithClock publish check)", err)
		}
		lb := v.leaseBoot(s)
		if crossBoot, _ := leaseCrossDomain(lb); crossBoot {
			return denied
		}
		if !freshNow.Before(s.BootUntil) {
			return denied
		}
	}
	return syscall.Unlinkat(v.fd(), pending)
}
func witness(id fileID, b []byte) []byte {
	raw, _ := json.Marshal(id)
	return []byte(digest(append(raw, b...)))
}
func (v *vault) load() (record, error) {
	var s record
	b, id, e := v.read(stateName, 0600)
	mark, lock, err := v.read(lockName, 0600)
	if err != nil || lock != v.lockID || !bytes.Equal(mark, witness(id, b)) {
		return record{}, denied
	}
	if _, _, err := v.read("pending-"+string(mark), 0600); !errors.Is(err, syscall.ENOENT) {
		return record{}, denied
	}
	if e != nil || json.Unmarshal(b, &s) != nil {
		return record{}, denied
	}
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(b, canonical) || !s.valid() {
		return record{}, denied
	}
	sum := s.Checksum
	s.Checksum = ""
	body, _ := json.Marshal(s)
	if sum != digest(body) {
		return record{}, denied
	}
	if v.sealed(s) {
		s.Phase = manual
		if s.Job == "" {
			s.Job = s.ManualJob
		}
	}
	return s, nil
}

// A separate, monotonic veto can only restrict access. It never competes
// with the state writer or needs the wedged executor to release flock.
func (v *vault) sealed(s record) bool {
	if s.Job == "" && s.ManualJob == "" {
		return false
	}
	_, _, e := v.read("failed-"+s.Nonce, 0600)
	return !errors.Is(e, syscall.ENOENT)
}

// Supplied by the independent supervisor, never inferred from a missing vault.
type locator struct {
	Path       string
	Root, Lock fileID
	Job        string
}

func (v *vault) locate(job string) locator {
	var d syscall.Stat_t
	if syscall.Fstat(v.fd(), &d) != nil {
		return locator{}
	}
	return locator{v.dir.Name(), fileID{d.Dev, d.Ino}, v.lockID, job}
}
func (v *vault) close() { v.pin.Close(); v.dir.Close() }
func reopen(loc locator) (*vault, error) {
	dirFile, e := openConfinedDir(loc.Path)
	if e != nil {
		return nil, e
	}
	v := &vault{dir: dirFile, dev: loc.Root.Dev, lockID: loc.Lock}
	if v.locate(loc.Job) != loc {
		v.dir.Close()
		return nil, denied
	}
	pin, id, e := v.open(lockName, syscall.O_RDWR, 0600)
	if e != nil {
		v.dir.Close()
		return nil, e
	}
	v.pin = pin
	s, e := v.load()
	if e != nil || id != loc.Lock || s.Job != loc.Job {
		v.close()
		return nil, denied
	}
	return v, nil
}
