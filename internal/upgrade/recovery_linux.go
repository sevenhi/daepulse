package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sync"
	"syscall"
	"time"
)

var deferred = errors.New("recovery handed to later supervisor")

// managedPanelLifecycle is implemented ONLY by the production procd-backed env
// (prodRecoverEnv). Under procd the supervised daemon runs the installed binary
// at its fixed target path (e.g. /usr/bin/daepulse) — NOT a direct exec of the
// vault `panel` file — so its /proc/<pid>/exe inode is the on-disk target inode,
// while s.Live is synchronized to that installed inode. VM harness and test
// simulations do not implement this interface and keep vault inode == exe inode.
// managedHandoffPending tracks machines whose verifyLive durably persisted an
// open terminal phase and must perform managedRestartHandoff AFTER the caller
// releases vault LOCK_EX (never synchronously inside the flock-held section,
// which would deadlock the restarted panel's startup barrier / state.Open).
var managedHandoffPending sync.Map // map[*machine]string (end phase)

func (m *machine) deferManagedHandoff(end phase) {
	if _, ok := m.env.(managedPanelLifecycle); ok {
		managedHandoffPending.Store(m, string(end))
	}
}

func (m *machine) runPendingManagedHandoffPeek() (string, bool) {
	v, ok := managedHandoffPending.Load(m)
	if !ok {
		return "", false
	}
	s, _ := v.(string)
	return s, true
}

// runPendingManagedHandoff executes a deferred managed handoff. Caller MUST NOT
// hold vault LOCK_EX. Returns true when a handoff was pending (so callers such
// as RecoverInFlight do not spin after a handoff error/success).
func (m *machine) runPendingManagedHandoff() (bool, error) {
	_, ok := managedHandoffPending.LoadAndDelete(m)
	if !ok {
		return false, nil
	}
	ml, ok := m.env.(managedPanelLifecycle)
	if !ok {
		return true, nil
	}
	if err := ml.managedRestartHandoff(); err != nil {
		return true, err
	}
	m.gate.release()
	return true, nil
}

type managedPanelLifecycle interface {
	managedPanelExeID() (fileID, bool) // current on-disk managed binary inode (stat, no symlink follow)
	managedDiskSHAOK(proofSHA string) bool
	// managedRestartHandoff performs a controlled procd restart AFTER restricted
	// verification has durably persisted its open terminal phase, returning the
	// supervised process once it runs the installed managed binary again and is
	// healthy (normal routes restored).
	managedRestartHandoff() error
}

// panelLiveMatches reports whether vault "panel" inode id matches the live
// identity s.Live. Under procd-managed mode the supervised executable is the
// installed managed target inode (s.Live is synced to it after start); vault
// "panel" holds the same verified ELF bytes and must have digest == wantSHA.
// Non-managed envs require exact vault inode identity id == s.Live.
func (m *machine) panelLiveMatches(s record, id fileID) bool {
	if _, managed := m.env.(managedPanelLifecycle); managed {
		return m.managedLiveID(fileID{}) == s.Live
	}
	return id == s.Live
}

func (m *machine) managedLiveID(fallback fileID) fileID {
	if ml, ok := m.env.(managedPanelLifecycle); ok {
		if id, ok := ml.managedPanelExeID(); ok && id.Ino != 0 {
			return id
		}
	}
	return fallback
}

func (m *machine) syncLiveToManaged(s *record) {
	if ml, ok := m.env.(managedPanelLifecycle); ok {
		if id, ok := ml.managedPanelExeID(); ok && id.Ino != 0 {
			s.Live = id
		}
	}
}

func (m *machine) healthy(s record, p proof, original bool) bool {
	var first process
	for i := 0; i < 2; i++ {
		if i == 1 {
			m.env.advance(3 * time.Second)
		}
		o := m.env.observe()
		if !o.Panel.valid() || o.Panel.Boot != s.Base.Dae.Boot || !o.DaeHealthy || o.Base != s.Base || o.Listen != s.Base.Listen || o.Socket == 0 || !slices.Contains(o.Owned, o.Socket) || o.Exe != s.Live || o.SHA != p.SHA || o.Get == nil {
			return false
		}
		if original && o.Panel != s.Parent || !original && (o.Panel == s.Parent || o.Panel != s.Started) || i == 1 && o.Panel != first {
			return false
		}
		first = o.Panel
		data, id, e := m.v.read("panel", 0555)
		if e != nil || !m.panelLiveMatches(s, id) {
			return false
		}
		if ml, ok := m.env.(managedPanelLifecycle); ok && !ml.managedDiskSHAOK(p.SHA) {
			return false
		}
		web, e := p.check(m.releaseKeys(), data, "0.0.0", m.arch)
		if e != nil {
			return false
		}
		accessCode := 0
		if _, managed := m.env.(managedPanelLifecycle); managed {
			// Managed mode: process runs /usr/bin/daepulse (managed inode s.Live)
			// whereas vault "panel" keeps its own inode; protocol_linux.go's
			// access() checks vault inode == s.Live. Enforce identical restricted
			// route policy here directly against verified `web` and live `o`.
			accessCode = route("GET", "/api/health", false, web)
		} else {
			accessCode = m.access("GET", o.SHA, "/api/health", true, false)
		}
		if accessCode != 200 {
			return false
		}
		get := func(path string) reply {
			code := route("GET", path, false, web)
			if code == 423 {
				return reply{Code: 423}
			}
			r := o.Get(path)
			if r.Code != code {
				return reply{Code: 423}
			}
			return r
		}
		health := get("/api/health")
		var h struct{ Version string }
		if health.Code != 200 || json.Unmarshal(health.Body, &h) != nil || h.Version != p.Version {
			return false
		}
		for _, path := range []string{"/api/system/updates", "/api/overview", "/api/system/upgrade/status"} {
			if get(path).Code != 401 {
				return false
			}
		}
		if !webOK(web, get) {
			return false
		}
	}
	return true
}
func (m *machine) oldDisk(s record) bool {
	data, id, e := m.v.read("panel", 0555)
	if e != nil || id != s.Original {
		return false
	}
	_, e = s.Old.check(m.releaseKeys(), data, "0.0.0", m.arch)
	return e == nil
}
func (m *machine) fail(s *record) error {
	if e := m.persist(s, manual); e != nil {
		return e
	}
	return denied
}
func (m *machine) finishOld(s *record, p phase) error {
	if !m.oldDisk(*s) || !m.env.supervisedWithoutPendingStop() || !m.healthy(*s, s.Old, true) || !m.env.supervisedWithoutPendingStop() {
		if _, ferr := checkLeaseExpired(m.env.now, m.v.leaseBoot(*s), s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(s)
	}
	if e := m.finish(s, p); e != nil {
		return e
	}
	m.gate.release()
	return nil
}

// Only the living parent adjudicates pre-stop failure. Its observer and
// executor serialize on the same lock. A late ACK cannot revive a terminal job.
func (m *machine) observeParent(job string) error {
	l, e := m.v.lock()
	if e != nil {
		return e
	}
	defer l.Close()
	s, e := m.v.load()
	if e != nil || s.Job != job || !m.env.alive(s.Parent) {
		return denied
	}
	if s.Phase.open() && m.oldDisk(s) {
		m.gate.release()
		return nil
	}
	// Stateless per-checkpoint fresh clock sample: clock fault returns error
	// immediately with zero writes; untagged path samples env.now() live.
	lb := m.v.leaseBoot(s)
	expBoot, err := checkLeaseExpired(m.env.now, lb, s.BootUntil)
	if err != nil {
		return err
	}
	if !s.Phase.open() && expBoot {
		return m.fail(&s)
	}
	if s.Phase != armed || m.env.alive(s.Worker.Proc) {
		return busy
	}
	expUntil, err := checkLeaseExpired(m.env.now, lb, s.Until)
	if err != nil {
		return err
	}
	if expUntil {
		return m.finishOld(&s, timeout)
	}
	return m.finishOld(&s, dead)
}
func (m *machine) execute(a ack) error {
	l, e := m.v.lock()
	if e != nil {
		return e
	}
	locked := true
	defer func() {
		if locked {
			_ = l.Close()
		}
	}()
	execErr := m.executeLocked(a)
	if _, ok := m.env.(managedPanelLifecycle); ok {
		if _, pend := m.runPendingManagedHandoffPeek(); pend {
			// Release vault LOCK_EX BEFORE controlled procd restart handoff.
			_ = l.Close()
			locked = false
			if _, herr := m.runPendingManagedHandoff(); herr != nil {
				return herr
			}
		}
	}
	return execErr
}

func (m *machine) executeLocked(a ack) error {
	s, e := m.v.load()
	if e != nil || s.Phase != armed || s.Attempts != 0 || s.Worker != a.Worker || s.Job != a.Job || s.Nonce != a.Nonce || !m.ackOK(s, a.Worker) || !m.env.upgrader(a.Worker) {
		return denied
	}
	// Stateless checkpoint 1: fresh clock sample for Until / StopAfter.
	lb := m.v.leaseBoot(s)
	expU, cerr := checkLeaseExpired(m.env.now, lb, s.Until)
	if cerr != nil {
		return cerr
	}
	if expU {
		return busy
	}
	// StopAfter wait: untagged uses m.env.now() directly (mock clock, zero real
	// time.Now); tagged samples once via sampleMonoNow and propagates any clock
	// read error immediately (NEVER swallow EIO to skip StopAfter).
	if nowBootID() == "" {
		if wait := s.StopAfter.Sub(m.env.now()); wait > 0 {
			m.env.advance(wait)
		}
	} else {
		now, nerr := sampleMonoNow()
		if nerr != nil {
			return nerr
		}
		if wait := s.StopAfter.Sub(now); wait > 0 {
			m.env.advance(wait)
		}
	}
	// Re-read both signed artifacts from pinned identities immediately before stop.
	o := m.env.observe()
	origExeID := s.Original
	if _, ok := m.env.(managedPanelLifecycle); ok {
		origExeID = m.managedLiveID(origExeID)
	}
	if o.Panel != s.Parent || o.Exe != origExeID || o.SHA != s.Old.SHA {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(&s)
	}
	backup, _, e := m.boundBackup(s)
	if e != nil || backup.SHA != s.Old.SHA || !m.oldDisk(s) || !m.staged(s) {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.finishOld(&s, recovered)
	}
	// Checkpoint 2: fresh sample immediately before stop decision.
	crossBoot, _ := leaseCrossDomain(lb)
	exp, expErr := checkLeaseExpired(m.env.now, lb, s.BootUntil)
	if expErr != nil {
		return expErr
	}
	if m.v.sealed(s) || exp || crossBoot {
		// Only fail on a confirmed same-domain expiry, never on a mismatched
		// (torn/cross-domain) leaseBoot snapshot. Untagged crossBoot is false.
		if nowBootID() == "" || (!crossBoot && lb != "") {
			if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
				return ferr
			}
			return m.fail(&s)
		}
		return busy // cross-domain busy: NOT ErrVaultLockBusy
	}
	if !m.env.stop(s.Parent, 15*time.Second) || m.env.alive(s.Parent) || !m.env.quiet() {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.finishOld(&s, refused)
	}
	if e = m.point("stopped"); e != nil {
		return e
	}
	// Checkpoint 3 (post-stop, pre-persist switching): fresh clock sample so a
	// mid-flow clock fault or newly crossed lease deadline is caught BEFORE
	// committing switching. Untagged checkLeaseExpired has err == nil and m.persist
	// still applies the exact original untagged expiry branch below.
	expPost, postErr := checkLeaseExpired(m.env.now, lb, s.BootUntil)
	if postErr != nil {
		return postErr
	}
	if nowBootID() != "" && (m.v.sealed(s) || expPost) {
		if expPost {
			return m.fail(&s)
		}
		return busy
	}
	if e = m.persist(&s, switching); e != nil {
		return e
	}
	if _, _, err := m.boundBackup(s); err != nil || !m.env.quiet() || !m.oldDisk(s) || !m.staged(s) {
		return m.rollback(&s)
	}
	// Checkpoint 4: fresh pre-replace lease check.
	crossBoot, _ = leaseCrossDomain(lb)
	exp, expErr = checkLeaseExpired(m.env.now, lb, s.BootUntil)
	if expErr != nil {
		return expErr
	}
	if m.v.sealed(s) || exp || crossBoot {
		if nowBootID() == "" || (!crossBoot && lb != "") {
			if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
				return ferr
			}
			return m.fail(&s)
		}
		return busy
	}
	if e = m.replace(s.stage()); e != nil {
		return m.rollback(&s)
	}
	if e = m.point("swapped"); e != nil {
		return e
	}
	s.Live = m.managedLiveID(s.Stage)
	return m.verifyLive(&s, false, complete)
}
func (m *machine) replace(name string) error {
	if syscall.Renameat(m.v.fd(), name, m.v.fd(), "panel") != nil {
		return denied
	}
	return syncAfterDirChange(m.v.dir)
}
func (m *machine) verifyLive(s *record, old bool, end phase) error {
	// Fresh stateless clock health guard before verifyLive's m.persist.
	if _, err := checkLeaseExpired(m.env.now, m.v.leaseBoot(*s), s.BootUntil); err != nil {
		return err
	}
	p, phase := s.Next, verifying
	if !old && s.Action == "rollback" {
		phase, end = restoring, rolled
	}
	if old {
		p, phase = s.Old, restoring
	}
	if e := m.persist(s, phase); e != nil {
		return e
	}
	data, id, e := m.v.read("panel", 0555)
	_, managed := m.env.(managedPanelLifecycle)
	if e == nil && (id == s.Live || (managed && m.managedLiveID(s.Live) == s.Live)) {
		// Probe clock health before startChecked's boolean v.save so an EIO
		// inside save is never silently converted into rollback/fail.
		if _, err := checkLeaseExpired(m.env.now, m.v.leaseBoot(*s), s.BootUntil); err != nil {
			return err
		}
		if _, e = p.check(m.releaseKeys(), data, "0.0.0", m.arch); e == nil && m.startChecked(s, p, id) {
			if managed {
				// Managed only: record installed target inode in s.Live.
				// Non-managed path performs ZERO extra save here (PR #12 order).
				m.syncLiveToManaged(s)
				if m.v.save(*s) != nil {
					return denied
				}
			}
			if m.healthy(*s, p, false) {
				if e = m.finish(s, end); e != nil {
					return e
				}
				if _, managed := m.env.(managedPanelLifecycle); managed {
					// Open terminal phase is durably persisted above (finish ->
					// persist(end)), but the caller still holds vault LOCK_EX.
					// Defer managedRestartHandoff to the outer lock-free boundary
					// (execute / recover / stepRecoverOnce after unlock) so the
					// restarted panel's startup barrier can acquire LOCK_SH and
					// open normal business routes without cross-process deadlock.
					m.deferManagedHandoff(end)
					return nil
				}
				m.gate.release()
				return nil
			}
		}
	}
	if old {
		return m.fail(s)
	}
	return m.rollback(s)
}
func (m *machine) rollback(s *record) error {
	// Stateless fresh checkpoint at entry (and on every nested call from
	// recover): clock fault returns error immediately without writing rolling.
	lb := m.v.leaseBoot(*s)
	if _, cerr := checkLeaseExpired(m.env.now, lb, s.BootUntil); cerr != nil {
		return cerr
	}
	if e := m.persist(s, rolling); e != nil {
		return e
	}
	p, data, e := m.boundBackup(*s)
	if e != nil || p.SHA != s.Old.SHA || p.Version != s.Old.Version {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(s)
	}
	exp, expErr := checkLeaseExpired(m.env.now, lb, s.BootUntil)
	if expErr != nil {
		return expErr
	}
	if m.v.sealed(*s) || exp || !m.ownedDisk(*s) {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(s)
	}
	if !m.env.quiet() {
		o := m.env.observe()
		stageExeID := s.Stage
		if _, ok := m.env.(managedPanelLifecycle); ok {
			stageExeID = m.managedLiveID(stageExeID)
		}
		if !s.Started.valid() || o.Panel != s.Started || o.Exe != stageExeID || o.SHA != s.Next.SHA || !m.env.stop(s.Started, 15*time.Second) || !m.env.quiet() {
			if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
				return ferr
			}
			return m.fail(s)
		}
	}
	if !m.env.quiet() {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(s)
	}
	_, _, e = m.v.read("panel", 0555)
	if e != nil && !errors.Is(e, syscall.ENOENT) {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(s)
	}
	name := "restore-" + randomID()
	id, e := m.v.create(name, data, 0555)
	if e != nil {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(s)
	}
	s.Restore = id
	if serr := m.v.save(*s); serr != nil {
		if errors.Is(serr, ErrMonoClockRead) {
			// Clock read fault inside save: propagate verbatim, NEVER m.fail.
			return serr
		}
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(s)
	}
	// Fresh post-create/post-fsync checkpoint before replacing panel.
	exp2, exp2Err := checkLeaseExpired(m.env.now, m.v.leaseBoot(*s), s.BootUntil)
	if exp2Err != nil {
		return exp2Err
	}
	if _, _, err := m.boundBackup(*s); err != nil || m.point("restore-created:"+name) != nil || !m.env.quiet() || !m.ownedDisk(*s) || m.v.sealed(*s) || exp2 || !m.restoreOK(*s, name) || m.replace(name) != nil {
		if _, ferr := checkLeaseExpired(m.env.now, m.v.leaseBoot(*s), s.BootUntil); ferr != nil {
			return ferr
		}
		m.v.remove(name, id, 0555)
		return m.fail(s)
	}
	s.Live = m.managedLiveID(id)
	if e = m.point("restored"); e != nil {
		return e
	}
	return m.verifyLive(s, true, rolled)
}

func (m *machine) restoreOK(s record, name string) bool {
	raw, id, e := m.v.read(name, 0555)
	if e != nil || id != s.Restore {
		return false
	}
	_, e = s.Old.check(m.releaseKeys(), raw, "0.0.0", m.arch)
	return e == nil
}

// A separate S96/watchdog tick may seal an exhausted job, even when the
// last process was killed without running a defer. No automatic unlock.
func (m *machine) watch() error {
	l, e := m.v.lock()
	if errors.Is(e, busy) {
		s, err := m.v.load()
		if err != nil {
			d, e := m.v.deadline()
			if e != nil {
				return busy
			}
			s = record{Nonce: d.Nonce, BootUntil: d.Until, Phase: boot, Job: "pending"}
		}
		if s.Phase.open() {
			return busy
		}
		lb := m.v.leaseBoot(s)
		if nowBootID() == "" {
			// Untagged legacy behavior preserved exactly (live env.now()).
			now := m.env.now()
			if !s.Phase.open() && !now.Before(s.BootUntil) {
				if _, werr := m.v.create("failed-"+s.Nonce, []byte(manual), 0600); werr != nil && !m.v.sealed(s) {
					return busy
				}
				return denied
			}
			return busy
		}
		// Tagged: stateless fresh sample BEFORE creating failed-<nonce>.
		expired, gerr := checkLeaseExpired(m.env.now, lb, s.BootUntil)
		if gerr != nil {
			return gerr
		}
		crossBoot, torn := leaseCrossDomain(lb)
		if !s.Phase.open() && !crossBoot && expired {
			if _, werr := m.v.create("failed-"+s.Nonce, []byte(manual), 0600); werr != nil && !m.v.sealed(s) {
				return busy
			}
			return denied
		}
		_ = torn
		return busy
	}
	if e != nil {
		return e
	}
	defer l.Close()
	s, e := m.v.load()
	if e != nil {
		return e
	}
	if s.Phase.open() {
		return nil
	}
	if s.Phase == manual {
		return denied
	}
	// Stateless fresh clock check BEFORE any m.fail (including Attempts>=3):
	// clock fault returns ErrMonoClockRead with zero writes and no latch state.
	lb := m.v.leaseBoot(s)
	expired, gerr := checkLeaseExpired(m.env.now, lb, s.BootUntil)
	if gerr != nil {
		return gerr
	}
	if s.Attempts >= 3 && !m.env.alive(s.Worker.Proc) {
		return m.fail(&s)
	}
	if nowBootID() == "" {
		// Untagged legacy semantics (expired == !env.now().Before(BootUntil)).
		if expired {
			return m.fail(&s)
		}
		return busy
	}
	crossBoot, torn := leaseCrossDomain(lb)
	if torn {
		// Torn/unbound domain: leave to recover() rebind without expiry.
		return ErrTornLeaseDomain
	}
	if crossBoot {
		return busy // cross-boot busy: NOT ErrVaultLockBusy
	}
	if expired {
		return m.fail(&s)
	}
	return busy
}

// S95 registers a durable owner and yields immediately if dae is not
// ready. A later tick may resume the same owner without spending a new try.
func (m *machine) recover(job string, x executor) error {
	l, e := m.v.lock()
	if e != nil {
		return e
	}
	locked := true
	defer func() {
		if locked {
			_ = l.Close()
		}
	}()
	rerr := m.recoverUnderLock(job, x)
	if _, ok := m.env.(managedPanelLifecycle); ok {
		if pv, _ := managedHandoffPending.Load(m); pv != nil {
			// Release vault LOCK_EX before running managed restart handoff.
			_ = l.Close()
			locked = false
			_, herr := m.runPendingManagedHandoff()
			if rerr == nil || errors.Is(rerr, deferred) || errors.Is(rerr, busy) {
				return herr
			}
		}
	}
	return rerr
}

// recoverUnderLock runs the recover state transition with the caller ALREADY
// holding the exclusive vault lock continuously (so caller-side job/nonce
// pre-verification, recovery and seal writes share ONE single lock section
// without re-acquiring flock on a separate open file description).
func (m *machine) recoverUnderLock(job string, x executor) error {
	s, e := m.v.load()
	if e != nil || s.Job != job || s.Phase == manual {
		return denied
	}
	if s.Phase.open() {
		return nil
	}
	base, ready := m.env.baseline()
	// Stateless fresh clock check at recover entry: clock fault returns err
	// immediately (never m.fail, never rebind, never persist). Untagged path
	// samples m.env.now() live with err == nil.
	lb := m.v.leaseBoot(s)
	expEntry, gerr := checkLeaseExpired(m.env.now, lb, s.BootUntil)
	if gerr != nil {
		return gerr
	}
	crossBoot := false
	var rebindUntil time.Time
	if nowBootID() != "" {
		cb, _ := leaseCrossDomain(lb)
		if cb {
			crossBoot = true
			sampleNow, serr := sampleMonoNow()
			if serr != nil {
				return serr
			}
			rebindUntil = sampleNow.Add(60 * time.Second)
		}
	} else if !s.Phase.open() && expEntry {
		// Untagged legacy wall-clock expiry semantics.
		return m.fail(&s)
	}
	if x.Proc.Boot != base.Dae.Boot || !x.valid() || !m.env.upgrader(x) {
		return denied
	}
	resume := s.Phase == boot && s.Worker == x
	if !resume {
		if m.env.alive(s.Worker.Proc) || slices.Contains(s.History, x.id()) {
			return busy
		}
		if (s.Phase == armed || s.Phase == prepared || s.Phase == preparing) && m.env.alive(s.Parent) {
			return busy
		}
		if s.Attempts >= 3 {
			if _, ferr := checkLeaseExpired(m.env.now, m.v.leaseBoot(s), s.BootUntil); ferr != nil {
				return ferr
			}
			return m.fail(&s)
		}
		// Refuse untrusted links before publishing a replacement owner.
		if _, _, err := m.v.read("panel", 0555); err != nil && !errors.Is(err, syscall.ENOENT) {
			return m.fail(&s)
		}
		if s.Phase != boot {
			s.Resume = s.Phase
		}
		s.Attempts++
		s.Worker = x
		s.History = append(s.History, x.id())

		if crossBoot {
			// Reboot crossed boot_id: bind the recovery lease to this boot's
			// CLOCK_BOOTTIME instead of comparing old monotonic timestamps.
			if e = m.v.rebindDeadline(&s, rebindUntil); e != nil {
				return e
			}
		}
		// Fresh pre-persist checkpoint after any rebind / slow history work.
		lb = m.v.leaseBoot(s)
		expPre, preErr := checkLeaseExpired(m.env.now, lb, s.BootUntil)
		if preErr != nil {
			return preErr
		}
		if nowBootID() == "" && !s.Phase.open() && expPre {
			return m.fail(&s)
		}
		if e = m.persist(&s, boot); e != nil {
			return e
		}
	} else if crossBoot {
		if e = m.v.rebindDeadline(&s, rebindUntil); e != nil {
			return e
		}
		if _, ferr := checkLeaseExpired(m.env.now, m.v.leaseBoot(s), s.BootUntil); ferr != nil {
			return ferr
		}
		if e = m.persist(&s, s.Phase); e != nil {
			return e
		}
	}

	lb = m.v.leaseBoot(s)
	exp3, exp3Err := checkLeaseExpired(m.env.now, lb, s.BootUntil)
	if exp3Err != nil {
		return exp3Err
	}
	if nowBootID() == "" {
		if exp3 {
			return m.fail(&s)
		}
	} else {
		_, torn := leaseCrossDomain(lb)
		if torn {
			return ErrTornLeaseDomain
		}
		if exp3 {
			return m.fail(&s)
		}
	}
	if !ready {
		return deferred
	}
	if !base.valid() || base.Config != s.Base.Config || base.Listen != s.Base.Listen {
		if _, ferr := checkLeaseExpired(m.env.now, lb, s.BootUntil); ferr != nil {
			return ferr
		}
		return m.fail(&s)
	}
	if base.Dae.Boot == s.Base.Dae.Boot && base.Dae != s.Base.Dae {
		// Drift disqualifies the update. Pin the independently healthy daemon
		// only for restoring the signed old image with unchanged configuration.
		s.Base = base
		return m.rollback(&s)
	}
	s.Base = base
	data, id, e := m.v.read("panel", 0555)
	if e == nil && id == s.Restore && digest(data) == s.Old.SHA {
		s.Live = m.managedLiveID(id)
		return m.verifyLive(&s, true, rolled)
	}
	if s.Resume == rolling || s.Resume == restoring && s.Live != s.Stage && m.managedLiveID(s.Live) != s.Stage {
		return m.rollback(&s)
	}
	if e == nil && id == s.Stage && digest(data) == s.Next.SHA {
		s.Live = m.managedLiveID(id)
		return m.verifyLive(&s, false, complete)
	}
	if m.oldDisk(s) {
		s.Live = m.managedLiveID(s.Original)
		return m.verifyLive(&s, true, recovered)
	}
	return m.rollback(&s)
}

// S96 startup tick. A supervised caller retries busy only until its
// independent deadline. A verifying instance uses access without flock.
func (m *machine) startup(expected proof, deadline time.Time) error {
	if !m.env.now().Before(deadline) || !managed(expected.Version) {
		return denied
	}
	l, e := m.v.lock()
	if e != nil {
		return e
	}
	defer l.Close()
	s, e := m.v.load()
	if e != nil || s.Phase == manual {
		return denied
	}
	if !s.Phase.open() {
		if s.Attempts >= 3 && !m.env.alive(s.Worker.Proc) {
			return m.fail(&s)
		}
		return busy
	}
	data, id, e := m.v.read("panel", 0555)
	if e != nil {
		return denied
	}
	if _, e = expected.check(m.releaseKeys(), data, "0.0.0", m.arch); e != nil {
		return denied
	}
	if !m.env.quiet() {
		o := m.env.observe()
		expExeID := id
		if _, ok := m.env.(managedPanelLifecycle); ok {
			expExeID = m.managedLiveID(id)
		}
		if o.Exe != expExeID || o.SHA != expected.SHA {
			return denied
		}
		return nil
	}
	if !m.env.start(expected, id) {
		return denied
	}
	return nil
}

func (m *machine) boundBackup(s record) (proof, []byte, error) {
	raw, _, e := m.v.read(s.backup()+".json", 0600)
	var md metadata
	if e != nil || json.Unmarshal(raw, &md) != nil || md.Job != s.Job || md.Original != s.Original || md.Copy != s.Backup || !reflect.DeepEqual(md.Old, s.Old) {
		return proof{}, nil, denied
	}
	data, id, e := m.v.read(s.backup(), 0555)
	if e != nil || id != s.Backup {
		return proof{}, nil, denied
	}
	_, e = s.Old.check(m.releaseKeys(), data, "0.0.0", m.arch)
	return s.Old, data, e
}
func (m *machine) ownedDisk(s record) bool {
	_, id, e := m.v.read("panel", 0555)
	return errors.Is(e, syscall.ENOENT) || e == nil && (id == s.Stage || id == s.Original || id == s.Restore || id == s.Live)
}
func (m *machine) startChecked(s *record, p proof, id fileID) bool {
	if !m.env.quiet() && (!s.Started.valid() || s.Started != m.env.instance()) {
		return false
	}
	if !m.env.start(p, id) {
		return false
	}
	s.Started = m.env.instance()
	return s.Started.valid() && m.v.save(*s) == nil && m.point("started") == nil
}

// Independent observer runs outside the executor. The supervisor supplies
// cancellation for shutdown. Contention is retried without renewing the job.
func (m *machine) supervise(ctx context.Context) error {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			if e := m.watch(); !errors.Is(e, busy) {
				return e
			}
		}
	}
}
