package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"syscall"
	"time"
)

var deferred = errors.New("recovery handed to later supervisor")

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
		if e != nil || id != s.Live {
			return false
		}
		web, e := p.check(m.recoveryKeys, data, "0.0.0", m.arch)
		if e != nil {
			return false
		}
		if m.access("GET", o.SHA, "/api/health", true, false) != 200 {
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
	_, e = s.Old.check(m.recoveryKeys, data, "0.0.0", m.arch)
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
	// Single monotonic sample governs all deadline comparisons in this call.
	// Clock fault returns immediately before any m.fail / finishOld write.
	beginClockOp()
	defer endClockOp()
	sample, _, err := entryMonoSample(m.env.now)
	if err != nil {
		return err
	}
	defer pinOperationNow(m, sample)()
	if !s.Phase.open() {
		exp, _ := compareLeaseAt(sample, m.v.leaseBoot(s), s.BootUntil)
		if exp {
			return m.fail(&s)
		}
	}
	if s.Phase != armed || m.env.alive(s.Worker.Proc) {
		return busy
	}
	if !sample.Before(s.Until) {
		return m.finishOld(&s, timeout)
	}
	return m.finishOld(&s, dead)
}
func (m *machine) execute(a ack) error {
	l, e := m.v.lock()
	if e != nil {
		return e
	}
	defer l.Close()
	s, e := m.v.load()
	if e != nil || s.Phase != armed || s.Attempts != 0 || s.Worker != a.Worker || s.Job != a.Job || s.Nonce != a.Nonce || !m.ackOK(s, a.Worker) || !m.env.upgrader(a.Worker) {
		return denied
	}
	// Single monotonic sample: never call clockFaultGuard and then re-read
	// m.env.now() to judge deadlines. err != nil returns with zero writes.
	beginClockOp()
	defer endClockOp()
	sample, _, cerr := entryMonoSample(m.env.now)
	if cerr != nil {
		return cerr
	}
	defer pinOperationNow(m, sample)()
	if !sample.Before(s.Until) {
		return busy
	}
	if wait := s.StopAfter.Sub(sample); wait > 0 {
		m.env.advance(wait)
	}
	// Re-read both signed artifacts from pinned identities immediately before stop.
	o := m.env.observe()
	if o.Panel != s.Parent || o.Exe != s.Original || o.SHA != s.Old.SHA {
		return m.fail(&s)
	}
	backup, _, e := m.boundBackup(s)
	if e != nil || backup.SHA != s.Old.SHA || !m.oldDisk(s) || !m.staged(s) {
		return m.finishOld(&s, recovered)
	}
	if clockOpFaultLatched() {
		return ErrMonoClockRead
	}
	lb := m.v.leaseBoot(s)
	exp, cd := compareLeaseAt(sample, lb, s.BootUntil)
	if m.v.sealed(s) || exp || cd {
		// Only fail on a confirmed same-domain expiry, never on a mismatched
		// (torn/cross-domain) leaseBoot snapshot. Untagged cd is always false.
		if nowBootID() == "" || (lb != "" && lb == nowBootID() && !cd) {
			return m.fail(&s)
		}
		return busy
	}
	if !m.env.stop(s.Parent, 15*time.Second) || m.env.alive(s.Parent) || !m.env.quiet() {
		return m.finishOld(&s, refused)
	}
	if e = m.point("stopped"); e != nil {
		return e
	}
	if e = m.persist(&s, switching); e != nil {
		return e
	}
	if _, _, err := m.boundBackup(s); err != nil || !m.env.quiet() || !m.oldDisk(s) || !m.staged(s) {
		return m.rollback(&s)
	}
	if clockOpFaultLatched() {
		return ErrMonoClockRead
	}
	lb = m.v.leaseBoot(s)
	exp, cd = compareLeaseAt(sample, lb, s.BootUntil)
	if m.v.sealed(s) || exp || cd {
		if nowBootID() == "" || (lb != "" && lb == nowBootID() && !cd) {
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
	s.Live = s.Stage
	return m.verifyLive(&s, false, complete)
}
func (m *machine) replace(name string) error {
	if syscall.Renameat(m.v.fd(), name, m.v.fd(), "panel") != nil {
		return denied
	}
	return syncAfterDirChange(m.v.dir)
}
func (m *machine) verifyLive(s *record, old bool, end phase) error {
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
	if e == nil && id == s.Live {
		if _, e = p.check(m.recoveryKeys, data, "0.0.0", m.arch); e == nil && m.startChecked(s, p, id) && m.healthy(*s, p, false) {
			if e = m.finish(s, end); e != nil {
				return e
			}
			m.gate.release()
			return nil
		}
	}
	if old {
		return m.fail(s)
	}
	return m.rollback(s)
}
func (m *machine) rollback(s *record) error {
	beginClockOp()
	defer endClockOp()
	sample, _, cerr := entryMonoSample(m.env.now)
	if cerr != nil {
		return cerr
	}
	defer pinOperationNow(m, sample)()
	if e := m.persist(s, rolling); e != nil {
		return e
	}
	p, data, e := m.boundBackup(*s)
	if e != nil || p.SHA != s.Old.SHA || p.Version != s.Old.Version {
		return m.fail(s)
	}
	exp, _ := compareLeaseAt(sample, m.v.leaseBoot(*s), s.BootUntil)
	if clockOpFaultLatched() {
		return ErrMonoClockRead
	}
	if m.v.sealed(*s) || exp || !m.ownedDisk(*s) {
		return m.fail(s)
	}
	if !m.env.quiet() {
		o := m.env.observe()
		if !s.Started.valid() || o.Panel != s.Started || o.Exe != s.Stage || o.SHA != s.Next.SHA || !m.env.stop(s.Started, 15*time.Second) || !m.env.quiet() {
			return m.fail(s)
		}
	}
	if !m.env.quiet() {
		return m.fail(s)
	}
	_, _, e = m.v.read("panel", 0555)
	if e != nil && !errors.Is(e, syscall.ENOENT) {
		return m.fail(s)
	}
	name := "restore-" + randomID()
	id, e := m.v.create(name, data, 0555)
	if e != nil {
		return m.fail(s)
	}
	s.Restore = id
	if m.v.save(*s) != nil {
		return m.fail(s)
	}
	exp2, _ := compareLeaseAt(sample, m.v.leaseBoot(*s), s.BootUntil)
	if _, _, err := m.boundBackup(*s); err != nil || m.point("restore-created:"+name) != nil || !m.env.quiet() || !m.ownedDisk(*s) || m.v.sealed(*s) || exp2 || clockOpFaultLatched() || !m.restoreOK(*s, name) || m.replace(name) != nil {
		if clockOpFaultLatched() {
			return ErrMonoClockRead
		}
		m.v.remove(name, id, 0555)
		return m.fail(s)
	}
	s.Live = id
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
	_, e = s.Old.check(m.recoveryKeys, raw, "0.0.0", m.arch)
	return e == nil
}

// A separate S96/watchdog tick may seal an exhausted job, even when the
// last process was killed without running a defer. No automatic unlock.
func (m *machine) watch() error {
	l, e := m.v.lock()
	if e == busy {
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
		// Single-sample monotonic clock check BEFORE creating failed-<nonce>.
		// Clock faults return an explicit error with zero filesystem writes;
		// cross-domain or torn (lb == "") leases are NOT sealed here.
		lb := m.v.leaseBoot(s)
		now, _, gerr := entryMonoSample(m.env.now)
		if nowBootID() == "" {
			// Untagged legacy behavior preserved exactly.
			if !s.Phase.open() && !now.Before(s.BootUntil) {
				if _, werr := m.v.create("failed-"+s.Nonce, []byte(manual), 0600); werr != nil && !m.v.sealed(s) {
					return busy
				}
				return denied
			}
			return busy
		}
		if gerr != nil {
			return gerr
		}
		expired, crossDomain := compareLeaseAt(now, lb, s.BootUntil)
		if !s.Phase.open() && !crossDomain && expired {
			if _, werr := m.v.create("failed-"+s.Nonce, []byte(manual), 0600); werr != nil && !m.v.sealed(s) {
				return busy
			}
			return denied
		}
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
	// One sample BEFORE any m.fail (including Attempts>=3 expiry): clock read
	// failure must return error without writing failed_manual_required.
	beginClockOp()
	defer endClockOp()
	lb := m.v.leaseBoot(s)
	now, isMonoW, gerr := entryMonoSample(m.env.now)
	if gerr != nil {
		return gerr
	}
	if isMonoW {
		defer pinOperationNow(m, now)()
	}
	if s.Attempts >= 3 && !m.env.alive(s.Worker.Proc) {
		return m.fail(&s)
	}
	if nowBootID() == "" {
		if !now.Before(s.BootUntil) {
			return m.fail(&s)
		}
		return busy
	}
	expired, crossDomain := compareLeaseAt(now, lb, s.BootUntil)
	if crossDomain {
		if lb == "" {
			// Torn/unbound domain: leave to recover() rebind without expiry.
			return ErrTornLeaseDomain
		}
		return busy
	}
	if !crossDomain && expired {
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
	defer l.Close()
	s, e := m.v.load()
	if e != nil || s.Job != job || s.Phase == manual {
		return denied
	}
	if s.Phase.open() {
		return nil
	}
	base, ready := m.env.baseline()
	// ONE monotonic sample governs lease check, rebind target and post-persist
	// check for the entire recover() call. Clock faults return immediately.
	beginClockOp()
	defer endClockOp()
	sampleNow, isMono, gerr := entryMonoSample(m.env.now)
	if gerr != nil {
		return gerr
	}
	defer pinOperationNow(m, sampleNow)()
	var rebindUntil time.Time
	crossBoot := false
	if isMono {
		lb := m.v.leaseBoot(s)
		_, crossDomain := compareLeaseAt(sampleNow, lb, s.BootUntil)
		if crossDomain || lb != nowBootID() {
			crossBoot = true
			rebindUntil = sampleNow.Add(60 * time.Second)
		}
	} else if !s.Phase.open() && !sampleNow.Before(s.BootUntil) {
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
		if e = m.persist(&s, boot); e != nil {
			return e
		}
	} else if crossBoot {
		if e = m.v.rebindDeadline(&s, rebindUntil); e != nil {
			return e
		}
		if e = m.persist(&s, s.Phase); e != nil {
			return e
		}
	}

	if clockOpFaultLatched() {
		return ErrMonoClockRead
	}
	if nowBootID() == "" {
		if !sampleNow.Before(s.BootUntil) {
			return m.fail(&s)
		}
	} else {
		lb := m.v.leaseBoot(s)
		exp3, cd3 := compareLeaseAt(sampleNow, lb, s.BootUntil)
		if cd3 {
			return ErrTornLeaseDomain
		}
		if !cd3 && exp3 {
			return m.fail(&s)
		}
	}
	if !ready {
		return deferred
	}
	if !base.valid() || base.Config != s.Base.Config || base.Listen != s.Base.Listen {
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
		s.Live = id
		return m.verifyLive(&s, true, rolled)
	}
	if s.Resume == rolling || s.Resume == restoring && s.Live != s.Stage {
		return m.rollback(&s)
	}
	if e == nil && id == s.Stage && digest(data) == s.Next.SHA {
		s.Live = id
		return m.verifyLive(&s, false, complete)
	}
	if m.oldDisk(s) {
		s.Live = s.Original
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
	if _, e = expected.check(m.recoveryKeys, data, "0.0.0", m.arch); e != nil {
		return denied
	}
	if !m.env.quiet() {
		o := m.env.observe()
		if o.Exe != id || o.SHA != expected.SHA {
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
	_, e = s.Old.check(m.recoveryKeys, data, "0.0.0", m.arch)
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
			if e := m.watch(); e != busy {
				return e
			}
		}
	}
}
