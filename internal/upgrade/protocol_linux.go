package upgrade

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"sync"
	"syscall"
	"time"
)

// No real system adapter or exported execution entry point. All observations
// and actions below belong to an isolated simulation and its virtual clock.
type phase string

const (
	idle      phase = "idle"
	preparing phase = "preparing"
	prepared  phase = "prepared"
	armed     phase = "armed"
	switching phase = "switching"
	verifying phase = "verifying"
	rolling   phase = "rolling_back"
	restoring phase = "rollback_verifying"
	boot      phase = "boot_recovering"
	complete  phase = "completed"
	rolled    phase = "rolled_back"
	manual    phase = "failed_manual_required"
	dead      phase = "aborted_executor_exited"
	armFailed phase = "aborted_arm_failed"
	timeout   phase = "aborted_lock_timeout"
	refused   phase = "aborted_parent_not_stopped"
	recovered phase = "aborted_recovered"
)

func (p phase) open() bool {
	switch p {
	case idle, complete, rolled, dead, armFailed, timeout, refused, recovered:
		return true
	}
	return false
}

type process struct {
	Boot       string
	PID, Ticks int64
}

func (p process) valid() bool { return p.Boot != "" && p.PID > 0 && p.Ticks > 0 }

type baseline struct {
	Dae    process
	Config [4]string
	Listen string
}

func (b baseline) valid() bool {
	for _, h := range b.Config {
		if !hex64.MatchString(h) {
			return false
		}
	}
	_, port, e := net.SplitHostPort(b.Listen)
	return b.Dae.valid() && e == nil && port != ""
}

type proof struct {
	Raw, Sig             []byte
	Version, SHA, Commit string
}

func (p proof) check(keys []ed25519.PublicKey, data []byte, current, arch string) (map[string]string, error) {
	if !managed(p.Version) {
		return nil, denied
	}
	id, e := recheck(keys, Bundle{p.Raw, p.Sig, data}, "v"+p.Version, current, "linux", arch)
	if e != nil {
		return nil, e
	}
	var m manifest
	if json.Unmarshal(p.Raw, &m) != nil || m.Schema != 2 || id.SHA256 != p.SHA || id.BuildRevision != p.Commit {
		return nil, denied
	}
	return m.Web, nil
}
func managed(version string) bool {
	return version == "0.4.0" || newer(version, "0.4.0") || len(version) > 6 && version[:6] == "0.4.0+" && identifiers(version) != nil
}

type executor struct {
	Proc process
	UUID string
}

func (x executor) id() string { return fmt.Sprintf("%d:%d:%s", x.Proc.PID, x.Proc.Ticks, x.UUID) }

var identifier = regexp.MustCompile("^[0-9a-f]{32}$")

func (x executor) valid() bool { return x.Proc.valid() && identifier.MatchString(x.UUID) }

type ack struct {
	Job, Nonce string
	Worker     executor
}
type record struct {
	Started            process
	Restore            fileID
	Checksum           string
	Phase, Resume      phase
	Job, Nonce, Action string
	// ManualJob retains the failed job identity across the power-loss window
	// between persisting clean idle and unlinking failed-<nonce>.
	ManualJob                          string `json:"manual_job,omitempty"`
	Worker                             executor
	History                            []string
	Attempts                           int
	Parent                             process
	Until, StopAfter, BootUntil        time.Time
	Base                               baseline
	Old, Next                          proof
	Original, Stage, Ack, Backup, Live fileID
}

func (s record) valid() bool {
	if s.Phase == idle {
		if s.Job != "" {
			return false
		}
		if s.ManualJob != "" {
			return identifier.MatchString(s.ManualJob) && identifier.MatchString(s.Nonce)
		}
		return true
	}
	if !identifier.MatchString(s.Job) || !identifier.MatchString(s.Nonce) || s.Attempts < 0 || s.Attempts > 3 || !s.Parent.valid() || !s.Base.valid() || !managed(s.Old.Version) || !managed(s.Next.Version) || s.Original.Ino == 0 || !hex64.MatchString(s.Old.SHA) || !hex64.MatchString(s.Next.SHA) {
		return false
	}
	switch s.Phase {
	case preparing, prepared, armed, switching, verifying, rolling, restoring, boot, manual:
		return true
	}
	return s.Phase.open()
}
func (s record) stage() string   { return "new-" + s.Job }
func (s record) backup() string  { return "backup-" + s.Job }
func (s record) ackName() string { return "handoff." + s.Job + ".ack" }

type binding struct{ Session, Action, Target, Current, Job, BackupSHA string }
type ticket struct {
	Binding binding
	Until   time.Time
}
type gate struct {
	mu      sync.Mutex
	closed  bool
	active  int
	drained chan struct{}
	tokens  map[string]ticket
}

func (g *gate) issue(b binding, now time.Time) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.tokens == nil {
		g.tokens = make(map[string]ticket)
	}
	for k, v := range g.tokens {
		if !now.Before(v.Until) {
			delete(g.tokens, k)
		}
	}
	k := randomID()
	g.tokens[k] = ticket{b, now.Add(5 * time.Minute)}
	return k
}
func (g *gate) consume(k string, b binding, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, ok := g.tokens[k]
	delete(g.tokens, k)
	return ok && v.Binding == b && now.Before(v.Until) && b.Session != "" && identifier.MatchString(b.Job)
}
func (g *gate) release() { g.mu.Lock(); g.closed = false; g.mu.Unlock() }
func (g *gate) drain(ctx context.Context) bool {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return false
	}
	g.closed = true
	if g.active == 0 {
		g.mu.Unlock()
		return true
	}
	ch := make(chan struct{})
	g.drained = ch
	g.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	select {
	case <-ctx.Done():
		g.release()
		return false
	case <-ch:
		return true
	}
}
func (m *machine) enter() (func(), error) {
	g := &m.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	lease, err := m.v.acquire(syscall.LOCK_SH)
	if err != nil {
		return nil, busy
	}
	s, e := m.v.load()
	if g.closed || e != nil || !s.Phase.open() {
		lease.Close()
		return nil, busy
	}
	g.active++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		lease.Close()
		g.active--
		if g.active == 0 && g.drained != nil {
			close(g.drained)
			g.drained = nil
		}
	}, nil
}

type sample struct {
	Panel      process
	Listen     string
	Socket     uint64
	Owned      []uint64
	Exe        fileID
	SHA        string
	Base       baseline
	DaeHealthy bool
	Get        func(string) reply
}
type environment interface {
	now() time.Time
	advance(time.Duration)
	alive(process) bool
	upgrader(executor) bool
	launch(string, string) ack
	stop(process, time.Duration) bool
	quiet() bool
	supervisedWithoutPendingStop() bool
	start(proof, fileID) bool
	instance() process
	observe() sample
	baseline() (baseline, bool)
}

// productionAdmitHook supplies the production admission checks and callbacks
// (D6 re-read, rollback-floor verification, material/job persistence, writer
// gate close, post-flush grace). VM/test machines leave it nil.
type productionAdmitHook interface {
	preLock(v *vault) int
	ensureVaultReady(v *vault) int
	afterPrepared(v *vault, s *record) error
	spaceOK(old, next int) bool
	onArmed(v *vault, s *record)
	afterFlush(v *vault, s *record) error
	unknownStartup(v *vault, s *record) bool
	grace() time.Duration
}

type machine struct {
	recoveryKeys []ed25519.PublicKey // independently provisioned historical signers
	dispatch     func(locator, ack) error
	v            *vault
	keys         []ed25519.PublicKey
	arch         string
	env          environment
	gate         gate
	fault        func(string) error
	space        func() (uint64, uint64)
	prod         productionAdmitHook
}

// releaseKeys returns the trust anchor for P-signed release manifests
// (Old/Next/current/staged/backup). Production configures m.keys=P and
// m.recoveryKeys=R as disjoint anchors; legacy VM/test machines with no
// separate release keys fall back to recoveryKeys for compatibility.
func (m *machine) releaseKeys() []ed25519.PublicKey {
	if len(m.keys) > 0 {
		return m.keys
	}
	return m.recoveryKeys
}

func (m *machine) point(name string) error {
	if m.fault != nil {
		return m.fault(name)
	}
	return nil
}
func (m *machine) persist(s *record, p phase) error {
	if e := m.point("before:" + string(p)); e != nil {
		return e
	}
	if p != manual && (m.v.sealed(*s) || !m.env.now().Before(s.BootUntil)) {
		return m.fail(s)
	}
	s.Phase = p
	if !s.valid() {
		return denied
	}
	if e := m.v.saveWithClock(*s, m.env.now); e != nil {
		return e
	}
	return m.point("after:" + string(p))
}
func (m *machine) room(old, next int) bool {
	var free, total uint64
	if m.space != nil {
		free, total = m.space()
	} else {
		var st syscall.Statfs_t
		if syscall.Fstatfs(m.v.fd(), &st) != nil || st.Bsize <= 0 {
			return false
		}
		free, total = st.Bavail*uint64(st.Bsize), st.Blocks*uint64(st.Bsize)
	}
	// One device by construction. Reserve both the backup and rollback copy.
	return free >= uint64(2*old+next)+(4<<20)+max(32<<20, total/20)
}

// Restricted boot never consults flock. Auth is evaluated before serving
// anything except the signed page, its exact assets, and health.
func (m *machine) access(method, sha, path string, local, auth bool) int {
	s, e := m.v.load()
	if e != nil || s.Phase == manual {
		return 423
	}
	if s.Phase.open() {
		return 0
	} // delegate to normal authenticated router
	if method != "GET" && method != "HEAD" || !local || s.Phase != verifying && s.Phase != restoring && s.Phase != armed {
		return 423
	}
	p := s.Next
	if s.Phase == armed || s.Phase == restoring && s.Live != s.Stage {
		p = s.Old
	}
	data, id, e := m.v.read("panel", 0555)
	if e != nil || id != s.Live || sha != p.SHA {
		return 423
	}
	web, e := p.check(m.releaseKeys(), data, "0.0.0", m.arch)
	if e != nil {
		return 423
	}
	return route(method, path, auth, web)
}
func route(method, path string, auth bool, web map[string]string) int {
	if method != "GET" && method != "HEAD" {
		return 423
	}
	if path == "/api/health" || web[path] != "" {
		return 200
	}
	if !auth {
		return 401
	}
	return 423
}

type request struct {
	Bind            binding
	Token, Origin   string
	Authenticated   bool
	Current, Target proof
	Binary          []byte
	Parent          process
	Base            baseline
}

// relock reacquires the exclusive vault lock with a bounded retry after the
// parent deliberately releases it during a cross-process ACK handshake. Pure
// lock contention (brief peer LOCK_SH in HasInFlightMatching) is retried; any
// other error or deadline failure is returned. Never waits while holding lock.
func (m *machine) relock(ctx context.Context, timeout time.Duration) (*os.File, error) {
	deadline := time.Now().Add(timeout)
	for {
		l, err := m.v.lock()
		if err == nil {
			return l, nil
		}
		if !errors.Is(err, busy) && !errors.Is(err, vaultLockBusy) {
			return nil, err
		}
		if !time.Now().Before(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

const origin = "http://127.0.0.1:8765"

func (m *machine) admit(ctx context.Context, r request, w http.ResponseWriter) int {
	b := r.Bind
	if m.prod == nil && !m.gate.consume(r.Token, b, m.env.now()) {
		return 403
	}
	if !r.Authenticated || r.Origin == "" || (m.prod == nil && r.Origin != origin) || b.Current != r.Current.Version {
		return 403
	}
	if len(m.keys) == 0 {
		return 503
	}
	if !m.gate.drain(ctx) {
		return 409
	}
	release := true
	defer func() {
		if release {
			m.gate.release()
		}
	}()
	l, e := m.v.lock()
	if e != nil {
		return 409
	}
	locked := true
	closeLock := func() {
		if locked && l != nil {
			_ = l.Close()
			l = nil
			locked = false
		}
	}
	defer closeLock()
	prev, e := m.v.load()
	if e != nil || !prev.Phase.open() || prev.Job == b.Job {
		return 423
	}
	// Production admission: re-read D6 and verify the signed rollback floor
	// inside the exclusive vault lock BEFORE consuming the one-time ticket or
	// writing any state/job/material file.
	if m.prod != nil {
		if code := m.prod.preLock(m.v); code != 0 {
			return code
		}
	}
	// Production one-time ticket consumption happens inside the lock after D6
	// preLock so two concurrent requests can never both observe a valid ticket,
	// even across processes; legacy test machines consume at entry above.
	if m.prod != nil {
		if !m.gate.consume(r.Token, b, m.env.now()) {
			return 403
		}
		if code := m.prod.ensureVaultReady(m.v); code != 0 {
			return code
		}
	}
	old, id, e := m.v.read("panel", 0555)
	if e != nil || !r.Base.valid() || !r.Parent.valid() || !managed(b.Current) || b.Action == "upgrade" && !managed(r.Target.Version) {
		return 400
	}
	if _, e = r.Current.check(m.releaseKeys(), old, "0.0.0", m.arch); e != nil {
		return 400
	}
	obs := m.env.observe()
	if obs.Panel != r.Parent || obs.Exe != id || obs.SHA != r.Current.SHA || obs.Base != r.Base || !obs.DaeHealthy {
		return 409
	}
	switch b.Action {
	case "upgrade":
		if b.Target != r.Target.SHA {
			return 403
		}
	case "rollback":
		if !identifier.MatchString(b.Target) {
			return 403
		}
		r.Target, r.Binary, e = m.readBackup(b.Target)
		if e != nil || !hex64.MatchString(b.BackupSHA) || b.BackupSHA != r.Target.SHA || !newer(b.Current, r.Target.Version) {
			return 400
		}
	default:
		return 403
	}
	if m.prod != nil {
		if !m.prod.spaceOK(len(old), len(r.Binary)) {
			return 507
		}
	} else if !m.room(len(old), len(r.Binary)) {
		return 507
	}
	s := record{BootUntil: m.env.now().Add(60 * time.Second), Job: b.Job, Nonce: randomID(), Action: b.Action, Parent: r.Parent, Base: r.Base, Old: r.Current, Next: r.Target, Original: id, Live: id}
	if e = m.persist(&s, preparing); e != nil {
		return 500
	}
	release = false
	abort := func(p phase, status int) int {
		if m.finish(&s, p) == nil {
			release = true
		}
		return status
	}
	if _, e = r.Target.check(m.releaseKeys(), r.Binary, s.floor(), m.arch); e != nil || r.Target.SHA == r.Current.SHA {
		return abort(recovered, 400)
	}
	if e = m.backup(&s, old); e != nil {
		return abort(recovered, 500)
	}
	s.Stage, e = m.v.create(s.stage(), r.Binary, 0555)
	if e != nil || !m.staged(s) {
		return abort(recovered, 500)
	}
	if m.v.save(s) != nil {
		return abort(armFailed, 500)
	}
	s.Until = m.env.now().Add(15 * time.Second)
	if m.persist(&s, prepared) != nil {
		return abort(armFailed, 500)
	}
	if m.prod != nil {
		if err := m.prod.afterPrepared(m.v, &s); err != nil {
			return abort(recovered, 500)
		}
	}
	// The prepared state is now durable and non-open (mutual exclusion).
	// Release the exclusive vault lock BEFORE spawning/waiting for the peer
	// worker ACK: the worker's RunJob/HasInFlightMatching takes LOCK_SH on the
	// same upgrade.lock, so holding LOCK_EX here would self-deadlock.
	closeLock()
	a := m.env.launch(s.Job, s.Nonce)
	launchOK := a.Job == s.Job && a.Nonce == s.Nonce && a.Worker.valid()
	var dispatchErr error
	if launchOK {
		if m.dispatch == nil {
			dispatchErr = denied
		} else {
			dispatchErr = m.dispatch(m.v.locate(s.Job), a)
		}
	}
	// Reacquire LOCK_EX (bounded retry for brief peer LOCK_SH) before verifying
	// the ACK and committing the armed transition.
	l, e = m.relock(ctx, 5*time.Second)
	if e != nil {
		if m.prod != nil {
			return 503
		}
		return 500
	}
	locked = true
	// Re-load and verify the persisted prepared snapshot was not mutated while
	// the lock was released (another admission cannot dispatch because prepared
	// is non-open, but fail closed if disk state changed).
	cur, lerr := m.v.load()
	if lerr != nil || cur.Phase != prepared || cur.Job != s.Job || cur.Nonce != s.Nonce ||
		cur.Action != s.Action || cur.Stage != s.Stage || cur.Backup != s.Backup || cur.Original != s.Original || cur.Live != s.Live {
		if m.prod != nil && m.prod.unknownStartup(m.v, &s) {
			return 503
		}
		return 500
	}
	if !launchOK || dispatchErr != nil {
		if m.prod != nil && m.prod.unknownStartup(m.v, &s) {
			return 503
		}
		return abort(dead, 500)
	}
	_, s.Ack, e = m.v.read(s.ackName(), 0600)
	if e != nil || !m.ackOK(s, a.Worker) || !m.env.upgrader(a.Worker) {
		// Production: ACK timeout/disconnect is UNKNOWN. Never re-dispatch,
		// delete locks or blindly roll back; leave the prepared job persisted.
		if m.prod != nil && m.prod.unknownStartup(m.v, &s) {
			return 503
		}
		return abort(dead, 500)
	}
	s.Worker = a.Worker
	s.History = []string{s.Worker.id()}
	if !m.env.now().Before(s.Until) {
		if m.prod != nil && m.prod.unknownStartup(m.v, &s) {
			return 503
		}
		return abort(timeout, 500)
	}
	grace := time.Second
	if m.prod != nil {
		grace = m.prod.grace()
		if grace <= 0 {
			grace = time.Second
		}
		// Hold a conservative stop deadline until the 202 is fully flushed;
		// afterFlush tightens it to now+grace under the same lock.
		s.StopAfter = m.env.now().Add(2 * grace)
	} else {
		s.StopAfter = m.env.now().Add(grace)
	}
	if m.persist(&s, armed) != nil {
		return abort(armFailed, 500)
	}
	// After ACK/takeover and armed persistence, production immediately closes
	// the writer gate middleware (non-blocking; never waits for in-flight writes
	// while holding the vault lock).
	if m.prod != nil {
		m.prod.onArmed(m.v, &s)
	}
	body, _ := json.Marshal(map[string]string{"job_id": s.Job, "executor_id": s.Worker.id()})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	w.WriteHeader(202)
	_, writeErr := w.Write(body)
	flushErr := http.NewResponseController(w).Flush()
	// Once armed, only the executor may proceed, even on a lost response.
	if writeErr != nil || flushErr != nil {
		return 502
	}
	if m.prod != nil {
		if err := m.prod.afterFlush(m.v, &s); err != nil {
			return 502
		}
	}
	return 202
}
func (s record) floor() string {
	if s.Action == "upgrade" {
		return s.Old.Version
	}
	return "0.0.0"
}
func (m *machine) ackOK(s record, x executor) bool {
	raw, id, e := m.v.read(s.ackName(), 0600)
	var a ack
	return e == nil && id == s.Ack && json.Unmarshal(raw, &a) == nil && a == (ack{s.Job, s.Nonce, x})
}
func (m *machine) staged(s record) bool {
	b, id, e := m.v.read(s.stage(), 0555)
	if e != nil || id != s.Stage {
		return false
	}
	_, e = s.Next.check(m.releaseKeys(), b, s.floor(), m.arch)
	return e == nil
}

type metadata struct {
	Job            string
	Old            proof
	Original, Copy fileID
}

func (m *machine) backup(s *record, old []byte) error {
	id, e := m.v.create(s.backup(), old, 0555)
	if e != nil {
		return e
	}
	s.Backup = id
	raw, _ := json.Marshal(metadata{s.Job, s.Old, s.Original, id})
	if _, e = m.v.create(s.backup()+".json", raw, 0600); e != nil {
		return e
	}
	_, _, e = m.readBackup(s.Job)
	return e
}
func (m *machine) readBackup(job string) (proof, []byte, error) {
	var meta metadata
	raw, _, e := m.v.read("backup-"+job+".json", 0600)
	if e != nil || json.Unmarshal(raw, &meta) != nil || meta.Job != job || meta.Original.Ino == 0 {
		return proof{}, nil, denied
	}
	data, id, e := m.v.read("backup-"+job, 0555)
	if e != nil || id != meta.Copy {
		return proof{}, nil, denied
	}
	_, e = meta.Old.check(m.releaseKeys(), data, "0.0.0", m.arch)
	return meta.Old, data, e
}
func (m *machine) finish(s *record, p phase) error {
	for range 3 {
		if m.point("cleanup") == nil && m.clean(s) == nil {
			// Cleanup is retryable. Never blindly republish an open terminal
			// record following an uncertain durability result.
			if err := m.persist(s, p); err != nil {
				return m.fail(s)
			}
			return nil
		}
	}
	return m.fail(s)
}
func (m *machine) clean(s *record) error {
	if s.Stage.Ino != 0 && m.v.remove(s.stage(), s.Stage, 0555) != nil {
		return denied
	}
	if s.Ack.Ino != 0 && m.v.remove(s.ackName(), s.Ack, 0600) != nil {
		return denied
	}
	return nil
}

// Executor side of the handoff. The parent holds the fixed lock, so
// validate the immutable prepared snapshot and exclusively create the ACK.
func (m *machine) acknowledge(a ack) (fileID, error) {
	s, e := m.v.load()
	if e != nil || s.Phase != prepared || a.Job != s.Job || a.Nonce != s.Nonce || !m.env.now().Before(s.Until) {
		return fileID{}, denied
	}
	// Pre-ACK executor inode binding (production procd env): verify that our
	// own /proc/self/exe inode matches the pinned target upgrader binary inode
	// BEFORE writing ACK. Environments without this verifier keep prior logic.
	if ver, ok := m.env.(interface{ ackExecutorInodeOK() bool }); ok && !ver.ackExecutorInodeOK() {
		return fileID{}, denied
	}
	raw, _ := json.Marshal(a)
	return m.v.create(s.ackName(), raw, 0600)
}
