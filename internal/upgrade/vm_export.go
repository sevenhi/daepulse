//go:build daepulse_vm_harness && linux

package upgrade

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

// This file is compiled ONLY with -tags daepulse_vm_harness. It adapts the real
// machine, vault and gate above to exported harness entry points. No upgrade
// or recovery logic is duplicated here.

var (
	VMBusy     = busy
	VMDenied   = denied
	VMDeferred = deferred
)

const (
	VMPhaseIdle     = string(idle)
	VMPhaseComplete = string(complete)
	VMPhaseRolled   = string(rolled)
	VMPhaseManual   = string(manual)
	VMModeLockName  = lockName
	VMStateName     = stateName
	VMOrigin        = origin
)

func VMOriginAddr() string { return origin }

type VMProcess struct {
	Boot       string
	PID, Ticks int64
}

type VMExecutor struct {
	Proc processAlias
	UUID string
}

type processAlias = VMProcess

type VMAck struct {
	Job, Nonce string
	Worker     VMExecutor
}

type VMBaseline struct {
	Dae    VMProcess
	Config [4]string
	Listen string
}

type VMBinding struct {
	Session, Action, Target, Current, Job, BackupSHA string
}

type VMProof struct {
	Raw, Sig             []byte
	Version, SHA, Commit string
}

type VMRequest struct {
	Bind          VMBinding
	Token, Origin string
	Auth          bool
	Current, Next VMProof
	Binary        []byte
	Parent        VMProcess
	Base          VMBaseline
}

type VMSample struct {
	Panel      VMProcess
	Listen     string
	Socket     uint64
	Owned      []uint64
	Exe        fileIDExport
	SHA        string
	Base       VMBaseline
	DaeHealthy bool
	Get        func(string) VMReply
}

type fileIDExport = fileID

type FileIDExport = fileID

type LocatorExport = locator

type VMReply = reply

type VMState struct {
	Phase                       string
	Resume                      string
	Job, Nonce, Action          string
	Worker                      VMExecutor
	Parent                      VMProcess
	Started                     VMProcess
	Attempts                    int
	History                     []string
	Until, StopAfter, BootUntil time.Time
	LiveSHA                     string
	NextSHA                     string
	OldSHA                      string
	OldVersion                  string
	NextVersion                 string
}

func toProc(p process) VMProcess   { return VMProcess{p.Boot, p.PID, p.Ticks} }
func fromProc(p VMProcess) process { return process{p.Boot, p.PID, p.Ticks} }

func fromBase(b VMBaseline) baseline { return baseline{fromProc(b.Dae), b.Config, b.Listen} }
func toBase(b baseline) VMBaseline   { return VMBaseline{toProc(b.Dae), b.Config, b.Listen} }
func fromExec(x VMExecutor) executor { return executor{fromProc(x.Proc), x.UUID} }
func toExec(x executor) VMExecutor {
	return VMExecutor{VMProcess{x.Proc.Boot, x.Proc.PID, x.Proc.Ticks}, x.UUID}
}

type VMEnv interface {
	Now() time.Time
	Advance(time.Duration)
	Alive(VMProcess) bool
	Upgrader(VMExecutor) bool
	Launch(job, nonce string) VMAck
	Stop(p VMProcess, timeout time.Duration) bool
	Quiet() bool
	SupervisedWithoutPendingStop() bool
	Start(proof VMProof, id fileIDExport) bool
	Instance() VMProcess
	Observe() VMSample
	Baseline() (VMBaseline, bool)
}

type vmEnvAdapter struct{ E VMEnv }

func (a vmEnvAdapter) now() time.Time           { return a.E.Now() }
func (a vmEnvAdapter) advance(d time.Duration)  { a.E.Advance(d) }
func (a vmEnvAdapter) alive(p process) bool     { return a.E.Alive(toProc(p)) }
func (a vmEnvAdapter) upgrader(x executor) bool { return a.E.Upgrader(toExec(x)) }
func (a vmEnvAdapter) launch(j, n string) ack {
	r := a.E.Launch(j, n)
	return ack{r.Job, r.Nonce, fromExec(r.Worker)}
}
func (a vmEnvAdapter) stop(p process, d time.Duration) bool { return a.E.Stop(toProc(p), d) }
func (a vmEnvAdapter) quiet() bool                          { return a.E.Quiet() }
func (a vmEnvAdapter) supervisedWithoutPendingStop() bool   { return a.E.SupervisedWithoutPendingStop() }
func (a vmEnvAdapter) start(p proof, id fileID) bool {
	return a.E.Start(VMProof{p.Raw, p.Sig, p.Version, p.SHA, p.Commit}, id)
}
func (a vmEnvAdapter) instance() process          { return fromProc(a.E.Instance()) }
func (a vmEnvAdapter) baseline() (baseline, bool) { b, ok := a.E.Baseline(); return fromBase(b), ok }
func (a vmEnvAdapter) observe() sample {
	o := a.E.Observe()
	return sample{fromProc(o.Panel), o.Listen, o.Socket, o.Owned, o.Exe, o.SHA, fromBase(o.Base), o.DaeHealthy, o.Get}
}

type VMMachine struct {
	mu   sync.Mutex
	m    *machine
	v    *vault
	keys []ed25519.PublicKey
	arch string
}

func NewVMMachine(dir string, keys []ed25519.PublicKey, recoveryKeys []ed25519.PublicKey, arch string, env VMEnv) (*VMMachine, error) {
	if err := EnsureParentChain(filepath.Dir(dir)); err != nil {
		return nil, err
	}
	v, err := openVMVault(dir)
	if err != nil {
		return nil, err
	}
	m := &machine{
		v:            v,
		keys:         keys,
		recoveryKeys: recoveryKeys,
		arch:         arch,
		env:          vmEnvAdapter{env},
	}
	m.dispatch = func(loc locator, a ack) error {
		// The executor process itself writes the ACK using its own vault handle.
		// Dispatch over HTTP/pipe is done by caller via VMDispatch hook on parent;
		// default direct acknowledgement matches sendAck semantics.
		sub, e := openVMVaultAtID(loc.Path, loc)
		if e != nil {
			return e
		}
		defer sub.close()
		cm := &machine{v: sub, env: vmEnvAdapter{env}}
		_, e = cm.acknowledge(a)
		return e
	}
	return &VMMachine{m: m, v: v, keys: keys, arch: arch}, nil
}

// SetDispatch overrides executor launch/ACK handshake (e.g. real spawn).
func (w *VMMachine) SetDispatch(fn func(locatorExport, VMAck) error) {
	w.m.dispatch = func(l locator, a ack) error {
		return fn(locatorExport{l.Path, l.Root, l.Lock, l.Job}, VMAck{a.Job, a.Nonce, toExec(a.Worker)})
	}
}

type locatorExport = locator

func openVMVault(path string) (*vault, error) {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	if err := os.Chmod(path, 0700); err != nil {
		return nil, err
	}
	if err := EnsureParentChain(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0777 != 0700 {
		dir.Close()
		return nil, denied
	}
	dev := st.Dev
	// Open or create lock file.
	lockFD, err := syscall.Openat(fd, lockName, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		dir.Close()
		return nil, err
	}
	pin := os.NewFile(uintptr(lockFD), lockName)
	pin.Chmod(0600)
	var lst syscall.Stat_t
	if syscall.Fstat(lockFD, &lst) != nil {
		pin.Close()
		dir.Close()
		return nil, denied
	}
	v := &vault{dir: dir, pin: pin, dev: dev, lockID: fileID{lst.Dev, lst.Ino}}
	if lst.Nlink != 1 {
		v.close()
		return nil, denied
	}
	if s, e := v.load(); e == nil && s.Phase == idle && s.Job == "" {
		// fresh or clean vault
	}
	if _, _, e := v.read(stateName, 0600); os.IsNotExist(e) {
		if e := v.save(record{Phase: idle}); e != nil {
			v.close()
			return nil, e
		}
	}
	return v, nil
}

func openVMVaultAtID(path string, loc locator) (*vault, error) {
	v, err := openVMVaultExisting(path)
	if err != nil {
		return nil, err
	}
	if v.lockID != loc.Lock {
		v.close()
		return nil, denied
	}
	return v, nil
}

func openVMVaultExisting(path string) (*vault, error) {
	if err := EnsureParentChain(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0777 != 0700 {
		dir.Close()
		return nil, denied
	}
	lf, id, err := syscallOpenLock(fd, path)
	if err != nil {
		dir.Close()
		return nil, err
	}
	v := &vault{dir: dir, pin: lf, dev: st.Dev, lockID: id}
	return v, nil
}

func syscallOpenLock(dirfd int, dirpath string) (*os.File, fileID, error) {
	pfd, err := syscall.Openat(dirfd, lockName, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fileID{}, err
	}
	f := os.NewFile(uintptr(pfd), filepath.Join(dirpath, lockName))
	var st syscall.Stat_t
	if syscall.Fstat(pfd, &st) != nil || st.Nlink != 1 || st.Mode&07777 != 0600 {
		f.Close()
		return nil, fileID{}, denied
	}
	return f, fileID{st.Dev, st.Ino}, nil
}

func (w *VMMachine) Close()      { w.v.close() }
func (w *VMMachine) Dir() string { return w.v.dir.Name() }

func fromProof(p VMProof) proof { return proof{p.Raw, p.Sig, p.Version, p.SHA, p.Commit} }

func (w *VMMachine) IssueToken(b VMBinding) string {
	return w.m.gate.issue(binding{b.Session, b.Action, b.Target, b.Current, b.Job, b.BackupSHA}, w.m.env.now())
}
func (w *VMMachine) ReleaseGate() { w.m.gate.release() }
func (w *VMMachine) Enter() (func(), error) {
	return w.m.enter()
}

func (w *VMMachine) Admit(ctx context.Context, r VMRequest) (int, string, string, error) {
	rec := &statusWriter{}
	b := binding{r.Bind.Session, r.Bind.Action, r.Bind.Target, r.Bind.Current, r.Bind.Job, r.Bind.BackupSHA}
	code := w.m.admit(ctx, request{
		Bind: b, Token: r.Token, Origin: r.Origin, Authenticated: r.Auth,
		Current: fromProof(r.Current), Target: fromProof(r.Next), Binary: r.Binary,
		Parent: fromProc(r.Parent), Base: fromBase(r.Base),
	}, rec)
	_ = http.StatusOK
	_ = code
	if rec.code == 0 {
		rec.code = code
	}
	return rec.code, rec.body, rec.header.Get("Content-Type"), nil
}

type statusWriter struct {
	header http.Header
	body   string
	code   int
}

func (s *statusWriter) Header() http.Header {
	if s.header == nil {
		s.header = http.Header{}
	}
	return s.header
}
func (s *statusWriter) WriteHeader(c int) { s.code = c }
func (s *statusWriter) Write(b []byte) (int, error) {
	s.body += string(b)
	return len(b), nil
}
func (s *statusWriter) FlushError() error { return nil }

func (w *VMMachine) Access(method, sha, path string, local, auth bool) int {
	return w.m.access(method, sha, path, local, auth)
}
func (w *VMMachine) Acknowledge(a VMAck) error {
	_, e := w.m.acknowledge(ack{a.Job, a.Nonce, fromExec(a.Worker)})
	return e
}
func (w *VMMachine) Execute(a VMAck) error {
	return w.m.execute(ack{a.Job, a.Nonce, fromExec(a.Worker)})
}
func (w *VMMachine) Recover(job string, x VMExecutor) error {
	return w.m.recover(job, fromExec(x))
}
func (w *VMMachine) Watch() error                        { return w.m.watch() }
func (w *VMMachine) Supervise(ctx context.Context) error { return w.m.supervise(ctx) }
func (w *VMMachine) ObserveParent(job string) error      { return w.m.observeParent(job) }
func (w *VMMachine) Startup(expected VMProof, deadline time.Time) error {
	return w.m.startup(fromProof(expected), deadline)
}

// HealthExplain is a read-only diagnostic for tag-only VM harness runs.
func (w *VMMachine) HealthExplain() string {
	s, e := w.v.load()
	if e != nil {
		return "load err " + e.Error()
	}
	b, _, _ := w.v.read("panel", 0555)
	out := ""
	for _, item := range []struct {
		tag string
		p   proof
	}{{"old", s.Old}, {"next", s.Next}} {
		p := item.p
		o := w.m.env.observe()
		okObs := o.Panel.valid() && o.Panel.Boot == s.Base.Dae.Boot && o.DaeHealthy && o.Base == s.Base && o.Listen == s.Base.Listen && o.Socket != 0 && slices.Contains(o.Owned, o.Socket) && o.Exe == s.Live && o.SHA == p.SHA && o.Get != nil
		res := item.tag + ": obsOK=" + fmt.Sprint(okObs)
		if okObs {
			web, ce := p.check(w.m.recoveryKeys, b, "0.0.0", w.arch)
			if ce != nil {
				res += " checkErr=" + ce.Error()
			} else {
				rh := o.Get("/api/health")
				rw := o.Get("/")
				ro := o.Get("/api/overview")
				ri := o.Get("/icon.svg")
				rm := o.Get("/manifest.webmanifest")
				acc := w.m.access("GET", o.SHA, "/api/health", true, false)
				var h struct{ Version string }
				_ = json.Unmarshal(rh.Body, &h)
				res += fmt.Sprintf(" webOK=%v acc=%d h=%d/%s expV=%s o=%d w=%d i=%d m=%d sEqPanel=%v pEqParent=%v",
					CheckWeb(web, o.Get), acc, rh.Code, h.Version, p.Version, ro.Code, rw.Code, ri.Code, rm.Code, s.Started == o.Panel, o.Panel == s.Parent)
			}
		} else {
			res += fmt.Sprintf(" [pValid=%v bootEq=%v dh=%v baseEq=%v listenEq=%v sock=%d ownedOK=%v exeEq=%v shaEq=%v]",
				o.Panel.valid(), o.Panel.Boot == s.Base.Dae.Boot, o.DaeHealthy, o.Base == s.Base, o.Listen == s.Base.Listen, o.Socket, slices.Contains(o.Owned, o.Socket), o.Exe == s.Live, o.SHA == p.SHA)
		}
		out += res + "\n"
	}
	return out
}

func (w *VMMachine) State() (VMState, error) {
	s, e := w.v.load()
	if e != nil {
		return VMState{}, e
	}
	return toVMState(s), nil
}

func toVMState(s record) VMState {
	return VMState{
		Phase: string(s.Phase), Resume: string(s.Resume), Job: s.Job, Nonce: s.Nonce, Action: s.Action,
		Worker: toExec(s.Worker), Parent: toProc(s.Parent), Started: toProc(s.Started),
		Attempts: s.Attempts, History: append([]string(nil), s.History...),
		Until: s.Until, StopAfter: s.StopAfter, BootUntil: s.BootUntil,
		LiveSHA: "", NextSHA: s.Next.SHA, OldSHA: s.Old.SHA,
		OldVersion: s.Old.Version, NextVersion: s.Next.Version,
	}
}

func (w *VMMachine) LiveFileID() fileIDExport {
	s, e := w.v.load()
	if e != nil {
		return fileID{}
	}
	return s.Live
}
func (w *VMMachine) ReadLiveSHA() (string, fileIDExport, error) {
	b, id, e := w.v.read("panel", 0555)
	if e != nil {
		return "", id, e
	}
	return digest(b), id, nil
}
func (w *VMMachine) ReadStage(job string) ([]byte, fileIDExport, error) {
	s, e := w.v.load()
	if e != nil || s.Job != job {
		return nil, fileID{}, denied
	}
	return w.v.read(s.stage(), 0555)
}
func (w *VMMachine) ReadBackup(job string) (VMProof, []byte, error) {
	p, b, e := w.m.readBackup(job)
	return VMProof{p.Raw, p.Sig, p.Version, p.SHA, p.Commit}, b, e
}
func (w *VMMachine) PanelID() fileIDExport {
	_, id, e := w.v.read("panel", 0555)
	if e != nil {
		return fileID{}
	}
	return id
}
func (w *VMMachine) AckPathFor(job string) string { return "handoff." + job + ".ack" }
func (w *VMMachine) WriteAckDirect(job, nonce string, x VMExecutor) error {
	s, e := w.v.load()
	if e != nil {
		return e
	}
	raw, _ := json.Marshal(ack{job, nonce, fromExec(x)})
	_, e = w.v.create(s.ackName(), raw, 0600)
	return e
}

// ReopenVMMachine reopens an existing on-disk vault after process death/reboot
// without resetting its lock witness or phase.
func ReopenVMMachine(dir string, keys, recoveryKeys []ed25519.PublicKey, arch string, env VMEnv) (*VMMachine, error) {
	v, err := openVMVaultExisting(dir)
	if err != nil {
		return nil, err
	}
	m := &machine{v: v, keys: keys, recoveryKeys: recoveryKeys, arch: arch, env: vmEnvAdapter{env}}
	w := &VMMachine{m: m, v: v, keys: keys, arch: arch}
	// Default dispatch runs a separate ack-worker process against the real
	// vault; workers started via env.Launch only execute once phase==armed.
	ub := filepath.Join(dir, "upgrader")
	w.SetWorkerSpawner(ub, dir, keys, recoveryKeys)
	return w, nil
}

// MakeVMProof signs a release manifest with a VM-only test key. Never called
// in untagged builds; the private key is supplied at runtime by the caller.
func MakeVMProof(priv ed25519.PrivateKey, version, commit string, bin []byte, web map[string]string) (VMProof, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return VMProof{}, errors.New("bad key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	h := digest(bin)
	raw, err := json.Marshal(manifest{
		2, repo, "v" + version, version, commit, time.Now().UTC(), web,
		[]asset{{"panel", "linux", "arm64", int64(len(bin)), h}}, digest(pub),
	})
	if err != nil {
		return VMProof{}, err
	}
	return VMProof{raw, ed25519.Sign(priv, raw), version, h, commit}, nil
}

// VerifyVMPanelProof checks candidate bytes against a proof for testing.
func VerifyVMPanelProof(keys []ed25519.PublicKey, p VMProof, b []byte, arch string) error {
	_, e := fromProof(p).check(keys, b, "0.0.0", arch)
	return e
}

// SetFaultHook installs a test fault injector on the real machine (tag only).
func (w *VMMachine) SetFaultHook(fn func(string) error) { w.m.fault = fn }

// InjectBootUntilForTest updates BootUntil of a non-idle record for the 8a
// deadline-inversion drill (VM tag only; explicit fault setup, never default).
func (w *VMMachine) InjectBootUntilForTest(t time.Time) error {
	s, e := w.v.load()
	if e != nil {
		return e
	}
	s.BootUntil = t
	return w.v.save(s)
}
func (w *VMMachine) RecordPhase() string {
	s, e := w.v.load()
	if e != nil {
		return "load_err:" + e.Error()
	}
	return string(s.Phase)
}
func (w *VMMachine) LockBusy() bool {
	f, err := w.v.lock()
	if err == busy {
		return true
	}
	if err == nil {
		f.Close()
		return false
	}
	return false
}

// SetWorkerSpawner dispatches an ACK handshake using a separate vault handle
// (mirrors the test sendAck contract) writing the exact launch() ack.
func (w *VMMachine) SetWorkerSpawner(upx, dir string, keys, recKeys []ed25519.PublicKey) {
	w.m.dispatch = func(loc locator, a ack) error {
		sub, err := openVMVaultExisting(loc.Path)
		if err != nil {
			return err
		}
		defer sub.close()
		cm := &machine{v: sub, env: w.m.env}
		_, aerr := cm.acknowledge(a)
		return aerr
	}
}

// ClearManual is a tag-only human intervention path: requires exclusive lock,
// dead executor, removes the negative seal marker and resets phase to idle.
func (w *VMMachine) ClearManual() error {
	f, err := w.v.lock()
	if err != nil {
		return err
	}
	defer f.Close()
	s, err := w.v.load()
	if err != nil {
		return err
	}
	if s.Phase != manual {
		return errors.New("state is not failed_manual_required")
	}
	if s.Worker.Proc.valid() {
		// Best-effort liveness check on stored pid.
		if q, e := procProcess(int(s.Worker.Proc.PID)); e == nil && q.Ticks == s.Worker.Proc.Ticks {
			return errors.New("worker still alive")
		}
	}
	if _, _, e := w.v.read("failed-"+s.Nonce, 0600); e == nil {
		fd, oerr := syscall.Openat(w.v.fd(), "failed-"+s.Nonce, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if oerr == nil {
			syscall.Close(fd)
		}
		// unlink via v.open check
		if e := w.v.remove("failed-"+s.Nonce, mustID(w.v, "failed-"+s.Nonce), 0600); e != nil {
			return e
		}
	}
	s.Phase = idle
	s.Resume = ""
	return w.v.save(s)
}

func mustID(v *vault, name string) fileID {
	_, id, _ := v.read(name, 0600)
	return id
}

// BootDeadlineInfo returns the persisted absolute deadline record.
func (w *VMMachine) BootDeadlineInfo() (string, time.Time, error) {
	d, e := w.v.deadline()
	return d.Nonce, d.Until, e
}

// MakeVMMProofHelper is an alias kept for harnessctl caller symmetry.
func MakeVMMProofHelper(priv ed25519.PrivateKey, version, commit string, bin []byte, web map[string]string) (VMProof, error) {
	return MakeVMProof(priv, version, commit, bin, web)
}

// InstallInitialPanel seeds the immutable initial panel file before upgrade.
func (w *VMMachine) InstallInitialPanel(bin []byte) error {
	if _, _, e := w.v.read("panel", 0555); e == nil {
		return nil
	}
	_, e := w.v.create("panel", bin, 0555)
	return e
}

func (w *VMMachine) EnterBarrier() (func(), error) { return w.m.enter() }
func (w *VMMachine) ExpectedLive() (string, string, string) {
	s, e := w.v.load()
	if e != nil {
		return "", "", ""
	}
	p := s.Next
	if s.Phase == armed || s.Phase == restoring && s.Live != s.Stage {
		p = s.Old
	}
	if s.Phase.open() {
		return string(s.Phase), p.Version, ""
	}
	return string(s.Phase), p.Version, p.SHA
}
