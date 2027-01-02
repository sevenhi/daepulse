//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

type g2Version struct {
	fx     *release13Fixture
	recPub ed25519.PublicKey
	mats   ProductionReleaseMaterials
}

type g2AdmissionWorld struct {
	t        *testing.T
	prodPub  ed25519.PublicKey
	prodPriv ed25519.PrivateKey
	versions map[string]g2Version
	pkeys    []ed25519.PublicKey
	recPubs  []ed25519.PublicKey
}

func newG2AdmissionWorld(t *testing.T) *g2AdmissionWorld {
	t.Helper()
	elfs, commit, err := g2BuiltELFs()
	if err != nil {
		t.Fatal(err)
	}
	prodPub, prodPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(prodPriv) })
	w := &g2AdmissionWorld{t: t, prodPub: prodPub, prodPriv: prodPriv, versions: map[string]g2Version{}}
	specs := []struct {
		version string
		salt    string
		tag     byte
	}{
		{"0.4.0", "gen1", 1},
		{"0.4.1", "gen2", 2},
		{"0.4.2", "gen3", 3},
	}
	for _, sp := range specs {
		recPub, recPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { clear(recPriv) })
		a64 := g2PanelVariant(elfs["amd64"], sp.tag)
		r64 := g2PanelVariant(elfs["arm64"], sp.tag)
		fx := g2BuildReleaseFixture(t, prodPub, prodPriv, recPub, recPriv, sp.version, commit, sp.salt, a64, r64)
		gv := g2Version{fx: fx, recPub: recPub, mats: g2VersionMats(t, fx)}
		w.versions[sp.version] = gv
		w.recPubs = append(w.recPubs, recPub)
	}
	w.pkeys = []ed25519.PublicKey{prodPub}
	oldP, oldR := prodReleaseKeys, prodRecoveryAnchorKeys
	prodReleaseKeys = func() []ed25519.PublicKey { return w.pkeys }
	prodRecoveryAnchorKeys = func() []ed25519.PublicKey { return w.recPubs }
	t.Cleanup(func() {
		prodReleaseKeys, prodRecoveryAnchorKeys = oldP, oldR
	})
	return w
}

type g2AdmissionSetup struct {
	w        *g2AdmissionWorld
	base     string
	vaultDir string
	panelBin string
	paths    ProductionPaths
	current  g2Version
}

func (w *g2AdmissionWorld) setup(t *testing.T, current string) *g2AdmissionSetup {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	floorDir := filepath.Join(base, "material-0.4.0")
	curDir := filepath.Join(base, "material")
	writeReleaseMaterialDir(t, floorDir, w.versions["0.4.0"].fx)
	writeReleaseMaterialDir(t, curDir, w.versions[current].fx)
	panelBin := filepath.Join(base, "bin", "daepulse")
	if err := os.MkdirAll(filepath.Dir(panelBin), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(panelBin, w.versions[current].mats.PanelBytes, 0755); err != nil {
		t.Fatal(err)
	}
	vaultDir := filepath.Join(base, "vault")
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	v.close()
	return &g2AdmissionSetup{
		w: w, base: base, vaultDir: vaultDir, panelBin: panelBin, current: w.versions[current],
		paths: ProductionPaths{
			VaultDir:         vaultDir,
			Enablement:       filepath.Join(base, "enablement.json"),
			PanelBin:         panelBin,
			Upgrader:         filepath.Join(base, "daepulse-upgrader"),
			InitScript:       filepath.Join(base, "daepulse-upgrader.init"),
			MaterialDir:      curDir,
			FloorMaterialDir: floorDir,
		},
	}
}

// prepareVault writes the current vault panel, optional per-version material
// namespaces, and an optional rollback backup while the vault is still open.
func (s *g2AdmissionSetup) prepareVault(t *testing.T, persist []g2Version, backupJob string, backupVer *g2Version) {
	t.Helper()
	v, err := makeTestVaultAt(t, s.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	if _, err := v.create("panel", s.current.mats.PanelBytes, 0555); err != nil {
		t.Fatalf("create vault panel: %v", err)
	}
	for _, gv := range persist {
		if err := persistVersionMaterialsWithKeys(v, gv.mats, gv.fx.rawA, gv.fx.sigA, s.w.pkeys, s.w.recPubs); err != nil {
			t.Fatalf("persist version material %s: %v", gv.fx.version, err)
		}
	}
	if backupJob != "" {
		if backupVer == nil {
			t.Fatal("backup job requires backup version")
		}
		id, err := v.create("backup-"+backupJob, backupVer.mats.PanelBytes, 0555)
		if err != nil {
			t.Fatalf("create backup: %v", err)
		}
		raw, _ := json.Marshal(metadata{Job: backupJob, Old: backupVer.mats.PanelProof, Original: id, Copy: id})
		if _, err := v.create("backup-"+backupJob+".json", raw, 0600); err != nil {
			t.Fatalf("create backup metadata: %v", err)
		}
	}
}

type g2AdmissionEnv struct {
	clock      time.Time
	base       baseline
	panel      process
	worker     executor
	vaultDir   string
	panelSHA   string
	writeAck   bool
	cross      bool
	launchSeen bool
	t          *testing.T
}

func newG2AdmissionEnv(t *testing.T, s *g2AdmissionSetup, cross, writeAck bool) *g2AdmissionEnv {
	h := strings.Repeat("a", 64)
	return &g2AdmissionEnv{
		clock:    time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
		base:     baseline{Dae: process{Boot: "boot-a", PID: 101, Ticks: 3}, Config: [4]string{h, h, h, h}, Listen: "127.0.0.1:8080"},
		panel:    process{Boot: "boot-a", PID: 202, Ticks: 5},
		vaultDir: s.vaultDir,
		panelSHA: s.current.mats.PanelSHA,
		writeAck: writeAck,
		cross:    cross,
		t:        t,
	}
}

func (e *g2AdmissionEnv) now() time.Time          { return e.clock }
func (e *g2AdmissionEnv) advance(d time.Duration) { e.clock = e.clock.Add(d) }
func (e *g2AdmissionEnv) alive(p process) bool {
	return p.valid() && (p == e.panel || p == e.worker.Proc)
}
func (e *g2AdmissionEnv) upgrader(x executor) bool         { return x == e.worker && x.valid() }
func (e *g2AdmissionEnv) stop(process, time.Duration) bool { return true }
func (e *g2AdmissionEnv) quiet() bool                      { return true }
func (e *g2AdmissionEnv) supervisedWithoutPendingStop() bool {
	return true
}
func (e *g2AdmissionEnv) instance() process { return e.panel }
func (e *g2AdmissionEnv) baseline() (baseline, bool) {
	return e.base, true
}
func (e *g2AdmissionEnv) start(p proof, id fileID) bool {
	_ = p
	_ = id
	return true
}

func (e *g2AdmissionEnv) panelFileID() (fileID, bool) {
	var st syscall.Stat_t
	if syscall.Stat(filepath.Join(e.vaultDir, "panel"), &st) != nil {
		return fileID{}, false
	}
	return fileID{uint64(st.Dev), uint64(st.Ino)}, true
}

func (e *g2AdmissionEnv) observe() sample {
	id, ok := e.panelFileID()
	if !ok {
		return sample{}
	}
	return sample{
		Panel: e.panel, Listen: e.base.Listen, Socket: 1, Owned: []uint64{1},
		Exe: id, SHA: e.panelSHA, Base: e.base, DaeHealthy: true,
	}
}

func (e *g2AdmissionEnv) lockFree() bool {
	fd, err := syscall.Open(filepath.Join(e.vaultDir, lockName), syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return false
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
	return true
}

func (e *g2AdmissionEnv) locator(job string) locator {
	var d, l syscall.Stat_t
	if syscall.Stat(e.vaultDir, &d) != nil || syscall.Stat(filepath.Join(e.vaultDir, lockName), &l) != nil {
		return locator{}
	}
	return locator{
		Path: e.vaultDir,
		Root: fileID{uint64(d.Dev), uint64(d.Ino)},
		Lock: fileID{uint64(l.Dev), uint64(l.Ino)},
		Job:  job,
	}
}

func (e *g2AdmissionEnv) launch(job, nonce string) ack {
	invalid := ack{job, nonce, executor{}}
	a := ack{job, nonce, executor{Proc: process{Boot: e.base.Dae.Boot, PID: 777, Ticks: 1}, UUID: workerUUIDFor(job, nonce)}}
	// A real child worker needs the vault lock to observe the prepared state
	// and write its ACK. If the parent still held LOCK_EX this would fail.
	if !e.lockFree() {
		return invalid
	}
	e.launchSeen = true
	if !e.writeAck {
		return a
	}
	if e.cross {
		if e.t == nil {
			return invalid
		}
		wait := spawnFixture(e.t, childRequest{Loc: e.locator(job), Ack: a, Now: e.now()})
		wait()
		e.worker = a.Worker
		return a
	}
	raw, _ := json.Marshal(a)
	if err := os.WriteFile(filepath.Join(e.vaultDir, "handoff."+job+".ack"), raw, 0600); err != nil {
		return invalid
	}
	e.worker = a.Worker
	return a
}

func g2InstallOnlineFetch(t *testing.T, gv g2Version) {
	t.Helper()
	old := prodFetchTarget
	prodFetchTarget = func(ctx context.Context, current string) (ProductionTarget, error) {
		_ = ctx
		_ = current
		return ProductionTarget{
			Bundle:       Bundle{Manifest: bytes.Clone(gv.fx.rawM), Signature: bytes.Clone(gv.fx.sigM), Binary: bytes.Clone(gv.mats.PanelBytes)},
			Manifest:     gv.fx.m,
			Tag:          gv.fx.tag,
			Version:      gv.fx.version,
			Commit:       gv.fx.commit,
			RecoveryAuth: bytes.Clone(gv.fx.rawA),
			RecoverySig:  bytes.Clone(gv.fx.sigA),
		}, nil
	}
	t.Cleanup(func() { prodFetchTarget = old })
}

func g2OfflineParts(gv g2Version) map[string][]byte {
	return map[string][]byte{
		"binary":            bytes.Clone(gv.mats.PanelBytes),
		"manifest":          bytes.Clone(gv.fx.rawM),
		"signature":         bytes.Clone(gv.fx.sigM),
		"recovery_auth":     bytes.Clone(gv.fx.rawA),
		"recovery_auth_sig": bytes.Clone(gv.fx.sigA),
	}
}

func g2Job(ch byte) string { return strings.Repeat(string(ch), 32) }
func g2Session() string    { return strings.Repeat("9", 64) }

func g2BaseAdmitRequest(job, action, target string) ProdAdmitRequest {
	return ProdAdmitRequest{
		Job: job, Action: action, Target: target, Session: g2Session(),
		Origin: "https://192.168.1.1", Authenticated: true, OriginOK: true,
		CheckEnablement: func() error { return nil },
	}
}

func g2AssertArmed(t *testing.T, vaultDir, job, action, oldVer, newVer string) record {
	t.Helper()
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	s, err := v.load()
	if err != nil {
		t.Fatal(err)
	}
	if s.Phase != armed || s.Job != job || s.Action != action || s.Old.Version != oldVer || s.Next.Version != newVer {
		t.Fatalf("unexpected armed state: %+v", s)
	}
	return s
}

func TestG2ProductionAdmissionThreePathsTo202(t *testing.T) {
	w := newG2AdmissionWorld(t)

	t.Run("online", func(t *testing.T) {
		s := w.setup(t, "0.4.0")
		s.prepareVault(t, nil, "", nil)
		target := w.versions["0.4.1"]
		g2InstallOnlineFetch(t, target)
		env := newG2AdmissionEnv(t, s, true, true)
		oldEnv := prodNewAdmissionEnv
		prodNewAdmissionEnv = func(ProductionPaths) environment { return env }
		defer func() { prodNewAdmissionEnv = oldEnv }()
		job := g2Job('1')
		req := g2BaseAdmitRequest(job, "upgrade", target.mats.PanelSHA)
		reserveCalls := 0
		req.ReserveJournal = func() (bool, error) { reserveCalls++; return true, nil }
		armed := 0
		req.OnArmed = func() { armed++ }
		c := NewProdMachineController(s.paths)
		w := httptest.NewRecorder()
		res := c.AdmitProduction(context.Background(), w, req)
		if res.Status != 202 || !res.Committed || res.ErrorCode != "" {
			t.Fatalf("online admission result = %+v", res)
		}
		if w.Code != 202 || reserveCalls != 1 || armed != 1 || !env.launchSeen {
			t.Fatalf("code=%d reserve=%d armed=%d launch=%v", w.Code, reserveCalls, armed, env.launchSeen)
		}
		g2AssertArmed(t, s.vaultDir, job, "upgrade", "0.4.0", "0.4.1")
	})

	t.Run("offline", func(t *testing.T) {
		s := w.setup(t, "0.4.0")
		s.prepareVault(t, nil, "", nil)
		target := w.versions["0.4.1"]
		env := newG2AdmissionEnv(t, s, false, true)
		oldEnv := prodNewAdmissionEnv
		prodNewAdmissionEnv = func(ProductionPaths) environment { return env }
		defer func() { prodNewAdmissionEnv = oldEnv }()
		job := g2Job('2')
		req := g2BaseAdmitRequest(job, "upgrade", target.mats.PanelSHA)
		req.Parts = g2OfflineParts(target)
		reserveCalls := 0
		req.ReserveJournal = func() (bool, error) { reserveCalls++; return true, nil }
		c := NewProdMachineController(s.paths)
		res := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req)
		if res.Status != 202 || !res.Committed || reserveCalls != 1 {
			t.Fatalf("offline admission result = %+v reserve=%d", res, reserveCalls)
		}
		g2AssertArmed(t, s.vaultDir, job, "upgrade", "0.4.0", "0.4.1")
	})

	t.Run("manual_rollback", func(t *testing.T) {
		// Current version is 0.4.2; verified 0.4.1 material was persisted earlier
		// with its own R credential. Rollback must authenticate the target with
		// 0.4.1's R material, never the floor's.
		s := w.setup(t, "0.4.2")
		targetVer := w.versions["0.4.1"]
		backupJob := g2Job('3')
		s.prepareVault(t, []g2Version{targetVer}, backupJob, &targetVer)
		env := newG2AdmissionEnv(t, s, true, true)
		oldEnv := prodNewAdmissionEnv
		prodNewAdmissionEnv = func(ProductionPaths) environment { return env }
		defer func() { prodNewAdmissionEnv = oldEnv }()
		job := g2Job('4')
		req := g2BaseAdmitRequest(job, "rollback", backupJob)
		reserveCalls := 0
		req.ReserveJournal = func() (bool, error) { reserveCalls++; return true, nil }
		c := NewProdMachineController(s.paths)
		res := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req)
		if res.Status != 202 || !res.Committed || reserveCalls != 1 {
			t.Fatalf("rollback admission result = %+v reserve=%d", res, reserveCalls)
		}
		g2AssertArmed(t, s.vaultDir, job, "rollback", "0.4.2", "0.4.1")
		v, err := makeTestVaultAt(t, s.vaultDir)
		if err != nil {
			t.Fatal(err)
		}
		defer v.close()
		mats, rawA, rawASig, err := loadPersistedVersionMaterialsWithKeys(v, "0.4.1", w.pkeys, w.recPubs)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rawA, targetVer.fx.rawA) || !bytes.Equal(rawASig, targetVer.fx.sigA) || mats.Version != "0.4.1" {
			t.Fatal("rollback did not retain target version R material")
		}
	})
}

func TestG2LostAckReturns503AndKeepsNonRedispatchableState(t *testing.T) {
	w := newG2AdmissionWorld(t)
	s := w.setup(t, "0.4.0")
	s.prepareVault(t, nil, "", nil)
	target := w.versions["0.4.1"]
	g2InstallOnlineFetch(t, target)
	env := newG2AdmissionEnv(t, s, false, false) // real launch, no ACK written
	oldEnv := prodNewAdmissionEnv
	prodNewAdmissionEnv = func(ProductionPaths) environment { return env }
	defer func() { prodNewAdmissionEnv = oldEnv }()
	job := g2Job('5')
	req := g2BaseAdmitRequest(job, "upgrade", target.mats.PanelSHA)
	reserveCalls := 0
	req.ReserveJournal = func() (bool, error) { reserveCalls++; return true, nil }
	c := NewProdMachineController(s.paths)
	res := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req)
	if res.Status != 503 || res.ErrorCode != "ERR_OPERATION_UNKNOWN" || !res.LeavePreparing || res.Committed {
		t.Fatalf("lost ACK result = %+v", res)
	}
	if reserveCalls != 1 {
		t.Fatalf("reserve calls = %d", reserveCalls)
	}
	ok, st, err := c.HasInFlightMatching("", job, "")
	if err != nil || !ok || st.Phase != string(prepared) || st.Job != job {
		t.Fatalf("in-flight check = ok:%v st:%+v err:%v", ok, st, err)
	}
	if ok, _, err := c.HasInFlightMatching("", g2Job('6'), ""); !errors.Is(err, ErrInFlightMismatch) || ok {
		t.Fatalf("wrong job must fail closed with mismatch, got ok=%v err=%v", ok, err)
	}
	v, err := makeTestVaultAt(t, s.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	before, err := v.load()
	v.close()
	if err != nil || before.Phase != prepared || before.Job != job {
		t.Fatalf("prepared state not preserved: %+v err=%v", before, err)
	}
	// A second admission must not re-dispatch while the non-open prepared
	// record holds mutual exclusion.
	req2 := g2BaseAdmitRequest(g2Job('7'), "upgrade", target.mats.PanelSHA)
	reserve2 := 0
	req2.ReserveJournal = func() (bool, error) { reserve2++; return true, nil }
	res2 := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req2)
	if res2.Status == 202 || res2.Committed {
		t.Fatalf("second admission must not succeed: %+v", res2)
	}
	if res2.Status != 409 || res2.ErrorCode != "ERR_MANUAL_REQUIRED" || reserve2 != 0 {
		t.Fatalf("second admission = %+v reserve=%d", res2, reserve2)
	}
	v, err = makeTestVaultAt(t, s.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	after, err := v.load()
	v.close()
	if err != nil || after.Phase != prepared || after.Job != job || after.Nonce != before.Nonce {
		t.Fatalf("state mutated by second admission: before=%+v after=%+v err=%v", before, after, err)
	}
}

func g2TreeSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	var names []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		names = append(names, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	for _, rel := range names {
		path := filepath.Join(root, rel)
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.IsDir() {
			out[rel] = "dir:" + fi.Mode().String()
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		out[rel] = "file:" + fi.Mode().String() + ":" + digest(b)
	}
	return out
}

func g2EqualSnapshot(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestG2D6DriftZeroWriteAndTruthfulAuthOrigin(t *testing.T) {
	w := newG2AdmissionWorld(t)
	s := w.setup(t, "0.4.0")
	s.prepareVault(t, nil, "", nil)
	target := w.versions["0.4.1"]
	g2InstallOnlineFetch(t, target)
	env := newG2AdmissionEnv(t, s, false, true)
	oldEnv := prodNewAdmissionEnv
	prodNewAdmissionEnv = func(ProductionPaths) environment { return env }
	defer func() { prodNewAdmissionEnv = oldEnv }()
	c := NewProdMachineController(s.paths)

	// D6 drift between the server pre-flight check and the in-lock second
	// check: 503 with zero vault writes and zero journal reservation.
	before := g2TreeSnapshot(t, s.vaultDir)
	checks, reserve := 0, 0
	req := g2BaseAdmitRequest(g2Job('8'), "upgrade", target.mats.PanelSHA)
	req.CheckEnablement = func() error {
		checks++
		if checks == 2 {
			return errors.New("enablement revoked")
		}
		return nil
	}
	req.ReserveJournal = func() (bool, error) { reserve++; return true, nil }
	res := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req)
	if res.Status != 503 || res.ErrorCode != "ERR_LOCAL_ENABLEMENT_REQUIRED" || res.LeavePreparing || res.Committed {
		t.Fatalf("D6 drift result = %+v", res)
	}
	if checks != 2 || reserve != 0 {
		t.Fatalf("checks=%d reserve=%d", checks, reserve)
	}
	if after := g2TreeSnapshot(t, s.vaultDir); !g2EqualSnapshot(before, after) {
		t.Fatalf("D6 drift wrote to vault: before=%v after=%v", before, after)
	}

	// Auth failure: rejected before D6/reserve/vault writes.
	checks, reserve = 0, 0
	badAuth := g2BaseAdmitRequest(g2Job('9'), "upgrade", target.mats.PanelSHA)
	badAuth.Authenticated = false
	badAuth.CheckEnablement = func() error { checks++; return nil }
	badAuth.ReserveJournal = func() (bool, error) { reserve++; return true, nil }
	res = c.AdmitProduction(context.Background(), httptest.NewRecorder(), badAuth)
	if res.Status != 403 || res.ErrorCode != "ERR_CONFIRMATION" || res.Committed || checks != 0 || reserve != 0 {
		t.Fatalf("auth failure result=%+v checks=%d reserve=%d", res, checks, reserve)
	}
	if after := g2TreeSnapshot(t, s.vaultDir); !g2EqualSnapshot(before, after) {
		t.Fatal("auth failure wrote to vault")
	}

	// Same-origin failure: truthfully rejected, never coerced to canonical origin.
	checks, reserve = 0, 0
	badOrigin := g2BaseAdmitRequest(g2Job('a'), "upgrade", target.mats.PanelSHA)
	badOrigin.OriginOK = false
	badOrigin.Origin = "https://evil.invalid"
	badOrigin.CheckEnablement = func() error { checks++; return nil }
	badOrigin.ReserveJournal = func() (bool, error) { reserve++; return true, nil }
	res = c.AdmitProduction(context.Background(), httptest.NewRecorder(), badOrigin)
	if res.Status != 403 || res.ErrorCode != "ERR_ORIGIN" || res.Committed || checks != 0 || reserve != 0 {
		t.Fatalf("origin failure result=%+v checks=%d reserve=%d", res, checks, reserve)
	}
	if after := g2TreeSnapshot(t, s.vaultDir); !g2EqualSnapshot(before, after) {
		t.Fatal("origin failure wrote to vault")
	}
	// A validated request must carry a non-empty actual Origin; the handler's
	// validated actual origin (for example https://192.168.1.1 used by the 202
	// admission tests) is passed through unchanged rather than replaced by a
	// fixed loopback constant.
	checks, reserve = 0, 0
	emptyOrigin := g2BaseAdmitRequest(g2Job('a'), "upgrade", target.mats.PanelSHA)
	emptyOrigin.Origin = ""
	emptyOrigin.OriginOK = true
	emptyOrigin.CheckEnablement = func() error { checks++; return nil }
	emptyOrigin.ReserveJournal = func() (bool, error) { reserve++; return true, nil }
	res = c.AdmitProduction(context.Background(), httptest.NewRecorder(), emptyOrigin)
	if res.Status != 403 || res.ErrorCode != "ERR_ORIGIN" || res.Committed || checks != 1 || reserve != 0 {
		t.Fatalf("empty origin result=%+v checks=%d reserve=%d", res, checks, reserve)
	}
	if after := g2TreeSnapshot(t, s.vaultDir); !g2EqualSnapshot(before, after) {
		t.Fatal("empty origin failure wrote to vault")
	}
}

func TestG2IdentifierContractServerSessionAndJob(t *testing.T) {
	w := newG2AdmissionWorld(t)
	s := w.setup(t, "0.4.0")
	s.prepareVault(t, nil, "", nil)
	target := w.versions["0.4.1"]
	g2InstallOnlineFetch(t, target)
	c := NewProdMachineController(s.paths)

	base := func() ProdAdmitRequest {
		req := g2BaseAdmitRequest(g2Job('b'), "upgrade", target.mats.PanelSHA)
		req.ReserveJournal = func() (bool, error) { return false, errors.New("must not reserve") }
		return req
	}
	cases := []struct {
		name       string
		mutate     func(*ProdAdmitRequest)
		wantStatus int
		wantCode   string
	}{
		{"short_session_32hex", func(r *ProdAdmitRequest) { r.Session = strings.Repeat("a", 32) }, 400, "ERR_OPERATION_ID"},
		{"empty_session", func(r *ProdAdmitRequest) { r.Session = "" }, 400, "ERR_OPERATION_ID"},
		{"long_session_65hex", func(r *ProdAdmitRequest) { r.Session = strings.Repeat("a", 65) }, 400, "ERR_OPERATION_ID"},
		{"job_64hex", func(r *ProdAdmitRequest) { r.Job = strings.Repeat("b", 64) }, 400, "ERR_OPERATION_ID"},
		{"job_short", func(r *ProdAdmitRequest) { r.Job = strings.Repeat("b", 31) }, 400, "ERR_OPERATION_ID"},
		{"job_uppercase", func(r *ProdAdmitRequest) { r.Job = strings.Repeat("B", 32) }, 400, "ERR_OPERATION_ID"},
		{"offline_action_name", func(r *ProdAdmitRequest) { r.Action = "offline" }, 400, "ERR_OPERATION_ID"},
		{"valid_64_session_32_job_reaches_digest", func(r *ProdAdmitRequest) { r.Target = strings.Repeat("c", 64) }, 400, "ERR_DIGEST"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := base()
			tc.mutate(&req)
			res := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req)
			if res.Status != tc.wantStatus || res.ErrorCode != tc.wantCode || res.Committed {
				t.Fatalf("got %+v, want %d %s", res, tc.wantStatus, tc.wantCode)
			}
		})
	}
	// A valid 64-hex session and 32-hex job pass identifier validation and
	// reach the vault stage (409 for a missing vault, never ERR_OPERATION_ID).
	t.Run("valid_identifiers_accepted_until_vault", func(t *testing.T) {
		req := base()
		req.ReserveJournal = nil
		savedVault := s.paths.VaultDir
		s.paths.VaultDir = filepath.Join(s.base, "absent-vault")
		// The controller opened no vault before identifier validation; use a
		// fresh controller for the missing-vault path.
		c2 := NewProdMachineController(s.paths)
		_ = savedVault
		res := c2.AdmitProduction(context.Background(), httptest.NewRecorder(), req)
		if res.Status != 409 || res.ErrorCode != "ERR_BUSY" || res.Committed {
			t.Fatalf("valid 64-hex session rejected or wrong stage: %+v", res)
		}
	})
}

func TestG2ConsecutiveUpgradesThenOfflineRollbackUsesVersionR(t *testing.T) {
	w := newG2AdmissionWorld(t)
	s := w.setup(t, "0.4.0")
	s.prepareVault(t, nil, "", nil)

	updateCurrent := func(v g2Version) {
		// Simulate only the installed panel settlement; intentionally do NOT
		// rewrite the external MaterialDir. Current-version R materials must be
		// loaded automatically from the vault's persisted versioned store.
		if err := os.WriteFile(s.panelBin, v.mats.PanelBytes, 0755); err != nil {
			t.Fatal(err)
		}
		s.current = v
	}
	settleVault := func(v g2Version, backupJob string, backupVer *g2Version) {
		va, err := makeTestVaultAt(t, s.vaultDir)
		if err != nil {
			t.Fatal(err)
		}
		defer va.close()
		if _, id, err := va.read("panel", 0555); err == nil {
			if err := va.remove("panel", id, 0555); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := va.create("panel", v.mats.PanelBytes, 0555); err != nil {
			t.Fatal(err)
		}
		if backupJob != "" {
			if backupVer == nil {
				t.Fatal("backup version required")
			}
			id, err := va.create("backup-"+backupJob, backupVer.mats.PanelBytes, 0555)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(metadata{Job: backupJob, Old: backupVer.mats.PanelProof, Original: id, Copy: id})
			if _, err := va.create("backup-"+backupJob+".json", raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := va.save(record{Phase: idle}); err != nil {
			t.Fatal(err)
		}
	}

	v040, v041, v042 := w.versions["0.4.0"], w.versions["0.4.1"], w.versions["0.4.2"]
	var fetchTarget g2Version
	oldFetch := prodFetchTarget
	prodFetchTarget = func(context.Context, string) (ProductionTarget, error) {
		return ProductionTarget{
			Bundle:       Bundle{Manifest: bytes.Clone(fetchTarget.fx.rawM), Signature: bytes.Clone(fetchTarget.fx.sigM), Binary: bytes.Clone(fetchTarget.mats.PanelBytes)},
			Manifest:     fetchTarget.fx.m,
			Tag:          fetchTarget.fx.tag,
			Version:      fetchTarget.fx.version,
			Commit:       fetchTarget.fx.commit,
			RecoveryAuth: bytes.Clone(fetchTarget.fx.rawA),
			RecoverySig:  bytes.Clone(fetchTarget.fx.sigA),
		}, nil
	}
	defer func() { prodFetchTarget = oldFetch }()

	runUpgrade := func(job string, target g2Version, expectOld, expectNew string) {
		t.Helper()
		fetchTarget = target
		env := newG2AdmissionEnv(t, s, false, true)
		oldEnv := prodNewAdmissionEnv
		prodNewAdmissionEnv = func(ProductionPaths) environment { return env }
		defer func() { prodNewAdmissionEnv = oldEnv }()
		req := g2BaseAdmitRequest(job, "upgrade", target.mats.PanelSHA)
		req.ReserveJournal = func() (bool, error) { return true, nil }
		c := NewProdMachineController(s.paths)
		if res := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req); res.Status != 202 || !res.Committed {
			t.Fatalf("upgrade %s->%s result=%+v", expectOld, expectNew, res)
		}
		g2AssertArmed(t, s.vaultDir, job, "upgrade", expectOld, expectNew)
	}

	// Step 1: 0.4.0 -> 0.4.1
	runUpgrade(g2Job('d'), v041, v040.fx.version, v041.fx.version)
	// Step 2: 0.4.1 -> 0.4.2 (after simulated panel settle). MaterialDir is
	// deliberately left at 0.4.0: resolveCurrentMaterials must automatically
	// load 0.4.1's persisted version material (including R) from the vault.
	updateCurrent(v041)
	settleVault(v041, "", nil)
	staged, serr := VerifyProductionMaterialDir(s.paths.MaterialDir, "")
	if serr != nil || staged.Version != v040.fx.version {
		t.Fatalf("test precondition: staged MaterialDir must remain stale 0.4.0, got %q err=%v", staged.Version, serr)
	}
	runUpgrade(g2Job('e'), v042, v041.fx.version, v042.fx.version)

	// Step 3: offline rollback 0.4.2 -> 0.4.1 must authenticate with 0.4.1's
	// per-version R material (not floor 0.4.0 and not current 0.4.2).
	backupJob := g2Job('f')
	updateCurrent(v042)
	settleVault(v042, backupJob, &v041)
	// Simulate 0.4.1 already persisted by the consecutive upgrade path.
	live, err := makeTestVaultAt(t, s.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	mats041, rawA041, rawASig041, lerr := loadPersistedVersionMaterialsWithKeys(live, v041.fx.version, w.pkeys, w.recPubs)
	_ = mats041
	if lerr != nil {
		live.close()
		t.Fatalf("0.4.1 version material was not persisted by consecutive upgrade: %v", lerr)
	}
	if !bytes.Equal(rawA041, v041.fx.rawA) || !bytes.Equal(rawASig041, v041.fx.sigA) {
		live.close()
		t.Fatal("persisted 0.4.1 R material does not match 0.4.1")
	}
	live.close()
	env := newG2AdmissionEnv(t, s, false, true)
	oldEnv := prodNewAdmissionEnv
	prodNewAdmissionEnv = func(ProductionPaths) environment { return env }
	defer func() { prodNewAdmissionEnv = oldEnv }()
	job := g2Job('a')
	req := g2BaseAdmitRequest(job, "rollback", backupJob)
	req.ReserveJournal = func() (bool, error) { return true, nil }
	c := NewProdMachineController(s.paths)
	if res := c.AdmitProduction(context.Background(), httptest.NewRecorder(), req); res.Status != 202 || !res.Committed {
		t.Fatalf("offline rollback 0.4.2->0.4.1 result=%+v", res)
	}
	g2AssertArmed(t, s.vaultDir, job, "rollback", v042.fx.version, v041.fx.version)
	live, err = makeTestVaultAt(t, s.vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer live.close()
	_, gotA, gotSig, err := loadPersistedVersionMaterialsWithKeys(live, v041.fx.version, w.pkeys, w.recPubs)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotA, v041.fx.rawA) || !bytes.Equal(gotSig, v041.fx.sigA) {
		t.Fatal("rollback did not use 0.4.1 R material")
	}
	if bytes.Equal(gotA, v040.fx.rawA) || bytes.Equal(gotA, v042.fx.rawA) {
		t.Fatal("rollback matched floor/current R material instead of 0.4.1")
	}
	// The offline rollback binding verification also selects 0.4.1's R.
	if _, _, _, rbA, rbSig, rerr := c.readRollbackBinding(backupJob, backupJob); rerr != nil || !bytes.Equal(rbA, v041.fx.rawA) || !bytes.Equal(rbSig, v041.fx.sigA) {
		t.Fatalf("rollback binding selected wrong R material: err=%v", rerr)
	}
}
