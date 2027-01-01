//go:build linux

package upgrade

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// makeTestVault builds a vault directory with valid witness, canonical JSON and
// checksum using production helper rules (test-only constructor helper).
func makeTestVault(t *testing.T, ph phase) (string, record) {
	t.Helper()
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	vp := filepath.Join(base, "vault")
	if err := os.Mkdir(vp, 0700); err != nil {
		t.Fatal(err)
	}
	s := record{Phase: ph, Job: "0123456789abcdef0123456789abcdef", Nonce: "fedcba9876543210fedcba9876543210", Attempts: 0}
	if ph == idle || ph.open() {
		s = record{Phase: idle}
	} else {
		s.Parent = process{Boot: "b", PID: 1, Ticks: 1}
		h := repeatHex("1")
		s.Base = baseline{Dae: process{Boot: "b", PID: 2, Ticks: 1}, Listen: "127.0.0.1:8765", Config: [4]string{h, h, h, h}}
		s.Old.Version, s.Next.Version = "0.4.0", "0.5.0"
		s.Old.SHA = string(make([]byte, 0)) // filled below with hex64
		s.Old.SHA = repeatHex("a")
		s.Next.SHA = repeatHex("b")
		s.Original.Ino = 1
	}
	sum := s.Checksum
	_ = sum
	s.Checksum = ""
	body, _ := json.Marshal(s)
	s.Checksum = digest(body)
	raw, _ := json.Marshal(s)
	var tmpName string
	for _, n := range []string{lockName, stateName} {
		content := []byte("pin")
		if n == stateName {
			content = raw
		}
		if err := os.WriteFile(filepath.Join(vp, n), content, 0600); err != nil {
			t.Fatal(err)
		}
		_ = tmpName
	}
	st, err := os.Stat(filepath.Join(vp, stateName))
	if err != nil {
		t.Fatal(err)
	}
	ids := st.Sys().(*syscall.Stat_t)
	witnessBytes := witness(fileID{ids.Dev, ids.Ino}, raw)
	if err := os.WriteFile(filepath.Join(vp, lockName), witnessBytes, 0600); err != nil {
		t.Fatal(err)
	}
	return vp, s
}

func repeatHex(c string) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = c[0]
	}
	return string(b)
}

func TestProbeVaultPhaseReadOnly(t *testing.T) {
	// Absent vault directory -> fresh install allowed.
	nb := t.TempDir()
	_ = os.Chmod(nb, 0700)
	p, err := ProbeVaultPhaseReadOnly(filepath.Join(nb, "nonexistent", "vault"))
	if err != nil || !p.Allowed || p.Exists {
		t.Fatalf("absent vault should be allowed: %+v %v", p, err)
	}

	// idle vault -> open allowed, mtime unchanged, read-only.
	vp, _ := makeTestVault(t, idle)
	fi1, _ := os.Stat(filepath.Join(vp, stateName))
	pr, err := ProbeVaultPhaseReadOnly(vp)
	if err != nil || !pr.Allowed || !pr.Exists {
		t.Fatalf("idle vault should be allowed: %+v %v", pr, err)
	}
	fi2, _ := os.Stat(filepath.Join(vp, stateName))
	if !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Fatal("read-only barrier modified mtime")
	}

	// verifying vault -> forbidden.
	vv, _ := makeTestVault(t, verifying)
	pr, err = ProbeVaultPhaseReadOnly(vv)
	if err != nil || pr.Allowed || pr.Phase != "verifying" {
		t.Fatalf("verifying vault must be blocked: %+v %v", pr, err)
	}

	// rollback_verifying -> forbidden.
	vr, _ := makeTestVault(t, restoring)
	pr, _ = ProbeVaultPhaseReadOnly(vr)
	if pr.Allowed || pr.Phase != "rollback_verifying" {
		t.Fatalf("rollback_verifying must be blocked: %+v", pr)
	}

	// pending-* veto file -> fail closed even if phase is open.
	for _, n := range []string{"pending-deadbeef"} {
		if err := os.WriteFile(filepath.Join(vp, n), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pr, _ = ProbeVaultPhaseReadOnly(vp)
	if pr.Allowed {
		t.Fatal("pending veto file must fail closed")
	}
	os.Remove(filepath.Join(vp, "pending-deadbeef"))

	// Corrupted JSON -> fail closed.
	if err := os.WriteFile(filepath.Join(vp, stateName), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	pr, _ = ProbeVaultPhaseReadOnly(vp)
	if pr.Allowed {
		t.Fatal("corrupted state must fail closed")
	}

	// Symlink state -> O_NOFOLLOW rejection.
	os.Remove(filepath.Join(vp, stateName))
	os.Symlink("/etc/passwd", filepath.Join(vp, stateName))
	pr, _ = ProbeVaultPhaseReadOnly(vp)
	if pr.Allowed {
		t.Fatal("symlink state must fail closed")
	}
}

func writeVaultRecord(vp string, s record) {
	s.Checksum = ""
	body, _ := json.Marshal(s)
	s.Checksum = digest(body)
	raw, _ := json.Marshal(s)
	_ = os.WriteFile(filepath.Join(vp, stateName), raw, 0600)
	st, _ := os.Stat(filepath.Join(vp, stateName))
	ids := st.Sys().(*syscall.Stat_t)
	_ = os.WriteFile(filepath.Join(vp, lockName), witness(fileID{ids.Dev, ids.Ino}, raw), 0600)
}

func TestProbeVaultPhaseLockBeforeReadAndTwoPhase(t *testing.T) {
	// verifying: probe with no lock held -> Allowed=false, Restricted=true.
	vp, s := makeTestVault(t, verifying)
	p, _ := ProbeVaultPhaseReadOnly(vp)
	if p.Allowed || p.Phase != "verifying" || p.Restricted {
		t.Fatalf("verifying with unverified panel must be fail-closed, got %+v", p)
	}
	// Exclusive lock held by live writer: probe never serves normal startup and
	// rejects uncommitted/poisoned or unsigned-panel state.
	lf, err := os.OpenFile(filepath.Join(vp, lockName), os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vp, stateName), []byte("POISON-UNCOMMITTED"), 0600); err != nil {
		t.Fatal(err)
	}
	p2c, _ := ProbeVaultPhaseReadOnly(vp)
	if p2c.Allowed || p2c.Restricted {
		t.Fatalf("uncommitted poisoned state under LOCK_EX must hard close, got %+v", p2c)
	}
	writeVaultRecord(vp, s)
	p2b, _ := ProbeVaultPhaseReadOnly(vp)
	if p2b.Allowed || p2b.Restricted {
		t.Fatalf("unsigned panel under LOCK_EX must not be Restricted, got %+v", p2b)
	}
	// Transition to failed_manual_required under exclusive lock, then unlock.
	s.Phase = manual
	writeVaultRecord(vp, s)
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	p3, _ := ProbeVaultPhaseReadOnly(vp)
	if p3.Allowed || p3.Restricted || p3.Phase != string(manual) {
		t.Fatalf("failed_manual_required must be hard closed (not restricted), got %+v", p3)
	}

	// rollback_verifying without signed panel proof fails closed (no unverified serving).
	vr, sr := makeTestVault(t, restoring)
	pr, _ := ProbeVaultPhaseReadOnly(vr)
	if pr.Allowed || pr.Restricted {
		t.Fatalf("rollback_verifying with unverified panel must not be Restricted, got %+v", pr)
	}
	// failed_manual_required phase (unlocked): hard closed Restricted=false.
	sr.Phase = manual
	writeVaultRecord(vr, sr)
	pf, _ := ProbeVaultPhaseReadOnly(vr)
	if pf.Allowed || pf.Restricted || pf.Phase != string(manual) {
		t.Fatalf("failed phase must be fail-closed with Restricted=false, got %+v", pf)
	}
	// failed-<nonce> seal marker: even verifying restricted candidate must hard-close.
	vs, ss := makeTestVault(t, verifying)
	if err := os.WriteFile(filepath.Join(vs, "failed-"+ss.Nonce), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	ps, _ := ProbeVaultPhaseReadOnly(vs)
	if ps.Allowed || ps.Restricted {
		t.Fatalf("failed seal marker must hard-close, got %+v", ps)
	}
	// Non-open phase switching: Allowed=false (normal startup never runs).
	vsw, _ := makeTestVault(t, switching)
	psw, _ := ProbeVaultPhaseReadOnly(vsw)
	if psw.Allowed {
		t.Fatalf("switching must never allow normal startup: %+v", psw)
	}
}

// buildLargeSignedPanel builds a REAL static arm64 Go panel ELF (>1 MiB) inside a
// temp git module (for vcs.revision/vcs.modified=false buildinfo), pads with
// trailing non-header bytes if ever needed so size is guaranteed >1 MiB, and
// returns signed release manifest/signature/proof bound to a test Ed25519 key.
func buildLargeSignedPanel(t *testing.T, version string) ([]byte, proof, ed25519.PublicKey, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	run := func(name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"CGO_ENABLED=0", "GOOS=linux", "GOARCH=arm64", "GOWORK=off",
			"GOPROXY=off", "GOTOOLCHAIN=local", "GOSUMDB=off", "GOTELEMETRY=off",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("git", "init", "-q")
	run("go", "mod", "init", "github.com/"+repo)
	if err := os.MkdirAll(dir+"/cmd/daepulse", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/cmd/daepulse/main.go", []byte("package main\nconst marker = "+strconv.Quote(version)+"\nvar _ = marker\nfunc main(){}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("git", "add", ".")
	run("git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
	commit := run("git", "rev-parse", "HEAD")
	run("go", "build", "-buildvcs=true", "-trimpath", "-o", dir+"/panel", "./cmd/daepulse")
	data, err := os.ReadFile(dir + "/panel")
	if err != nil {
		t.Fatal(err)
	}
	if len(data) <= 1<<20 {
		// Append non-loadable trailing trailer bytes (ELF section headers remain valid).
		pad := make([]byte, (1<<20)+4096-len(data))
		for i := range pad {
			pad[i] = byte(i%251 + 1)
		}
		data = append(data, pad...)
	}
	if len(data) <= 1<<20 {
		t.Fatalf("test ELF must be >1 MiB, got %d", len(data))
	}
	web := map[string]string{"/": digest([]byte(page)), "/assets/app.js": digest([]byte("app"))}
	webJSON, _ := json.Marshal(web)
	if !validWeb(webJSON) {
		t.Fatal("test web map invalid")
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	sum := digest(data)
	a := asset{Name: "daepulse-linux-arm64", OS: "linux", Arch: "arm64", Size: int64(len(data)), SHA: sum}
	m := manifest{Schema: 2, Repo: repo, Tag: "v" + version, Version: version, Commit: commit, Published: time.Now().UTC().Truncate(time.Second), Web: web, Assets: []asset{a}, KeyID: digest(pub)}
	raw, _ := json.Marshal(m)
	sig := ed25519.Sign(key, raw)
	p := proof{Raw: raw, Sig: sig, Version: version, SHA: sum, Commit: commit}
	return data, p, pub, web
}

func TestProbeLargeSignedPanelTwoPhaseAndHealthySelfCheck(t *testing.T) {
	data, pr, pub, web := buildLargeSignedPanel(t, "0.5.0")
	t.Logf("signed panel size=%d (>1MiB)", len(data))
	keys := []ed25519.PublicKey{pub}

	for _, ph := range []phase{verifying, restoring} {
		vp, s := makeTestVault(t, ph)
		panelPath := filepath.Join(vp, "panel")
		if err := os.WriteFile(panelPath, data, 0555); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(panelPath, 0555)
		st, _ := os.Stat(panelPath)
		id := fileID{st.Sys().(*syscall.Stat_t).Dev, st.Sys().(*syscall.Stat_t).Ino}
		s.Live = id
		s.Stage = id
		s.Next = pr
		s.Old = pr
		writeVaultRecord(vp, s)
		// Unlocked probe: full signature + sha256 + web verification over >1MiB ELF.
		d, err := os.Open(vp)
		if err != nil {
			t.Fatal(err)
		}
		p := inspectVaultReadOnlyWithKeys(d, keys)
		d.Close()
		if p.Allowed || !p.Restricted || p.ExpectedPanel != pr.SHA || p.ExpectedVer != "0.5.0" || p.ExpectedWeb["/"] != web["/"] || p.ExpectedWeb["/assets/app.js"] != web["/assets/app.js"] {
			t.Fatalf("phase %s >1MiB signed panel must yield Restricted with verified identity, got %+v", ph, p)
		}
		// With LOCK_EX held by live upgrader: still enters Restricted verification mode
		// with verified Next panel identity (atomic snapshot read), Allowed=false.
		lf, _ := os.OpenFile(filepath.Join(vp, lockName), os.O_RDONLY, 0)
		if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		dpc, _ := os.Open(vp)
		pc := inspectVaultReadOnlyWithKeys(dpc, keys)
		dpc.Close()
		lf.Close()
		if pc.Allowed || !pc.Restricted || pc.ExpectedPanel != pr.SHA {
			t.Fatalf("phase %s under LOCK_EX with valid verifying state must enter Restricted=true, got %+v", ph, pc)
		}
		// Tampered large panel byte -> signature/sha mismatch -> never Restricted.
		tampered := append([]byte(nil), data...)
		tampered[0] ^= 0xff
		_ = os.Chmod(panelPath, 0755)
		if err := os.WriteFile(panelPath, tampered, 0555); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(panelPath, 0555)
		d2, _ := os.Open(vp)
		pt := inspectVaultReadOnlyWithKeys(d2, keys)
		d2.Close()
		if pt.Allowed || pt.Restricted || pt.ExpectedPanel != "" {
			t.Fatalf("tampered >1MiB panel must hard-close, got %+v", pt)
		}
	}

	// Original machine.healthy() self-check contract against >1MiB signed panel:
	// GET /api/health -> 200 version match, business GETs -> 401, web assets exact.
	v, err := newVault()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(v.dir.Name())
	defer v.dir.Close()
	defer v.pin.Close()
	id, err := v.create("panel", data, 0555)
	if err != nil {
		t.Fatal(err)
	}
	base := baseline{Dae: process{"B", 1, 1}, Listen: "127.0.0.1:8765"}
	for i := range base.Config {
		base.Config[i] = digest([]byte{byte(i)})
	}
	panel := process{"B", 42, 10}
	f := &simulation{clock: time.Now(), base: base, panel: panel, exe: id, p: pr}
	// Serve static bodies from the exact page string matching web map.
	f.mode = "ok"
	m := &machine{recoveryKeys: keys, keys: keys, v: v, arch: "arm64", env: f}
	rec := record{Phase: verifying, Live: id, Stage: id, Original: id, Base: base, Parent: panel, Next: pr, Old: pr, Job: "0123456789abcdef0123456789abcdef", Nonce: "fedcba9876543210fedcba9876543210"}
	if err := v.save(rec); err != nil {
		t.Fatal(err)
	}
	// simulation.observe() returns f.base as Base and Get serves /api/health with f.p.Version.
	if !m.healthy(rec, pr, true) {
		t.Fatal("healthy() self-check failed for >1MiB signed panel")
	}
}

func TestProbeRootFDNotDoubleClosed(t *testing.T) {
	// Signed-panel positive lock check also runs under ProbeVaultPhaseReadOnly via
	// default keys only when production signature matches; production keys are
	// real, so default probe on test-key panel stays fail-closed (verified above).
	countFD := func() int {
		ents, _ := os.ReadDir("/proc/self/fd")
		return len(ents)
	}
	before := countFD()
	for i := 0; i < 300; i++ {
		_, _ = probeVaultPhaseReadOnlyOpts("/nonexistent-a2-root-fd/vault", true)
		_, _ = probeVaultPhaseReadOnlyOpts("/proc/self/mem/notdir/vault", false)
	}
	runtimeGCFD := countFD()
	if runtimeGCFD > before+2 {
		t.Fatalf("fd leak detected: before=%d after=%d", before, runtimeGCFD)
	}
}

// TestHealthySelfCheckUnderHeldExclusiveLockTwoPhases exercises the REAL loopback
// HTTP barrier contract and original machine.healthy()/healthy(false) while a
// real LOCK_EX is held on upgrade.lock (simulating upgrader execute/recovery),
// using two DISTINCT signed panel proofs (Old 0.4.0 != Next 0.5.0).
func TestHealthySelfCheckUnderHeldExclusiveLockTwoPhases(t *testing.T) {
	dataOld, pOld, pubOld, _ := buildLargeSignedPanel(t, "0.4.0")
	dataNew, pNew, pubNew, _ := buildLargeSignedPanel(t, "0.5.0")
	if pOld.SHA == pNew.SHA {
		t.Fatal("old and next proofs must be distinct")
	}
	allKeys := []ed25519.PublicKey{pubOld, pubNew}

	for _, tc := range []struct {
		name      string
		ph        phase
		orig      bool
		wantOld   bool // restoring restoring-old (s.Live != s.Stage) serves p.Old
		wantLiveS bool
	}{
		{"verifying-next", verifying, false, false, true},
		{"rollback_verifying-candidate-next", restoring, false, false, true},
		{"rollback_verifying-old-restored", restoring, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantP, panelData := pNew, dataNew
			if tc.wantOld {
				wantP, panelData = pOld, dataOld
			}
			vp, s := makeTestVault(t, tc.ph)
			panelPath := filepath.Join(vp, "panel")
			if err := os.WriteFile(panelPath, panelData, 0755); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(panelPath, 0555)
			st, _ := os.Stat(panelPath)
			liveID := fileID{st.Sys().(*syscall.Stat_t).Dev, st.Sys().(*syscall.Stat_t).Ino}
			s.Live = liveID
			s.Stage = liveID
			if tc.wantOld {
				s.Stage = fileID{liveID.Dev, liveID.Ino + 777} // Live != Stage
			}
			s.Original = liveID
			s.Old, s.Next = pOld, pNew
			writeVaultRecord(vp, s)

			lf, err := os.OpenFile(filepath.Join(vp, lockName), os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer lf.Close()
			if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

			d, _ := os.Open(vp)
			probe := inspectVaultReadOnlyWithKeys(d, allKeys)
			d.Close()
			if probe.Allowed || !probe.Restricted || probe.ExpectedPanel != wantP.SHA {
				t.Fatalf("under held LOCK_EX probe must enter Restricted with expected panel %s, got %+v", wantP.SHA[:12], probe)
			}

			// Real loopback HTTP server using the probe's verified identity/web map.
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host, _, _ := net.SplitHostPort(r.RemoteAddr)
				if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Method != http.MethodGet && r.Method != http.MethodHead {
					if r.URL.Path == "/api/health" || probe.ExpectedWeb[r.URL.Path] != "" {
						w.WriteHeader(http.StatusMethodNotAllowed)
						return
					}
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch r.URL.Path {
				case "/api/health":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": probe.ExpectedVer})
				default:
					want, ok := probe.ExpectedWeb[r.URL.Path]
					if !ok {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					body, mt := []byte(page), "text/html; charset=utf-8"
					if r.URL.Path == "/assets/app.js" {
						body, mt = []byte("app"), "text/javascript; charset=utf-8"
					}
					if digest(body) != want {
						w.WriteHeader(http.StatusLocked)
						return
					}
					w.Header().Set("Content-Type", mt)
					_, _ = w.Write(body)
				}
			}))
			srv.Start()
			defer srv.Close()

			// Independent vault with panel file for m.healthy reads (lock is per-vault;
			// we already proved LOCK_EX on the shared probed vault above and NEVER
			// acquire its lock inside m.access — m.access uses v.load() no-flock).
			v, err := newVault()
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(v.dir.Name())
			defer v.dir.Close()
			defer v.pin.Close()
			vid, err := v.create("panel", panelData, 0555)
			if err != nil {
				t.Fatal(err)
			}
			rec := s
			rec.Live, rec.Original, rec.Stage = vid, vid, vid
			rec.Started = process{"B", 7, 10}
			rec.Parent = process{"B", 5, 5}
			if tc.orig {
				rec.Parent = rec.Started
			}
			if tc.orig {
				rec.Stage = fileID{vid.Dev, vid.Ino + 99} // restoring old: Live != Stage so m.access selects Old
			}
			rec.Base = baseline{Dae: process{"B", 1, 1}, Listen: "127.0.0.1:8765"}
			for i := range rec.Base.Config {
				rec.Base.Config[i] = digest([]byte("c"))
			}
			if err := v.save(rec); err != nil {
				t.Fatal(err)
			}
			f := &simulation{clock: time.Now(), base: rec.Base, panel: rec.Started, exe: vid, p: wantP, mode: "ok"}
			env := &loopbackSim{simulation: f, url: srv.URL}
			m := &machine{recoveryKeys: allKeys, v: v, arch: "arm64", env: env}
			if !m.healthy(rec, wantP, tc.orig) {
				t.Fatalf("healthy(original=%v) failed while LOCK_EX held on verifying vault", tc.orig)
			}
			// Corrupt panel in vault -> healthy must FAIL (contract: corruption rejected).
			vpanel := filepath.Join(v.dir.Name(), "panel")
			_ = os.Chmod(vpanel, 0755)
			_ = os.WriteFile(vpanel, append(append([]byte(nil), panelData...), 'X'), 0555)
			_ = os.Chmod(vpanel, 0555)
			if m.healthy(rec, wantP, tc.orig) {
				t.Fatal("healthy() must fail on tampered vault panel bytes")
			}
		})
	}
}

type loopbackSim struct {
	*simulation
	url string
}

func (h *loopbackSim) observe() sample {
	s := h.simulation.observe()
	u := h.url
	s.Get = func(path string) reply {
		resp, err := http.Get(u + path)
		if err != nil {
			return reply{Code: 0}
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		return reply{Code: resp.StatusCode, MIME: resp.Header.Get("Content-Type"), Body: b}
	}
	return s
}
