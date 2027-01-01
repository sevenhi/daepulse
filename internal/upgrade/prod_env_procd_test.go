//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func freeLocalTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

// fakeProcd simulates procd `/etc/init.d/daepulse start|stop` and ubus service
// list queries. On "start" it spawns a python3 listener whose executable is the
// on-disk e.panelBin so /proc/<pid>/exe inode == managed panel inode.
type fakeProcd struct {
	mu          sync.Mutex
	running     bool
	queryErr    error
	calls       []string
	lastEnvCfg  string
	lastArgs    []string
	proc        *exec.Cmd
	listenPort  int
	panelTarget string
	vaultExeced bool
}

func (f *fakeProcd) killProcLocked() {
	if f.proc != nil && f.proc.Process != nil {
		_ = f.proc.Process.Kill()
		_, _ = f.proc.Process.Wait()
		f.proc = nil
	}
}

func (f *fakeProcd) runner(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name == "ubus" {
		f.calls = append(f.calls, "ubus")
		if f.queryErr != nil {
			return nil, f.queryErr
		}
		if f.running {
			return []byte(`{"daepulse":{"instances":{"main":{"running":true}}}}`), nil
		}
		return []byte(`{"daepulse":{"instances":{"main":{"running":false}}}}`), nil
	}
	if name != "/etc/init.d/daepulse" {
		f.vaultExeced = true
		return nil, errors.New("unexpected direct exec: " + name)
	}
	f.lastArgs = append([]string(nil), args...)
	f.lastEnvCfg = os.Getenv("DAEPULSE_CONFIG")
	f.calls = append(f.calls, "init:"+strings.Join(args, " "))
	if len(args) == 0 {
		return nil, errors.New("no init arg")
	}
	switch args[0] {
	case "start":
		if f.running {
			return nil, nil
		}
		f.killProcLocked()
		script := fmt.Sprintf("import socket,time\ns=socket.socket()\ns.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('127.0.0.1',%d))\ns.listen(8)\ntime.sleep(30)\n", f.listenPort)
		cmd := exec.Command(f.panelTarget, "-c", script)
		cmd.Env = append(os.Environ(), "PYTHONHOME=/usr")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		f.proc = cmd
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if inos, err := prodTCPInodesStrict(f.listenPort); err == nil && len(inos) > 0 {
				f.running = true
				return nil, nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return nil, errors.New("listener never bound")
	case "stop":
		f.killProcLocked()
		f.running = false
		return nil, nil
	}
	return nil, nil
}

func (f *fakeProcd) cleanup() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killProcLocked()
}

func setupFakeProcdEnv(t *testing.T) (*prodRecoverEnv, *fakeProcd, proof, fileID, string) {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available on host")
	}
	pyBytes, err := os.ReadFile(py)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	port := freeLocalTCPPort(t)

	cfgDir := filepath.Join(base, "etc", "daepulse")
	_ = os.MkdirAll(cfgDir, 0755)
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("server:\n  host: 127.0.0.1\n  port: %d\n", port)), 0644); err != nil {
		t.Fatal(err)
	}
	// Fake init script on disk (referenced via InitScript path in test root).
	fakeInit := filepath.Join(base, "etc", "init.d", "daepulse")
	_ = os.MkdirAll(filepath.Dir(fakeInit), 0755)
	initBody := fmt.Sprintf("#!/bin/sh\nBIN=%q\nDATA_DIR=%q\nADDR=\"127.0.0.1:%d\"\nprocd_set_param command \"$BIN\" -addr \"$ADDR\" -data-dir \"$DATA_DIR\"\n", filepath.Join(base, "usr-bin-daepulse"), filepath.Join(base, "data"), port)
	if err := os.WriteFile(fakeInit, []byte(initBody), 0755); err != nil {
		t.Fatal(err)
	}

	vaultDir := filepath.Join(base, "vault")
	_ = os.MkdirAll(vaultDir, 0700)
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	v.close()
	vp := filepath.Join(vaultDir, "panel")
	if err := os.WriteFile(vp, pyBytes, 0755); err != nil {
		t.Fatal(err)
	}
	var pst syscall.Stat_t
	if err := syscall.Stat(vp, &pst); err != nil {
		t.Fatal(err)
	}
	pfid := fileID{pst.Dev, pst.Ino}
	prf := proof{SHA: digest(pyBytes), Version: "0.4.1"}

	e := newProdRecoverEnv(ProductionPaths{
		VaultDir: vaultDir,
		PanelBin: filepath.Join(base, "usr-bin-daepulse"),
		Upgrader: filepath.Join(base, "upgrader"),
	})
	// Override initScript/configPath AFTER newProdRecoverEnv (which initially
	// loads from production default paths).
	e.initScript = fakeInit
	e.configPath = cfgPath
	e.svc = NewProcdService("daepulse", "/etc/init.d/daepulse")
	fp := &fakeProcd{listenPort: port, panelTarget: e.panelBin}
	e.svc.Runner = fp.runner
	if err := e.effectiveConfigReady(); err != nil {
		t.Fatalf("effectiveConfigReady: %v", err)
	}
	if e.panelBin != filepath.Join(base, "usr-bin-daepulse") {
		t.Fatalf("panelBin should stay managed target, got %s", e.panelBin)
	}
	t.Cleanup(fp.cleanup)
	return e, fp, prf, pfid, cfgPath
}

// TestProdProcdManagedLifecycleHandoff exercises start/stop/start handoff via
// procd init script, verified -config args / DAEPULSE_CONFIG env, managed on-disk
// inode identity and absence of direct vault/panel execution.
func TestProdProcdManagedLifecycleHandoff(t *testing.T) {
	e, fp, prf, pfid, cfgPath := setupFakeProcdEnv(t)

	if !e.start(prf, pfid) {
		t.Fatal("procd managed start failed")
	}
	if fp.vaultExeced {
		t.Fatal("vault/panel must never be executed directly")
	}
	if len(fp.lastArgs) == 0 || fp.lastArgs[0] != "start" {
		t.Fatalf("expected init start call, got %v", fp.lastArgs)
	}
	if fp.lastEnvCfg != "" {
		t.Fatalf("must NOT pass DAEPULSE_CONFIG env to procd init (not consumed by stock init), got %q", fp.lastEnvCfg)
	}
	args := e.procdPanelCommandArgs()
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-config "+cfgPath) || !strings.Contains(joined, "-addr 127.0.0.1:") {
		t.Fatalf("procdPanelCommandArgs missing verified -config or -addr: %v", args)
	}

	// Managed on-disk inode matches /proc/<pid>/exe of listener and s.Live sync.
	mid, ok := e.managedPanelExeID()
	if !ok {
		t.Fatal("managedPanelExeID missing")
	}
	inst := e.instance()
	_, exID, ferr := processWithExeStat(int(inst.PID))
	if ferr != nil || exID != mid {
		t.Fatalf("process exe inode (%v, %v) != managed disk inode %v", exID, ferr, mid)
	}
	// Verify managed interface wiring used by state machine syncs s.Live to mid.
	var iface environment = e
	if _, ok := iface.(managedPanelLifecycle); !ok {
		t.Fatal("prodRecoverEnv must implement managedPanelLifecycle")
	}

	// supervisedWithoutPendingStop true while procd running.
	if !e.supervisedWithoutPendingStop() {
		t.Fatal("supervisedWithoutPendingStop should be true when procd running")
	}

	// Stop via procd -> quiet and service not running.
	if !e.stop(process{}, 5*time.Second) {
		t.Fatal("procd managed stop failed")
	}
	if fp.lastArgs[0] != "stop" {
		t.Fatalf("expected stop init call, got %v", fp.lastArgs)
	}
	if !e.quiet() {
		t.Fatal("quiet should be true after clean procd stop with no port listener")
	}
	if e.supervisedWithoutPendingStop() {
		t.Fatal("supervisedWithoutPendingStop must be false when service not running")
	}

	// Restart handoff: new on-disk inode, supervised again.
	if !e.start(prf, pfid) {
		t.Fatal("procd managed restart failed")
	}
	defer e.stop(process{}, 5*time.Second)
	mid2, ok := e.managedPanelExeID()
	if !ok || mid2 == mid {
		t.Fatalf("restart must install fresh on-disk inode (old=%v new=%v)", mid, mid2)
	}
}

func TestProdSupervisedAndQuietFailClosed(t *testing.T) {
	e, fp, _, _, _ := setupFakeProcdEnv(t)

	// 1. procd ubus query EIO -> supervised false.
	fp.mu.Lock()
	fp.queryErr = syscall.EIO
	fp.mu.Unlock()
	if e.supervisedWithoutPendingStop() {
		t.Fatal("procd ubus EIO must fail supervisedWithoutPendingStop")
	}
	if e.quiet() {
		t.Fatal("procd ubus EIO must fail quiet()")
	}

	// 2. procdQueryErrHook -> false.
	fp.mu.Lock()
	fp.queryErr = nil
	fp.mu.Unlock()
	e.procdQueryErrHook = func() error { return syscall.EIO }
	if e.supervisedWithoutPendingStop() {
		t.Fatal("procdQueryErrHook error must fail supervisedWithoutPendingStop")
	}
	e.procdQueryErrHook = nil

	// 3. Socket scan EIO -> quiet false and stop false even when procd not running.
	prodTCPInodesHook = func(port int) ([]uint64, error) { return nil, syscall.EIO }
	defer func() { prodTCPInodesHook = nil }()
	if e.quiet() {
		t.Fatal("socket scan EIO must fail quiet()")
	}
	if e.stop(process{}, 3*time.Second) {
		t.Fatal("socket scan EIO must fail stop()")
	}
	prodTCPInodesHook = nil

	// 4. Service running -> supervisedWithoutPendingStop true; pendingStop -> false.
	fp.mu.Lock()
	fp.running = true
	fp.mu.Unlock()
	if !e.supervisedWithoutPendingStop() {
		t.Fatal("running procd service should be supervised")
	}
	e.pendingStop.Store(true)
	if e.supervisedWithoutPendingStop() {
		t.Fatal("pendingStop must make supervisedWithoutPendingStop false")
	}
	e.pendingStop.Store(false)
	fp.mu.Lock()
	fp.running = false
	fp.mu.Unlock()
}

func TestProdConfigPortNoFallbackAndArgsFlag(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	initP := filepath.Join(base, "init")
	_ = os.WriteFile(initP, []byte("BIN=/usr/bin/daepulse\nDATA_DIR=/etc/daepulse\nADDR=\"0.0.0.0:1234\"\n"), 0644)
	e := &prodRecoverEnv{initScript: initP, configPath: filepath.Join(base, "missing.yaml")}

	// Missing config -> error, never default 8765.
	if err := e.effectiveConfigReady(); err == nil {
		t.Fatal("missing config.yaml must fail closed")
	}
	if e.quiet() || e.supervisedWithoutPendingStop() {
		t.Fatal("missing config.yaml must fail quiet and supervised")
	}

	// Present config WITHOUT server.port -> error (no 8765 or init ADDR port).
	cfgP := filepath.Join(base, "config.yaml")
	_ = os.WriteFile(cfgP, []byte("server:\n  host: 0.0.0.0\n"), 0644)
	e.configPath = cfgP
	if err := e.effectiveConfigReady(); err == nil {
		t.Fatal("config without explicit server.port must fail (no default fallback)")
	}

	// Valid explicit port -> -config flag in args and correct listen port.
	_ = os.WriteFile(cfgP, []byte("server:\n  host: 0.0.0.0\n  port: 19443\n"), 0644)
	if err := e.effectiveConfigReady(); err != nil {
		t.Fatalf("valid config should load: %v", err)
	}
	if e.listen != "0.0.0.0:19443" {
		t.Fatalf("expected listen 0.0.0.0:19443, got %s", e.listen)
	}
	want := []string{"-config", cfgP, "-addr", "0.0.0.0:19443", "-data-dir", e.dataDir}
	got := e.procdPanelCommandArgs()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("procdPanelCommandArgs=%v want %v", got, want)
	}
}

func TestDAEProbeStrictBodyAndProcessInode(t *testing.T) {
	bad := [][]byte{
		nil, []byte(""), []byte("   "), []byte("null"), []byte("{}"), []byte("[]"),
		[]byte(`"0.2.9"`), []byte(`{"foo":"bar"}`), []byte(`{"version":""}`),
		[]byte(`{"api":false}`), []byte(`{"version":null}`), []byte(`{"version":1}`),
		[]byte(`{"engine":{"version":"0.2.9"}}`),
	}
	for _, b := range bad {
		if validDAEVersionBody(b) {
			t.Fatalf("validDAEVersionBody(%q) must be false", b)
		}
	}
	good := [][]byte{
		[]byte(`{"version":"0.2.9"}`),
	}
	for _, b := range good {
		if !validDAEVersionBody(b) {
			t.Fatalf("validDAEVersionBody(%q) must be true", b)
		}
	}

	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	// Copy python binary to custom daeBin path so its inode is distinct from
	// /usr/bin/python3 (foreign process exe inode test).
	daeCopy := filepath.Join(base, "dae-bin")
	pyBytes, _ := os.ReadFile(py)
	if err := os.WriteFile(daeCopy, pyBytes, 0755); err != nil {
		t.Fatal(err)
	}

	runServer := func(exePath string, port int, status int, body string) func() {
		script := fmt.Sprintf(`import base64, http.server, socketserver, os
BODY = base64.b64decode(os.environ['DAE_TEST_BODY'])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(%d)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
srv = socketserver.TCPServer(('127.0.0.1', %d), H)
srv.serve_forever()
`, status, port)
		cmd := exec.Command(exePath, "-c", script)
		cmd.Env = append(os.Environ(), "PYTHONHOME=/usr", "DAE_TEST_BODY="+base64.StdEncoding.EncodeToString([]byte(body)))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		// Wait for listener on port.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if inos, err := prodTCPInodesStrict(port); err == nil && len(inos) > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		return func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }
	}

	cases := []struct {
		name   string
		exe    string
		status int
		body   string
		want   bool
	}{
		{"valid version from real dae inode", daeCopy, 200, `{"version":"0.2.9"}`, true},
		{"null body", daeCopy, 200, `null`, false},
		{"empty object", daeCopy, 200, `{}`, false},
		{"http 401", daeCopy, 401, `{"version":"0.2.9"}`, false},
		{"http 500", daeCopy, 500, `{"version":"0.2.9"}`, false},
		{"foreign python exe inode on port", py, 200, `{"version":"0.2.9"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := freeLocalTCPPort(t)
			cleanup := runServer(tc.exe, port, tc.status, tc.body)
			defer cleanup()
			e := &prodRecoverEnv{
				daeBin:    daeCopy,
				daeAPIURL: fmt.Sprintf("http://127.0.0.1:%d", port),
			}
			if got := e.daeProbe(); got != tc.want {
				t.Fatalf("daeProbe=%v want %v", got, tc.want)
			}
		})
	}
}

type stubAckEnv struct {
	*prodRecoverEnv
	ackOK bool
}

func (s stubAckEnv) ackExecutorInodeOK() bool { return s.ackOK }

func TestPreACKExecutorInodeRefused(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	// Point Upgrader at a different inode (e.g. /usr/bin/python3) != test binary.
	e := &prodRecoverEnv{paths: ProductionPaths{Upgrader: "/usr/bin/python3"}}
	if e.ackExecutorInodeOK() {
		t.Fatal("ackExecutorInodeOK must be false when /proc/self/exe != upgrader target")
	}

	vaultDir := filepath.Join(base, "vault")
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	rec := validManualRecord()
	rec.Phase = prepared
	if err := v.save(rec); err != nil {
		t.Fatal(err)
	}
	m := &machine{v: v, env: stubAckEnv{e, false}}
	if _, err := m.acknowledge(ack{Job: rec.Job, Nonce: rec.Nonce}); !errors.Is(err, denied) {
		t.Fatalf("acknowledge with mismatched executor inode must return denied, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, rec.ackName())); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("no ack file may be persisted when inode mismatched, err=%v", err)
	}
}

func TestCheckLeaseExpiredSingleBootSampleNoWallClock(t *testing.T) {
	origStrict, origMonoE, origNowB := strictBootIDCheck, monoNowE, nowBootID
	defer func() { strictBootIDCheck, monoNowE, nowBootID = origStrict, origMonoE, origNowB }()

	base := time.Unix(1000, 0)
	monoNowE = func() (time.Time, error) { return base.Add(time.Second), nil }
	leaseBoot := "boot-abc"
	until := base.Add(10 * time.Second)

	// Case 1: strict boot_id called exactly once; nowBootID NEVER called (even
	// though nowBootID would return "" triggering old wall-clock fallback).
	strictCalls, nowBootCalls := 0, 0
	strictBootIDCheck = func() (string, error) { strictCalls++; return leaseBoot, nil }
	nowBootID = func() string { nowBootCalls++; return "" }
	exp, err := checkLeaseExpired(time.Now, leaseBoot, until)
	if err != nil || exp != false || strictCalls != 1 || nowBootCalls != 0 {
		t.Fatalf("case1: exp=%v err=%v strictCalls=%d nowBootCalls=%d", exp, err, strictCalls, nowBootCalls)
	}

	// Case 2: strict boot_id read fails (e.g. simulated second read fault) ->
	// must return ErrMonoClockRead, never wall-clock comparison (wall clock
	// after until would otherwise return expired=true with err=nil).
	strictCalls = 0
	strictBootIDCheck = func() (string, error) {
		strictCalls++
		return "", syscall.EIO
	}
	pastWall := time.Now().Add(2 * time.Hour)
	_ = pastWall
	exp, err = checkLeaseExpired(func() time.Time { return time.Now().Add(24 * time.Hour) }, leaseBoot, time.Now().Add(-time.Hour))
	if !errors.Is(err, ErrMonoClockRead) || exp != false || strictCalls != 1 {
		t.Fatalf("case2 EIO must return ErrMonoClockRead without wall-clock: exp=%v err=%v calls=%d", exp, err, strictCalls)
	}

	// Case 3: monotonic sample fails mid-check -> ErrMonoClockRead.
	strictBootIDCheck = func() (string, error) { return leaseBoot, nil }
	monoNowE = func() (time.Time, error) { return time.Time{}, syscall.EIO }
	if _, err := checkLeaseExpired(time.Now, leaseBoot, until); !errors.Is(err, ErrMonoClockRead) {
		t.Fatalf("case3 monotonic sample error must wrap ErrMonoClockRead, got %v", err)
	}
}
