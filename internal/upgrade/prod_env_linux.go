//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// Production panel paths aligned with deploy/openwrt/daepulse.init and
	// DefaultProductionPaths().PanelBin (never relative to cwd).
	prodDefaultInitPath    = "/etc/init.d/daepulse"
	prodDefaultPanelBin    = "/usr/bin/daepulse"
	prodDefaultPanelData   = "/etc/daepulse"
	prodDefaultPanelCfg    = "/etc/daepulse/config.yaml"
	prodDefaultDaeCfg      = "/etc/dae/config.dae"
	prodDefaultDaeAPI      = "http://127.0.0.1:9527/api/v1"
	prodDefaultPanelLis    = "0.0.0.0:8765"
	prodManagedLaunchGrace = 15 * time.Minute
)

// absolute-path config files. Fail-closed on missing/malformed config or
// unreadable hashes (never zero/fallback placeholder hashes, never port-guessing).
type prodRecoverEnv struct {
	paths          ProductionPaths
	svc            *ProcdService
	daeSvc         *ProcdService
	initScript     string
	panelBin       string
	dataDir        string
	listen         string
	configPath     string
	cfgFilePresent bool
	cfgLoadErr     error
	daeCfgPath     string
	daeAPIURL      string

	pendingStop atomic.Bool // true only while an explicit stop/switch step is active

	mu        sync.Mutex
	inst      process
	startedID fileID
	nowFn     func() time.Time // injectable clock for unit tests; nil => CLOCK_BOOTTIME
	httpProbe func(string) reply
}

type effectivePanelConfig struct {
	Server struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
	} `yaml:"server"`
	Dae struct {
		APIURL string `yaml:"api_url"`
	} `yaml:"dae"`
	Studio struct {
		ConfigPath string `yaml:"config_path"`
	} `yaml:"studio"`
}

// parseInitScriptFields extracts BIN=, DATA_DIR= and ADDR= from an OpenWrt
// procd init script without executing it. Values must be simple absolute or
// host:port tokens (quoted strings unwrapped).
func parseInitScriptFields(raw string) (bin, dataDir, addr string) {
	unquote := func(v string) string {
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			return v[1 : len(v)-1]
		}
		return v
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, k := range []string{"BIN", "DATA_DIR", "ADDR"} {
			if strings.HasPrefix(line, k+"=") {
				val := unquote(line[len(k)+1:])
				switch k {
				case "BIN":
					bin = val
				case "DATA_DIR":
					dataDir = val
				case "ADDR":
					addr = val
				}
			}
		}
	}
	return
}

func resolveAbsoluteConfigPath() string {
	p := os.Getenv("DAEPULSE_CONFIG")
	if p != "" && filepath.IsAbs(p) {
		return p
	}
	return prodDefaultPanelCfg
}

func readAbsoluteFile(path string, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("config path must be absolute: %q", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("read/limit error on %s", path)
	}
	return b, nil
}

// loadEffectiveConfig derives listen address, panel binary, data dir and dae
// API/config paths from the real init script and absolute config.yaml. When
// init script or config.yaml cannot be read, returns an error so callers fail
// closed instead of guessing default ports or hashes.
func (e *prodRecoverEnv) loadEffectiveConfig() error {
	initB, err := readAbsoluteFile(e.initScript, 1<<20)
	if err != nil {
		return fmt.Errorf("read init script %s: %w", e.initScript, err)
	}
	bin, dataDir, addr := parseInitScriptFields(string(initB))
	if bin != "" {
		if !filepath.IsAbs(bin) {
			return fmt.Errorf("init BIN not absolute: %q", bin)
		}
		e.panelBin = bin
	}
	if dataDir != "" {
		if !filepath.IsAbs(dataDir) {
			return fmt.Errorf("init DATA_DIR not absolute: %q", dataDir)
		}
		e.dataDir = dataDir
	}
	if e.configPath == "" {
		e.configPath = resolveAbsoluteConfigPath()
	} else if !filepath.IsAbs(e.configPath) {
		return fmt.Errorf("config path not absolute: %q", e.configPath)
	}
	if e.daeCfgPath == "" {
		e.daeCfgPath = prodDefaultDaeCfg
	}
	if e.daeAPIURL == "" {
		e.daeAPIURL = prodDefaultDaeAPI
	}
	listenHost, listenPortNum := "0.0.0.0", 8765
	if addr != "" {
		if h, p, serr := net.SplitHostPort(addr); serr == nil {
			listenHost = h
			if n, err := strconv.Atoi(p); err == nil && n > 0 {
				listenPortNum = n
			}
		}
	}
	// Overlay server.port / server.host / dae.api_url / studio.config_path from
	// absolute config.yaml when present. If config.yaml exists it MUST parse;
	// if absent (common when OpenWrt runs purely via init -addr), init values
	// remain authoritative and config file hash falls back to init script hash.
	cfgB, cerr := readAbsoluteFile(e.configPath, 4<<20)
	e.cfgFilePresent = cerr == nil
	if cerr == nil {
		ec := &effectivePanelConfig{}
		ec.Server.Host = listenHost
		ec.Server.Port = listenPortNum
		if err := yaml.Unmarshal(cfgB, ec); err != nil {
			return fmt.Errorf("parse config.yaml %s: %w", e.configPath, err)
		}
		if ec.Server.Host != "" {
			listenHost = ec.Server.Host
		}
		if ec.Server.Port > 0 && ec.Server.Port < 65536 {
			listenPortNum = ec.Server.Port
		}
		if ec.Dae.APIURL != "" {
			if u, uerr := url.Parse(ec.Dae.APIURL); uerr == nil && u.IsAbs() && u.Host != "" {
				e.daeAPIURL = ec.Dae.APIURL
			}
		}
		if ec.Studio.ConfigPath != "" && filepath.IsAbs(ec.Studio.ConfigPath) {
			e.daeCfgPath = ec.Studio.ConfigPath
		}
	} else if !errors.Is(cerr, syscall.ENOENT) {
		return fmt.Errorf("config.yaml read failed (fail-closed): %w", cerr)
	}
	e.listen = net.JoinHostPort(listenHost, strconv.Itoa(listenPortNum))
	return nil
}

// hashConfigInputs computes 4 real SHA-256 fingerprints of the effective config
// inputs (returns non-nil error on ANY file read failure — never placeholder or
// zero hashes):
//  1. effective config source: config.yaml bytes if present, else init script bytes.
//  2. dae config file (e.daeCfgPath, absolute) bytes sha — missing/unreadable returns error.
//  3. effective listen address string sha256.
//  4. effective dae API URL string sha256.
func (e *prodRecoverEnv) hashConfigInputs() ([4]string, error) {
	if err := e.loadEffectiveConfig(); err != nil {
		return [4]string{}, fmt.Errorf("load effective config: %w", err)
	}
	var cfgBytes []byte
	var err error
	if e.cfgFilePresent {
		cfgBytes, err = readAbsoluteFile(e.configPath, 4<<20)
		if err != nil {
			return [4]string{}, fmt.Errorf("hash config.yaml failed: %w", err)
		}
	} else {
		cfgBytes, err = readAbsoluteFile(e.initScript, 1<<20)
		if err != nil {
			return [4]string{}, fmt.Errorf("hash init script failed: %w", err)
		}
	}
	daeBytes, daeErr := readAbsoluteFile(e.daeCfgPath, 4<<20)
	if daeErr != nil {
		return [4]string{}, fmt.Errorf("hash dae config %s failed: %w", e.daeCfgPath, daeErr)
	}
	h3 := sha256.Sum256([]byte("listen=" + e.listen))
	h4 := sha256.Sum256([]byte("dae-api=" + e.daeAPIURL))
	return [4]string{digest(cfgBytes), digest(daeBytes), hex.EncodeToString(h3[:]), hex.EncodeToString(h4[:])}, nil
}

func newProdRecoverEnv(paths ProductionPaths) *prodRecoverEnv {
	initPath := "/etc/init.d/daepulse"
	panelBin := paths.PanelBin
	if panelBin == "" {
		panelBin = prodDefaultPanelBin
	}
	e := &prodRecoverEnv{
		paths:      paths,
		svc:        NewProcdService("daepulse", initPath),
		daeSvc:     NewProcdService("dae", "/etc/init.d/dae"),
		initScript: initPath,
		panelBin:   panelBin,
		dataDir:    prodDefaultPanelData,
		listen:     prodDefaultPanelLis,
		configPath: prodDefaultPanelCfg,
		daeCfgPath: prodDefaultDaeCfg,
		daeAPIURL:  prodDefaultDaeAPI,
	}
	// Best-effort initial load so listen() reflects effective config when
	// available; if config/init not readable we mark unverified and
	// baseline() will fail closed (never silently report healthy/guessed port).
	if err := e.loadEffectiveConfig(); err != nil {
		e.cfgLoadErr = err
	}
	return e
}

// effectiveConfigReady verifies effective config loaded cleanly (retrying once
// if the initial best-effort load failed so tests/provisioning can supply files).
func (e *prodRecoverEnv) effectiveConfigReady() error {
	if e.cfgLoadErr != nil {
		// Retry once in case environment/config was provisioned later.
		if err := e.loadEffectiveConfig(); err != nil {
			e.cfgLoadErr = err
			return err
		}
		e.cfgLoadErr = nil
	}
	return nil
}

func (e *prodRecoverEnv) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	if t, err := sampleClockBoottime(); err == nil {
		return t
	}
	return time.Time{} // clock fault: zero time (checkLeaseExpired rejects via sampleMonoNow)
}

func (e *prodRecoverEnv) advance(d time.Duration) {
	if d > 0 {
		time.Sleep(d)
	}
}

func (e *prodRecoverEnv) alive(p process) bool {
	if !p.valid() {
		return false
	}
	bid, err := readBootIDStrict()
	if err != nil || p.Boot != bid {
		return false
	}
	cur, err := prodProcessProbe(int(p.PID))
	if err != nil {
		return false
	}
	return cur.Ticks == p.Ticks && cur.Boot == bid
}

// upgrader verifies executor is alive AND its executable inode (via direct
// stat("/proc/<pid>/exe")) matches e.paths.Upgrader inode. Never readlink path.
func (e *prodRecoverEnv) upgrader(x executor) bool {
	if !x.valid() || !e.alive(x.Proc) {
		return false
	}
	var exSt, wantSt syscall.Stat_t
	if syscall.Stat(fmt.Sprintf("/proc/%d/exe", x.Proc.PID), &exSt) != nil ||
		syscall.Stat(e.paths.Upgrader, &wantSt) != nil {
		return false
	}
	return exSt.Dev == wantSt.Dev && exSt.Ino == wantSt.Ino
}

// launch starts the worker detached in a new session (Setsid) with NO
// short-lived request-scoped cancel: returning from launch NEVER kills the
// delivered daemon. A dedicated goroutine runs cmd.Wait() (reaps zombies) and
// enforces only a long worker-lifetime timeout kill.
func (e *prodRecoverEnv) launch(job, nonce string) ack {
	cmd := exec.Command(e.paths.Upgrader, "--mode=run", "--job="+job, "--nonce="+nonce)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return ack{job, nonce, executor{}}
	}
	pid := cmd.Process.Pid
	// Background lifecycle: Wait reaps on exit; timer kills ONLY on worker timeout.
	go func() {
		timer := time.NewTimer(prodManagedLaunchGrace)
		defer timer.Stop()
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
			return // exited cleanly and reaped
		case <-timer.C:
			_ = cmd.Process.Kill() // kill on timeout; Wait above reaps it
			<-done
		}
	}()
	// Give the child a brief moment to exec so /proc/<pid>/exe stat is accurate.
	var p process
	for i := 0; i < 20; i++ {
		if pr, err := procProcess(pid); err == nil {
			p = pr
			if exeInodeMatches(pid, e.paths.Upgrader) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !p.valid() {
		_ = cmd.Process.Kill()
		return ack{job, nonce, executor{}}
	}
	return ack{job, nonce, executor{Proc: p, UUID: randomID()}}
}

func exeInodeMatches(pid int, path string) bool {
	var exSt, wantSt syscall.Stat_t
	if syscall.Stat(fmt.Sprintf("/proc/%d/exe", pid), &exSt) != nil || syscall.Stat(path, &wantSt) != nil {
		return false
	}
	return exSt.Dev == wantSt.Dev && exSt.Ino == wantSt.Ino
}

func (e *prodRecoverEnv) stop(p process, d time.Duration) bool {
	e.pendingStop.Store(true)
	defer e.pendingStop.Store(false) // after stop completes there is no pending stop
	budget := minDur(d, 15*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	_ = e.svc.Stop(ctx, budget)
	deadline := time.Now().Add(minDur(d, 10*time.Second))
	for time.Now().Before(deadline) {
		if !e.alive(p) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return !e.alive(p)
}

func minDur(a, b time.Duration) time.Duration {
	if a <= 0 || a > b {
		return b
	}
	return a
}

// quiet is ONLY called in explicit switch/install phases before stopping or
// replacing the live panel (rollback, switch). Requires no live panel listener.
func (e *prodRecoverEnv) quiet() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	running, err := e.svc.ServiceRunning(ctx)
	if err == nil && running {
		return false
	}
	port := listenPort(e.listen)
	return !(port > 0 && len(procTCPInodes(port)) > 0)
}

// supervisedWithoutPendingStop implements the recovery_linux.go:82 finishOld
// contract: finishOld calls it BOTH BEFORE AND AFTER healthy(s, s.Old, true)
// which requires the OLD panel to be ALIVE and serving HTTP 200. Therefore this
// predicate must NOT require the service to be stopped — it verifies that the
// supervisor state is observable and that there is NO pending stop transition
// in progress (no explicit stop pending flag set by us).
func (e *prodRecoverEnv) supervisedWithoutPendingStop() bool {
	if e.pendingStop.Load() {
		return false
	}
	if e.effectiveConfigReady() != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// A successful procd query proves supervisor is reachable and has no
	// wedged query; whether an instance is currently running is intentionally
	// NOT gated to false (running healthy old panel is required by healthy()).
	_, err := e.svc.ServiceRunning(ctx)
	return err == nil
}

// start installs the verified vault panel into panelBin AND runs the verified
// executable so the live process's /proc/<pid>/exe inode equals s.Live (the
// vault `panel` fileID). `id` is the vault panel fileID (s.Live), so we execute
// the pinned vault `panel` directly (identical inode to id) and verify
// stat("/proc/<pid>/exe") == id. We never copy to a new inode and then compare
// against a different Live inode.
func (e *prodRecoverEnv) start(p proof, id fileID) bool {
	if err := e.effectiveConfigReady(); err != nil {
		return false
	}
	vaultPanelPath := filepath.Join(e.paths.VaultDir, "panel")
	pf, err := os.OpenFile(vaultPanelPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	var pst syscall.Stat_t
	if syscall.Fstat(int(pf.Fd()), &pst) != nil || (fileID{pst.Dev, pst.Ino}) != id ||
		pst.Mode&syscall.S_IFMT != syscall.S_IFREG || pst.Nlink != 1 {
		_ = pf.Close()
		return false
	}
	data, rerr := io.ReadAll(io.LimitReader(pf, binaryLimit+1))
	_ = pf.Close()
	if rerr != nil || int64(len(data)) > binaryLimit || digest(data) != p.SHA {
		return false
	}
	// Also keep target panel binary on disk synchronized with the same verified
	// bytes (for normal init starts outside vault context).
	if err := installPanelBinary(e.panelBin, data, 0755); err != nil {
		return false
	}
	// Launch the exact vault panel inode (exec of <vault>/panel yields
	// /proc/<pid>/exe inode == vault panel inode == id == s.Live).
	port := listenPort(e.listen)
	if port <= 0 {
		return false
	}
	args := []string{"-addr", e.listen, "-data-dir", e.dataDir}
	cmd := exec.Command(vaultPanelPath, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return false
	}
	pid := cmd.Process.Pid
	go func() { _ = cmd.Wait() }() // single reaper goroutine, never cancelled on return

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		// Confirm process alive and its REAL executable inode == id (s.Live).
		if pr, err := procProcess(pid); err == nil && exeInodeMatchesFileID(pid, id) {
			// Verify ownership of listen socket via fd socket inode sets.
			fds := fdSocketsForPID(pid)
			for _, ino := range procTCPInodes(port) {
				if fds[ino] {
					e.mu.Lock()
					e.inst = pr
					e.startedID = id
					e.mu.Unlock()
					return true
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	return false
}

func exeInodeMatchesFileID(pid int, id fileID) bool {
	var exSt syscall.Stat_t
	if syscall.Stat(fmt.Sprintf("/proc/%d/exe", pid), &exSt) != nil {
		return false
	}
	return exSt.Dev == id.Dev && exSt.Ino == id.Ino
}

func installPanelBinary(target string, data []byte, mode uint32) error {
	dirPath := filepath.Dir(target)
	tmp, err := os.CreateTemp(dirPath, ".daepulse-panel-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(os.FileMode(mode)); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	if d, err := os.Open(dirPath); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func listenPort(listen string) int {
	_, ps, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(ps)
	if err != nil || n <= 0 || n > 65535 {
		return 0
	}
	return n
}

func loopbackURLHost(listen string) string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	return net.JoinHostPort("127.0.0.1", port)
}

// instanceIDFromExe returns the process identity plus the exact executable
// inode obtained by stat() directly on /proc/<pid>/exe (follows deleted binary).
func processWithExeStat(pid int) (process, fileID, error) {
	pr, err := procProcess(pid)
	if err != nil {
		return process{}, fileID{}, err
	}
	var exSt syscall.Stat_t
	if syscall.Stat(fmt.Sprintf("/proc/%d/exe", pid), &exSt) != nil {
		return process{}, fileID{}, syscall.ENOENT
	}
	return pr, fileID{exSt.Dev, exSt.Ino}, nil
}

// findPanelProcess scans listeners on configured port and verifies BOTH socket
// inode ownership via /proc/<pid>/fd AND executable inode == expected Live id
// (when wantID set). Uses stat("/proc/<pid>/exe") directly — never readlink path.
func (e *prodRecoverEnv) findPanelProcess(port int) (process, fileID, bool) {
	inodes := procTCPInodes(port)
	if len(inodes) == 0 {
		return process{}, fileID{}, false
	}
	wantIno := map[uint64]bool{}
	for _, ino := range inodes {
		wantIno[ino] = true
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return process{}, fileID{}, false
	}
	for _, ent := range ents {
		name := ent.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		fds := fdSocketsForPID(pid)
		owns := false
		for ino := range fds {
			if wantIno[ino] {
				owns = true
				break
			}
		}
		if !owns {
			continue
		}
		pr, exID, err := processWithExeStat(pid)
		if err != nil {
			continue
		}
		// Must correspond to our tracked instance if already recorded, or
		// executable inode must match vault panel inode (never an arbitrary process).
		vf, verr := os.OpenFile(filepath.Join(e.paths.VaultDir, "panel"), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if verr != nil {
			continue
		}
		var vst syscall.Stat_t
		_ = syscall.Fstat(int(vf.Fd()), &vst)
		_ = vf.Close()
		if vst.Dev != exID.Dev || vst.Ino != exID.Ino {
			continue
		}
		return pr, exID, true
	}
	return process{}, fileID{}, false
}

func (e *prodRecoverEnv) instance() process {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.inst
}

// daeProbe returns true ONLY on HTTP 200 with a non-empty JSON body from the
// configured dae API endpoint. HTTP 401 means authentication failed (NOT healthy).
func (e *prodRecoverEnv) daeProbe() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	base, err := url.Parse(e.daeAPIURL)
	if err != nil || !base.IsAbs() || base.Host == "" {
		return false
	}
	u := *base
	// Probe dae version endpoint under the configured base path.
	u.Path = strings.TrimRight(base.Path, "/") + "/version"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false
	}
	if tok := os.Getenv("DAEPULSE_DAE_API_SECRET"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := prodHTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	b, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 || rerr != nil {
		return false
	}
	var js map[string]any
	if json.Unmarshal(b, &js) != nil {
		return false
	}
	return true
}

// baseline returns REAL observed dae process + real config hashes. Fails closed
// (ok=false) when effective config is unreadable, hashes fail, dae process
// cannot be proven alive via socket ownership, or dae HTTP health != 200.
func (e *prodRecoverEnv) baseline() (baseline, bool) {
	if err := e.effectiveConfigReady(); err != nil {
		return baseline{}, false
	}
	cfgH, err := e.hashConfigInputs()
	if err != nil {
		return baseline{}, false
	}
	daeProc, ok := e.findDaeProcess()
	if !ok {
		return baseline{}, false
	}
	if !e.daeProbe() {
		return baseline{}, false
	}
	return baseline{Dae: daeProc, Config: cfgH, Listen: e.listen}, true
}

func (e *prodRecoverEnv) findDaeProcess() (process, bool) {
	u, err := url.Parse(e.daeAPIURL)
	if err != nil || u.Hostname() == "" {
		return process{}, false
	}
	port := 9527
	if ps := u.Port(); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 {
			port = n
		}
	} else if u.Scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	inodes := procTCPInodes(port)
	if len(inodes) == 0 {
		return process{}, false
	}
	wantIno := map[uint64]bool{}
	for _, ino := range inodes {
		wantIno[ino] = true
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return process{}, false
	}
	for _, ent := range ents {
		name := ent.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 1 {
			continue
		}
		fds := fdSocketsForPID(pid)
		owns := false
		for ino := range fds {
			if wantIno[ino] {
				owns = true
				break
			}
		}
		if !owns {
			continue
		}
		if pr, err := procProcess(pid); err == nil && pr.valid() {
			return pr, true
		}
	}
	return process{}, false
}

func (e *prodRecoverEnv) observe() sample {
	if err := e.effectiveConfigReady(); err != nil {
		return sample{Listen: e.listen}
	}
	port := listenPort(e.listen)
	e.mu.Lock()
	inst := e.inst
	e.mu.Unlock()
	var instExe fileID
	if !inst.valid() || !e.alive(inst) {
		p, exID, ok := e.findPanelProcess(port)
		if !ok {
			return sample{Listen: e.listen}
		}
		inst, instExe = p, exID
		e.mu.Lock()
		e.inst = inst
		e.mu.Unlock()
	} else {
		_, exID, err := processWithExeStat(int(inst.PID))
		if err != nil {
			return sample{Listen: e.listen}
		}
		instExe = exID
	}
	base, baseOK := e.baseline()
	daeOK := baseOK && e.daeProbe()
	s := sample{Panel: inst, Listen: e.listen, Base: base, DaeHealthy: daeOK}
	fds := fdSocketsForPID(int(inst.PID))
	for _, ino := range procTCPInodes(port) {
		if fds[ino] {
			s.Owned = append(s.Owned, ino)
			if s.Socket == 0 {
				s.Socket = ino
			}
		}
	}
	// SHA read from the running ELF via stat-pinned /proc/<pid>/exe.
	s.Exe = instExe
	if f, err := os.OpenFile(fmt.Sprintf("/proc/%d/exe", inst.PID), os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
		b, rerr := io.ReadAll(io.LimitReader(f, binaryLimit+1))
		_ = f.Close()
		if rerr == nil && int64(len(b)) <= binaryLimit {
			s.SHA = digest(b)
		}
	}
	s.Get = e.getHTTP
	return s
}

var prodHTTPClient = &http.Client{
	Timeout: 2 * time.Second,
	Transport: &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		},
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
}

func (e *prodRecoverEnv) getHTTP(path string) reply {
	if e.httpProbe != nil {
		return e.httpProbe(path)
	}
	// HTTP health probing goes to loopback even when panel binds 0.0.0.0.
	req, err := http.NewRequest("GET", "http://"+loopbackURLHost(e.listen)+path, nil)
	if err != nil {
		return reply{Code: 0}
	}
	resp, err := prodHTTPClient.Do(req)
	if err != nil {
		return reply{Code: 0}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return reply{Code: resp.StatusCode, MIME: resp.Header.Get("Content-Type"), Body: b}
}
