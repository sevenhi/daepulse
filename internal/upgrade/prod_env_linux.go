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
	"net"
	"net/http"
	"net/url"
	"os"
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
	prodDefaultInitPath    = "/etc/init.d/daepulse"
	prodDefaultPanelBin    = "/usr/bin/daepulse"
	prodDefaultDaeBin      = "/usr/bin/dae"
	prodDefaultPanelData   = "/etc/daepulse"
	prodDefaultPanelCfg    = "/etc/daepulse/config.yaml"
	prodDefaultDaeCfg      = "/etc/dae/config.dae"
	prodDefaultDaeAPI      = "http://127.0.0.1:9527/api/v1"
	prodManagedLaunchGrace = 15 * time.Minute
)

// prodTCPInodesHook is injectable for tests to simulate /proc/net/tcp read EIO.
var prodTCPInodesHook func(port int) ([]uint64, error)

// prodTCPInodesTargetHook, when non-nil (tests only), overrides IP+port socket
// lookup for dae target verification.
var prodTCPInodesTargetHook func(port int, ip net.IP) ([]uint64, error)

// parseProcHexIP parses a /proc/net/tcp local_address hex IP (4-byte little-endian
// for IPv4, 16-byte 4x32-bit little-endian for IPv6).
func parseProcHexIP(s string) (net.IP, error) {
	switch len(s) {
	case 8:
		v, err := strconv.ParseUint(s, 16, 32)
		if err != nil {
			return nil, err
		}
		return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24)), nil
	case 32:
		out := make(net.IP, 16)
		for i := 0; i < 4; i++ {
			v, err := strconv.ParseUint(s[i*8:i*8+8], 16, 32)
			if err != nil {
				return nil, err
			}
			out[i*4] = byte(v)
			out[i*4+1] = byte(v >> 8)
			out[i*4+2] = byte(v >> 16)
			out[i*4+3] = byte(v >> 24)
		}
		return out, nil
	}
	return nil, fmt.Errorf("bad hex IP length %d", len(s))
}

// targetIPMatches matches a socket's local IP against the target IP within the
// SAME address family (strict family rule, no cross-family wildcard folding):
//   - wantIP == nil or localIP == nil -> false (unknown target fails closed).
//   - IPv4 target: only IPv4 sockets match; 0.0.0.0 wildcard matches IPv4 only.
//   - IPv6 target: only IPv6 sockets match; :: wildcard matches IPv6 only.
//     (IPv4-mapped IPv6 listeners on dual-stack sockets are matched via To4()
//     equivalence when wantIP is IPv4, never treating native IPv6 :: as IPv4.)
func targetIPMatches(localIP, wantIP net.IP) bool {
	if wantIP == nil || localIP == nil {
		return false
	}
	l4, w4 := localIP.To4(), wantIP.To4()
	if w4 != nil {
		if l4 == nil {
			return false
		}
		return l4.IsUnspecified() || l4.Equal(w4)
	}
	if l4 != nil {
		return false
	}
	return localIP.IsUnspecified() || localIP.Equal(wantIP)
}

func (e *prodRecoverEnv) tcpInodesForTarget(port int, wantIP net.IP) ([]uint64, error) {
	if wantIP == nil {
		return nil, fmt.Errorf("target IP unknown (nil): refusing port-only socket match")
	}
	if prodTCPInodesTargetHook != nil {
		return prodTCPInodesTargetHook(port, wantIP)
	}
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}
	out := map[uint64]bool{}
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" {
				continue
			}
			parts := strings.Split(f[1], ":")
			if len(parts) != 2 {
				return nil, fmt.Errorf("malformed %s local_address %q", name, f[1])
			}
			p, err1 := strconv.ParseUint(parts[1], 16, 16)
			ino, err2 := strconv.ParseUint(f[9], 10, 64)
			lip, lerr := parseProcHexIP(parts[0])
			if err1 != nil || err2 != nil || lerr != nil {
				return nil, fmt.Errorf("malformed %s local endpoint", name)
			}
			if int(p) == port && ino != 0 && targetIPMatches(lip, wantIP) {
				out[ino] = true
			}
		}
	}
	res := make([]uint64, 0, len(out))
	for ino := range out {
		res = append(res, ino)
	}
	return res, nil
}

// prodTCPInodesStrict reads /proc/net/tcp{,6} and propagates read/parse faults
// (e.g. EIO) as errors — never silently treating a failed socket scan as empty.
func prodTCPInodesStrict(port int) ([]uint64, error) {
	if prodTCPInodesHook != nil {
		return prodTCPInodesHook(port)
	}
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid panel port %d", port)
	}
	out := map[uint64]bool{}
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" {
				continue
			}
			parts := strings.Split(f[1], ":")
			if len(parts) != 2 {
				return nil, fmt.Errorf("malformed %s local_address %q", name, f[1])
			}
			p, err1 := strconv.ParseUint(parts[1], 16, 16)
			ino, err2 := strconv.ParseUint(f[9], 10, 64)
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("malformed %s port/inode", name)
			}
			if int(p) == port && ino != 0 {
				out[ino] = true
			}
		}
	}
	res := make([]uint64, 0, len(out))
	for ino := range out {
		res = append(res, ino)
	}
	return res, nil
}

// prodRecoverEnv is the production environment implementing procd-managed panel
// lifecycle: the supervised panel runs strictly under /etc/init.d/daepulse (procd)
// from its installed binary path (panelBin, default /usr/bin/daepulse), never as
// an orphan direct exec of the vault panel file. All supervisor/socket/probe
// errors fail closed (false), never progressing on unknown state.
type prodRecoverEnv struct {
	paths          ProductionPaths
	svc            *ProcdService
	upgraderSvc    *ProcdService
	daeSvc         *ProcdService
	initScript     string
	panelBin       string
	daeBin         string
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
	// panelStartViaInitHook (tests only) replaces default procd start when set;
	// production leaves it nil so panel starts strictly via procd /etc/init.d.
	panelStartViaInitHook func(cfgPath string, args []string) bool
	// procdQueryErrHook (tests only) simulates transient supervisor query error.
	procdQueryErrHook func() error
	probeErr          error // last non-ENOENT process probe error (EIO etc.)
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
	if !filepath.IsAbs(path) || strings.Contains(path, "..") {
		return nil, fmt.Errorf("path must be absolute without '..': %q", path)
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("file exceeds size limit: %s", path)
	}
	return b, nil
}

// loadEffectiveConfig derives listen address, panel binary, data dir and dae
// API/config paths from the real init script and absolute config.yaml. config.yaml
// MUST exist, parse, and carry an explicit valid server.port — NEVER falling back
// to a guessed/default port when config is absent or lacks a port.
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
	listenHost := "0.0.0.0"
	if addr != "" {
		if h, _, serr := net.SplitHostPort(addr); serr == nil && h != "" {
			listenHost = h
		}
	}
	// config.yaml is MANDATORY and must supply explicit server.port.
	cfgB, cerr := readAbsoluteFile(e.configPath, 4<<20)
	if cerr != nil {
		e.cfgFilePresent = false
		return fmt.Errorf("config.yaml read failed (fail-closed, no port fallback): %w", cerr)
	}
	ec := &effectivePanelConfig{}
	if err := yaml.Unmarshal(cfgB, ec); err != nil {
		return fmt.Errorf("parse config.yaml %s: %w", e.configPath, err)
	}
	if ec.Server.Port <= 0 || ec.Server.Port >= 65536 {
		return fmt.Errorf("config.yaml %s missing/invalid explicit server.port: %d", e.configPath, ec.Server.Port)
	}
	e.cfgFilePresent = true
	if ec.Server.Host != "" {
		listenHost = ec.Server.Host
	}
	if ec.Dae.APIURL != "" {
		if u, uerr := url.Parse(ec.Dae.APIURL); uerr == nil && u.IsAbs() && u.Host != "" {
			e.daeAPIURL = ec.Dae.APIURL
		}
	}
	if ec.Studio.ConfigPath != "" && filepath.IsAbs(ec.Studio.ConfigPath) {
		e.daeCfgPath = ec.Studio.ConfigPath
	}
	e.listen = net.JoinHostPort(listenHost, strconv.Itoa(ec.Server.Port))
	return nil
}

// hashConfigInputs computes 4 real SHA-256 fingerprints of the effective config
// inputs (returns non-nil error on ANY file read failure — never placeholder or
// zero hashes).
func (e *prodRecoverEnv) hashConfigInputs() ([4]string, error) {
	if err := e.loadEffectiveConfig(); err != nil {
		return [4]string{}, fmt.Errorf("load effective config: %w", err)
	}
	cfgBytes, err := readAbsoluteFile(e.configPath, 4<<20)
	if err != nil {
		return [4]string{}, fmt.Errorf("hash config.yaml failed: %w", err)
	}
	daeBytes, err := readAbsoluteFile(e.daeCfgPath, 4<<20)
	if err != nil {
		return [4]string{}, fmt.Errorf("hash dae config %s failed (no placeholder): %w", e.daeCfgPath, err)
	}
	h3 := sha256.Sum256([]byte("listen=" + e.listen))
	h4 := sha256.Sum256([]byte("dae-api=" + e.daeAPIURL))
	return [4]string{digest(cfgBytes), digest(daeBytes), hex.EncodeToString(h3[:]), hex.EncodeToString(h4[:])}, nil
}

func newProdRecoverEnv(paths ProductionPaths) *prodRecoverEnv {
	panelBin := paths.PanelBin
	if panelBin == "" {
		panelBin = prodDefaultPanelBin
	}
	e := &prodRecoverEnv{
		paths:       paths,
		svc:         NewProcdService("daepulse", prodDefaultInitPath),
		upgraderSvc: NewProcdService("daepulse-upgrader", upgraderInitPath(paths)),
		daeSvc:      NewProcdService("dae", "/etc/init.d/dae"),
		initScript:  prodDefaultInitPath,
		panelBin:    panelBin,
		daeBin:      prodDefaultDaeBin,
		dataDir:     prodDefaultPanelData,
		configPath:  prodDefaultPanelCfg,
		daeCfgPath:  prodDefaultDaeCfg,
		daeAPIURL:   prodDefaultDaeAPI,
	}
	if err := e.loadEffectiveConfig(); err != nil {
		e.cfgLoadErr = err
	}
	return e
}

// effectiveConfigReady verifies effective config loaded cleanly (retrying once
// if an initial load failed so tests/provisioning can supply files).
func (e *prodRecoverEnv) effectiveConfigReady() error {
	if err := e.loadEffectiveConfig(); err != nil {
		e.cfgLoadErr = err
		return err
	}
	e.cfgLoadErr = nil
	return nil
}

func (e *prodRecoverEnv) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	if t, err := sampleClockBoottime(); err == nil {
		return t
	}
	return time.Time{}
}

func (e *prodRecoverEnv) advance(d time.Duration) {
	if d > 0 {
		time.Sleep(d)
	}
}

// probeAlive returns (alive, err): ENOENT/ESRCH from process probe means
// genuinely dead (false, nil); EIO/EPERM/EACCES/read-boot fault returns a non-nil
// error so callers fail closed rather than treating unknown as dead.
func (e *prodRecoverEnv) probeAlive(p process) (bool, error) {
	if !p.valid() {
		return false, nil
	}
	bid, err := readBootIDStrict()
	if err != nil {
		return false, err
	}
	if p.Boot != bid {
		return false, nil
	}
	cur, err := prodProcessProbe(int(p.PID))
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH) || os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return cur.Ticks == p.Ticks && cur.Boot == bid, nil
}

// alive implements environment.alive for DEATH/BUSY adjudication (deciding
// whether an old worker/panel process may be treated as gone). On probe EIO
// (indeterminate liveness) it fails closed by returning TRUE (NOT confirmed
// dead) and recording probeErr so recovery/stop never proceeds on a
// falsely-assumed-dead process. Genuine ENOENT/ESRCH absence returns false.
// NEVER use alive() for positive health/readiness — use confirmedAlive(p).
func (e *prodRecoverEnv) alive(p process) bool {
	ok, err := e.probeAlive(p)
	if err != nil {
		e.mu.Lock()
		e.probeErr = err
		e.mu.Unlock()
		return true
	}
	return ok
}

// confirmedAlive is the POSITIVE liveness check: true ONLY when the process
// probe succeeded (err == nil) AND the exact process instance (PID + start
// ticks + boot_id) is alive. Probe EIO/EPERM/boot_id errors always return false.
func (e *prodRecoverEnv) confirmedAlive(p process) bool {
	ok, err := e.probeAlive(p)
	return err == nil && ok
}

func (e *prodRecoverEnv) clearProbeErr() {
	e.mu.Lock()
	e.probeErr = nil
	e.mu.Unlock()
}

// upgrader verifies executor is alive AND its executable inode (via direct
// stat("/proc/<pid>/exe")) matches e.paths.Upgrader inode. Never readlink path.
func (e *prodRecoverEnv) upgrader(x executor) bool {
	if !x.valid() || !e.confirmedAlive(x.Proc) {
		return false
	}
	return exeInodeMatches(int(x.Proc.PID), e.paths.Upgrader)
}

// ackExecutorInodeOK implements the pre-ACK executor inode binding hook used by
// machine.acknowledge: /proc/self/exe dev+ino must equal the pinned target
// upgrader binary's dev+ino (rejects replaced/deleted-mismatched executables).
func (e *prodRecoverEnv) ackExecutorInodeOK() bool {
	if e.paths.Upgrader == "" {
		return false
	}
	return exeInodeMatches(os.Getpid(), e.paths.Upgrader)
}

// workerUUIDFor deterministically binds the panel launch expectation and the
// worker's pre-ACK self identity to the same job/nonce pair. This lets the
// worker write the ACK while the parent still holds the exclusive vault lock
// (acknowledge is lock-free by contract) without trusting any PID-only token.
func workerUUIDFor(job, nonce string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("daepulse-worker-uuid-v1\n"))
	_, _ = h.Write([]byte(job))
	_, _ = h.Write([]byte("\n"))
	_, _ = h.Write([]byte(nonce))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// upgraderInitPath is the S95 procd init script path.
func upgraderInitPath(paths ProductionPaths) string {
	if paths.InitScript != "" {
		return paths.InitScript
	}
	return EnablementTargetInitPath
}

// readVaultJobFileStrict re-reads the task file <32hex> <32hex> written under
// the vault lock by admission, rejecting unsafe or drifted contents before
// starting the unique S95 procd instance.
func readVaultJobFileStrict(vaultDir string) (string, string, error) {
	dir, err := verifyVaultDirChain(vaultDir)
	if err != nil {
		return "", "", err
	}
	defer dir.Close()
	f, _, err := openPinnedVaultFile(dir, "job", syscall.O_RDONLY, 0600)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 67))
	if err != nil || len(b) > 66 {
		return "", "", denied
	}
	var line string
	if len(b) == 66 && b[65] == '\n' {
		line = string(b[:65])
	} else if len(b) == 65 {
		line = string(b)
	} else {
		return "", "", denied
	}
	parts := strings.Split(line, " ")
	if len(parts) != 2 || !identifier.MatchString(parts[0]) || !identifier.MatchString(parts[1]) {
		return "", "", denied
	}
	return parts[0], parts[1], nil
}

// findUpgraderWorker scans /proc for the live worker process whose executable
// inode matches the installed upgrader AND whose argv carries the exact
// --mode=run --job <job> --nonce <nonce> identity.
func findUpgraderWorker(upgraderPath, job, nonce string) (process, bool) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return process{}, false
	}
	var found process
	count := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid := 0
		for _, c := range e.Name() {
			if c < '0' || c > '9' {
				pid = 0
				break
			}
			pid = pid*10 + int(c-'0')
		}
		if pid <= 0 || pid == os.Getpid() {
			continue
		}
		if !exeInodeMatches(pid, upgraderPath) {
			continue
		}
		raw, rerr := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if rerr != nil || len(raw) == 0 {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		hasRun, hasJob, hasNonce := false, false, false
		for i, a := range args {
			switch {
			case a == "--mode=run":
				hasRun = true
			case a == "--job" && i+1 < len(args) && args[i+1] == job:
				hasJob = true
			case strings.HasPrefix(a, "--job=") && strings.TrimPrefix(a, "--job=") == job:
				hasJob = true
			case a == "--nonce" && i+1 < len(args) && args[i+1] == nonce:
				hasNonce = true
			case strings.HasPrefix(a, "--nonce=") && strings.TrimPrefix(a, "--nonce=") == nonce:
				hasNonce = true
			}
		}
		if hasRun && hasJob && hasNonce {
			p, perr := procProcess(pid)
			if perr == nil && p.valid() {
				found = p
				count++
			}
		}
	}
	if count != 1 {
		return process{}, false
	}
	return found, true
}

// launch starts the unique S95 procd worker instance. It verifies the exact
// vault task file, rejects procd instance short-name collisions, starts via the
// init script (which reads the same task file and passes explicit --job/--nonce
// positional args), finds the exact worker process, and waits until the worker
// has written its pre-ACK handoff file while the parent still holds the lock.
func (e *prodRecoverEnv) launch(job, nonce string) ack {
	if !identifier.MatchString(job) || !identifier.MatchString(nonce) {
		return ack{job, nonce, executor{}}
	}
	if j, n, err := readVaultJobFileStrict(e.paths.VaultDir); err != nil || j != job || n != nonce {
		return ack{job, nonce, executor{}}
	}
	svc := e.upgraderSvc
	if svc == nil {
		svc = NewProcdService("daepulse-upgrader", upgraderInitPath(e.paths))
	}
	inst := workerInstanceName(job, nonce)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	instances, err := svc.listInstances(ctx)
	if err != nil {
		return ack{job, nonce, executor{}}
	}
	if _, exists := instances[inst]; exists {
		return ack{job, nonce, executor{}} // short-name instance collision
	}
	if _, exists := findUpgraderWorker(e.paths.Upgrader, job, nonce); exists {
		return ack{job, nonce, executor{}}
	}
	if err := svc.Start(ctx, 10*time.Second); err != nil {
		return ack{job, nonce, executor{}}
	}
	var p process
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if pr, ok := findUpgraderWorker(e.paths.Upgrader, job, nonce); ok {
			p = pr
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !p.valid() || !exeInodeMatches(int(p.PID), e.paths.Upgrader) {
		return ack{job, nonce, executor{}}
	}
	ackPath := filepath.Join(e.paths.VaultDir, "handoff."+job+".ack")
	for time.Now().Before(deadline) {
		if _, serr := os.Lstat(ackPath); serr == nil {
			return ack{job, nonce, executor{Proc: p, UUID: workerUUIDFor(job, nonce)}}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return ack{job, nonce, executor{}}
}

func exeInodeMatches(pid int, path string) bool {
	var exSt, wantSt syscall.Stat_t
	if syscall.Stat(fmt.Sprintf("/proc/%d/exe", pid), &exSt) != nil || syscall.Stat(path, &wantSt) != nil {
		return false
	}
	return exSt.Dev == wantSt.Dev && exSt.Ino == wantSt.Ino
}

// stop strictly stops the procd-managed panel via init script (`<init> stop`
// through ProcdService.Stop) and verifies procd reports it stopped and no stale
// listener remains. Query errors or socket scan errors fail closed (false).
func (e *prodRecoverEnv) stop(p process, d time.Duration) bool {
	e.pendingStop.Store(true)
	defer e.pendingStop.Store(false)
	budget := minDur(d, 15*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if err := e.svc.Stop(ctx, budget); err != nil {
		return false
	}
	running, rerr := e.svc.ServiceRunning(ctx)
	if rerr != nil || running {
		return false
	}
	if inos, ierr := prodTCPInodesStrict(listenPort(e.listen)); ierr != nil || len(inos) > 0 {
		return false
	}
	if p.valid() {
		e.clearProbeErr()
		if e.alive(p) {
			return false
		}
		if e.hasProbeErr() {
			// Process probe EIO -> fail closed, never assume dead.
			return false
		}
	}
	return true
}

func (e *prodRecoverEnv) hasProbeErr() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.probeErr != nil
}

func minDur(a, b time.Duration) time.Duration {
	if a <= 0 || a > b {
		return b
	}
	return a
}

// quiet returns true ONLY when procd confirms the service is NOT running AND
// no listener is bound on the effective port; ANY query/socket error -> false.
func (e *prodRecoverEnv) quiet() bool {
	if err := e.effectiveConfigReady(); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	running, err := e.svc.ServiceRunning(ctx)
	if err != nil || running {
		return false
	}
	inodes, ierr := prodTCPInodesStrict(listenPort(e.listen))
	if ierr != nil {
		return false
	}
	return len(inodes) == 0
}

// supervisedWithoutPendingStop reports whether the panel service is currently
// supervised AND running under procd with NO stop transition pending. Fails
// closed (false) when ubus/procd query errors or the service is NOT running.
func (e *prodRecoverEnv) supervisedWithoutPendingStop() bool {
	if e.pendingStop.Load() {
		return false
	}
	if e.procdQueryErrHook != nil && e.procdQueryErrHook() != nil {
		return false
	}
	if err := e.effectiveConfigReady(); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	running, err := e.svc.ServiceRunning(ctx)
	if err != nil {
		return false
	}
	return running
}

// validateInitCommandForm verifies the init script's procd command against the
// TWO real production init forms (NEVER rewrites the init file):
//   - Form A (deploy/openwrt/daepulse.init): `procd_set_param command "$BIN" -addr "$ADDR" -data-dir "$DATA_DIR"`
//     -> forwards -addr (and -data-dir); also accepts explicit -config arg.
//   - Form B (scripts/install.sh:458): `procd_set_param command "$PROG" -config "$CONF"`
//     -> command line only passes -config; the panel main program reads listen
//     address and data-dir from that YAML config itself. When Form B declares
//     `-config` on its procd command line, its config path must match the init's
//     CONF (checked against e.configPath via basename/CONF binding when the
//     literal path is resolvable) — we never demand -addr/-data-dir from it.
//
// ErrInitCommandForm classifies init-script command/config validation failures.
var ErrInitCommandForm = errors.New("init command form invalid")

func isShellNameStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isShellNameChar(c byte) bool {
	return isShellNameStart(c) || (c >= '0' && c <= '9')
}

// splitInitAssignmentLine recognizes a bare shell NAME=value line (no leading
// keyword). It returns ok=false for non-assignment lines.
func splitInitAssignmentLine(line string) (name, value string, ok bool) {
	if line == "" || !isShellNameStart(line[0]) {
		return "", "", false
	}
	i := 1
	for i < len(line) && isShellNameChar(line[i]) {
		i++
	}
	if i >= len(line) || line[i] != '=' {
		return "", "", false
	}
	return line[:i], line[i+1:], true
}

// hasOddSingleQuotes rejects any line with an odd number of single quotes so a
// single quote cannot span lines and desynchronize shell parsing from line-based
// validation.
func hasOddSingleQuotes(line string) bool {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == '\'' {
			n++
		}
	}
	return n%2 != 0
}

// hasSecondAssignmentOnLine detects another NAME=value after shell command
// separators/operators on the same line (e.g. `CONF=/a CONF=/b`,
// `X=1&&CONF=/other`, `X=1;CONF=/other`). It is deliberately conservative:
// OPERATORS are rejected even without whitespace because shell parsing would
// execute them as separate commands, not as part of the assignment value.
func hasSecondAssignmentOnLine(line string) bool {
	for i := 0; i < len(line); i++ {
		if line[i] != '=' {
			continue
		}
		start := i
		for start > 0 && isShellNameChar(line[start-1]) {
			start--
		}
		if start == i || !isShellNameStart(line[start]) {
			continue
		}
		if start == 0 {
			continue
		}
		prev := line[start-1]
		if prev == ' ' || prev == '\t' || prev == ';' || prev == '&' || prev == '|' ||
			prev == '(' || prev == ')' || prev == '<' || prev == '>' {
			return true
		}
	}
	return false
}

// hasShellControlOperator rejects unquoted shell command/compound operators in
// assignment lines so `X=1&&CONF=/other` cannot slip through as one assignment
// whose value is never inspected.
func hasShellControlOperator(line string) bool {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ';', '|', '&', '(', ')', '<', '>', '`':
			return true
		}
	}
	return false
}

// strictConfPathValue accepts only a single unquoted absolute path token with
// no concatenation, expansion, command substitution, globbing, or comments.
func strictConfPathValue(val string) bool {
	if val == "" || len(val) > 4096 || !filepath.IsAbs(val) {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		ok := c == '/' || c == '.' || c == '-' || c == '_' ||
			(c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		if !ok {
			return false
		}
	}
	return filepath.Clean(val) == val
}

// splitInitCommandWords tokenizes a procd command line using only plain words,
// single quotes, and double quotes. Shell control operators, comments, command
// substitution, and escapes are rejected so validation cannot be bypassed by
// shell parsing differences.
func splitInitCommandWords(line string) ([]string, error) {
	var words []string
	var b strings.Builder
	inWord := false
	flush := func() {
		if inWord {
			words = append(words, b.String())
			b.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(line); {
		c := line[i]
		switch c {
		case ' ', '\t':
			flush()
			i++
		case '\'', '"':
			quote := c
			inWord = true
			i++
			closed := false
			for i < len(line) {
				ch := line[i]
				i++
				if ch == quote {
					closed = true
					break
				}
				if ch == '`' {
					return nil, fmt.Errorf("command substitution not allowed")
				}
				if quote == '"' && ch == '$' && i < len(line) && line[i] == '(' {
					return nil, fmt.Errorf("command substitution not allowed")
				}
				// Single quotes disable shell expansion. A literal '$' inside
				// single quotes is not a variable reference, so reject it for
				// Form B command validation instead of treating it like
				// "$CONF" after quote stripping.
				if quote == '\'' && ch == '$' {
					return nil, fmt.Errorf("single-quoted dollar is literal, not variable expansion")
				}
				b.WriteByte(ch)
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quote")
			}
		default:
			if c == '`' || (c == '$' && i+1 < len(line) && line[i+1] == '(') {
				return nil, fmt.Errorf("command substitution not allowed")
			}
			if strings.ContainsRune(";|&<>()#", rune(c)) {
				return nil, fmt.Errorf("disallowed shell syntax")
			}
			inWord = true
			b.WriteByte(c)
			i++
		}
	}
	flush()
	return words, nil
}

// validateInitCommandForm verifies the init script's procd command against the
// verified config path. Form A (stock OpenWrt init) must have a parsed -addr
// token. Form B (install.sh) must have exactly one plain CONF=<abs path>
// assignment equal to the approved clean absolute config path, with no
// comments, prefixed/suffixed variable names, duplicates, concatenation, or
// command substitution, and its parsed command must be exactly
// `procd_set_param command <prog> -config "$CONF"`.
func (e *prodRecoverEnv) validateInitCommandForm() error {
	b, err := readAbsoluteFile(e.initScript, 1<<20)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInitCommandForm, err)
	}
	s := string(b)
	if strings.IndexByte(s, 0) >= 0 {
		return fmt.Errorf("%w: init script contains NUL", ErrInitCommandForm)
	}
	var confValues []string
	var commandLines []string
	for _, raw := range strings.Split(s, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			// Allow only the script shebang line; reject all other comments so
			// commented constructs can neither satisfy nor spoof parsed tokens.
			if !strings.HasPrefix(line, "#!") {
				return fmt.Errorf("%w: comments are not allowed in Form B/A init scripts", ErrInitCommandForm)
			}
			continue
		}
		if strings.Contains(line, "#") {
			return fmt.Errorf("%w: inline comments are not allowed in init scripts", ErrInitCommandForm)
		}
		if hasOddSingleQuotes(line) {
			return fmt.Errorf("%w: unbalanced single quote in init script", ErrInitCommandForm)
		}
		if strings.HasPrefix(line, "procd_set_param") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "procd_set_param" && fields[1] == "command" {
				commandLines = append(commandLines, line)
			}
			continue
		}
		if name, value, ok := splitInitAssignmentLine(line); ok {
			if hasSecondAssignmentOnLine(line) || hasShellControlOperator(line) {
				return fmt.Errorf("%w: multiple assignments or shell operators on one line", ErrInitCommandForm)
			}
			if name == "CONF" {
				confValues = append(confValues, value)
			} else if strings.Contains(name, "CONF") {
				return fmt.Errorf("%w: disallowed CONF-like variable %s", ErrInitCommandForm, name)
			}
			continue
		}
		if strings.Contains(line, "CONF=") {
			return fmt.Errorf("%w: unsupported CONF= construct", ErrInitCommandForm)
		}
	}
	if len(commandLines) == 0 {
		return fmt.Errorf("%w: missing procd_set_param command", ErrInitCommandForm)
	}
	if len(commandLines) > 1 {
		return fmt.Errorf("%w: multiple procd command lines", ErrInitCommandForm)
	}
	tokens, err := splitInitCommandWords(commandLines[0])
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInitCommandForm, err)
	}
	if len(tokens) < 2 || tokens[0] != "procd_set_param" || tokens[1] != "command" {
		return fmt.Errorf("%w: malformed procd command", ErrInitCommandForm)
	}
	hasAddr := false
	configIdx := -1
	configCount := 0
	for i := 2; i < len(tokens); i++ {
		switch tokens[i] {
		case "-addr":
			hasAddr = true
		case "-config":
			configCount++
			configIdx = i
		}
	}
	if hasAddr {
		// Form A: stock OpenWrt init forwarding -addr/-data-dir.
		if configCount != 0 {
			return fmt.Errorf("%w: ambiguous -addr and -config form", ErrInitCommandForm)
		}
		return nil
	}
	// Form B (install.sh): exactly one -config "$CONF" with approved CONF=.
	if configCount != 1 || len(tokens) != 5 || configIdx != 3 || tokens[2] == "" {
		return fmt.Errorf("%w: unsupported Form B command shape", ErrInitCommandForm)
	}
	if tokens[4] != "$CONF" && tokens[4] != "${CONF}" {
		return fmt.Errorf("%w: Form B command must reference $CONF", ErrInitCommandForm)
	}
	if len(confValues) == 0 {
		return fmt.Errorf("%w: missing CONF= assignment", ErrInitCommandForm)
	}
	if len(confValues) > 1 {
		return fmt.Errorf("%w: duplicate/conflicting CONF= assignments", ErrInitCommandForm)
	}
	approved := e.configPath
	if approved == "" || !filepath.IsAbs(approved) || filepath.Clean(approved) != approved {
		return fmt.Errorf("%w: config path is not a clean absolute path", ErrInitCommandForm)
	}
	if !strictConfPathValue(confValues[0]) {
		return fmt.Errorf("%w: invalid CONF= assignment syntax", ErrInitCommandForm)
	}
	if confValues[0] != approved {
		return fmt.Errorf("%w: init script CONF=%s differs from verified configPath=%s", ErrInitCommandForm, confValues[0], approved)
	}
	return nil
}

// parseInitCommandTokens extracts and tokenizes the single procd_set_param
// command line with the same strict word parser as validateInitCommandForm.
// No raw substring inspection is used for command-form/flag decisions.
func parseInitCommandTokens(initPath string) ([]string, error) {
	b, err := readAbsoluteFile(initPath, 1<<20)
	if err != nil {
		return nil, err
	}
	s := string(b)
	if strings.IndexByte(s, 0) >= 0 {
		return nil, fmt.Errorf("init script contains NUL")
	}
	var cmdTokens []string
	for _, raw := range strings.Split(s, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "procd_set_param") {
			continue
		}
		tokens, terr := splitInitCommandWords(line)
		if terr != nil {
			return nil, terr
		}
		if len(tokens) >= 2 && tokens[0] == "procd_set_param" && tokens[1] == "command" {
			if cmdTokens != nil {
				return nil, fmt.Errorf("multiple procd command lines")
			}
			cmdTokens = tokens
		}
	}
	return cmdTokens, nil
}

// procdPanelCommandArgsForInit builds args matching the init's actual command form:
// Form B (parsed command has -config and no -addr) emits ONLY -config (panel
// reads listen/data-dir from config.yaml); Form A / default emits verified
// -config/-addr/-data-dir.
func (e *prodRecoverEnv) procdPanelCommandArgsForInit(initPath string) []string {
	if initPath == "" {
		initPath = e.initScript
	}
	tokens, err := parseInitCommandTokens(initPath)
	if err == nil && len(tokens) >= 2 {
		hasAddr := false
		hasConfig := false
		for _, t := range tokens[2:] {
			switch t {
			case "-addr":
				hasAddr = true
			case "-config":
				hasConfig = true
			}
		}
		if hasConfig && !hasAddr {
			if strings.TrimSpace(e.configPath) != "" {
				return []string{"-config", e.configPath}
			}
			return nil
		}
	}
	return e.procdPanelCommandArgs()
}

// ensureInitForwardsConfigArgs verifies the parsed procd command forwards the
// required flags: stock init forwards -addr and -data-dir; install.sh init
// forwards -config (and therefore fails this stock-Form-A check as before).
func (e *prodRecoverEnv) ensureInitForwardsConfigArgs() error {
	tokens, err := parseInitCommandTokens(e.initScript)
	if err != nil {
		return err
	}
	if tokens == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, t := range tokens[2:] {
		seen[t] = true
	}
	for _, flagName := range []string{"-addr", "-data-dir"} {
		if !seen[flagName] {
			return fmt.Errorf("init script %s procd command does not forward %s", e.initScript, flagName)
		}
	}
	return nil
}

// managedRestartHandoff restarts procd service /etc/init.d/daepulse AFTER the
// open terminal phase (completed/rolled/idle) was durably saved AND the caller
// released vault LOCK_EX, so the daemon exits restricted verification handler
// and serves normal business routes. Verifies: (1) procd running, (2) real live
// process (confirmedAlive, never EIO-as-alive), (3) /api/health 200 whose JSON
// does NOT report restricted:true, and (4) anonymous business endpoint
// /api/overview or /api/system/updates returns 200 non-barrier JSON (lan_open) or
// 401 non-ERR_BARRIER challenge (auth mode) (normal router, NOT restricted
// barrier's restricted-mode route policy / closed barrier).
func (e *prodRecoverEnv) managedRestartHandoff() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := e.svc.Stop(ctx, 15*time.Second); err != nil {
		return fmt.Errorf("post-idle procd stop failed: %w", err)
	}
	if err := e.svc.Start(ctx, 15*time.Second); err != nil {
		return fmt.Errorf("post-idle procd start failed: %w", err)
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		running, rerr := e.svc.ServiceRunning(ctx)
		if rerr != nil {
			return fmt.Errorf("post-restart procd query failed: %w", rerr)
		}
		if running {
			if pr, _, ok := e.findPanelProcess(listenPort(e.listen)); ok && e.confirmedAlive(pr) {
				r := e.getHTTP("/api/health")
				if r.Code == 200 && !isRestrictedHealthBody(r.Body) {
					// Normal server router serves anonymous business endpoints
					// with 401 auth challenge; restricted verification handler
					// also returns 401, so additionally confirm /api/health is a
					// normal (non-restricted-flagged) health response and that
					// lock contention barrier is gone via optional hook check.
					bizOK := managedBusinessRoutesNormal(e)
					if managedNormalBusinessProbeHook != nil {
						bizOK = managedNormalBusinessProbeHook(e)
					}
					if !bizOK {
						time.Sleep(150 * time.Millisecond)
						continue
					}
					e.mu.Lock()
					e.inst = pr
					e.mu.Unlock()
					return nil
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return errors.New("post-restart managed panel not healthy in normal serving mode")
}

// isRestrictedHealthBody reports whether a /api/health response JSON explicitly
// marks restricted:true (or restricted truthy non-false). Missing field or
// explicit false is non-restricted (normal daemon health response).
func isRestrictedHealthBody(body []byte) bool {
	if len(body) == 0 {
		return true
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return true
	}
	v, present := m["restricted"]
	if !present {
		return false
	}
	b, ok := v.(bool)
	return !ok || b
}

// managedNormalBusinessProbeHook (tests only) verifies normal business routes
// beyond /api/health. When nil, managedBusinessRoutesNormal runs.
var managedNormalBusinessProbeHook func(*prodRecoverEnv) bool

// managedBusinessRoutesNormal probes anonymous read-only business endpoints.
// Accepts ONLY non-restricted normal router responses:
//   - 200 (lan_open mode: IsAuthorized returns true, normal JSON business payload
//     is served; body must be non-empty JSON object and NOT an error/barrier body)
//   - 401 WITHOUT "ERR_BARRIER_" (auth mode: normal auth middleware challenge
//     {"detail":"..."} per internal/auth/auth.go IsAuthorized)
//
// Rejects 423, 503, any other 2xx/5xx/4xx codes, empty/non-JSON 200 bodies, and
// ANY body containing "ERR_BARRIER_".
func managedBusinessRoutesNormal(e *prodRecoverEnv) bool {
	for _, p := range []string{"/api/overview", "/api/system/updates"} {
		r := e.getHTTP(p)
		if bytes.Contains(r.Body, []byte("ERR_BARRIER_")) {
			return false
		}
		switch r.Code {
		case 401:
			// Normal auth middleware challenge (non-barrier).
		case 200:
			v, err := decodeStrictJSON(r.Body)
			if err != nil {
				return false
			}
			switch p {
			case "/api/overview":
				if !validOverviewResponse(v) {
					return false
				}
			case "/api/system/updates":
				if !validSystemUpdatesResponse(v) {
					return false
				}
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}

// decodeStrictJSON parses exactly one JSON value from data, rejecting duplicate
// object keys at any nesting depth and any non-whitespace trailing content.
func decodeStrictJSON(data []byte) (any, error) {
	if len(data) == 0 || len(data) > 8<<20 || len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("empty or oversized JSON body")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("trailing JSON content after %v", tok)
	}
	return v, nil
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		m := map[string]any{}
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := ktok.(string)
			if !ok {
				return nil, fmt.Errorf("non-string object key")
			}
			if _, dup := m[key]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			m[key] = val
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim('}') {
			return nil, fmt.Errorf("unterminated JSON object")
		}
		return m, nil
	case '[':
		arr := []any{}
		for dec.More() {
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim(']') {
			return nil, fmt.Errorf("unterminated JSON array")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func jsonStringField(m map[string]any, key string) (string, bool) {
	v, ok := m[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func jsonBoolField(m map[string]any, key string) (bool, bool) {
	v, ok := m[key]
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func jsonIntField(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0, false
	}
	return i, true
}

func jsonArrayField(m map[string]any, key string) ([]any, bool) {
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	a, ok := v.([]any)
	return a, ok
}

func jsonObjectField(m map[string]any, key string) (map[string]any, bool) {
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	o, ok := v.(map[string]any)
	return o, ok
}

func optionalJSONString(m map[string]any, key string) bool {
	v, ok := m[key]
	if !ok {
		return true
	}
	_, ok = v.(string)
	return ok
}

// validOverviewResponse accepts only the real 200 response shapes emitted by
// server.handleOverview: either the connected success object (with all
// explicitly typed top-level sections) or the degraded connected=false object
// carrying a non-empty error string. Nullable documented fields (dae_version/api
// source values, direct_stats.last_error) are type-checked; core sections must
// be present and non-null. Any error_code field is rejected.
func validOverviewResponse(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if _, has := m["error_code"]; has {
		return false
	}
	connected, ok := jsonBoolField(m, "connected")
	if !ok {
		return false
	}
	if _, ok := jsonBoolField(m, "telemetry_enabled"); !ok {
		return false
	}
	if _, ok := jsonArrayField(m, "groups"); !ok {
		return false
	}
	if _, ok := jsonArrayField(m, "outbounds"); !ok {
		return false
	}
	rank, ok := jsonObjectField(m, "rankings")
	if !ok {
		return false
	}
	for _, k := range []string{"top_exits", "top_domains", "top_devices"} {
		if _, ok := rank[k].([]any); !ok {
			return false
		}
	}
	if !connected {
		errText, ok := jsonStringField(m, "error")
		if !ok || strings.TrimSpace(errText) == "" {
			return false
		}
		return true
	}
	// server.handleOverview emits {"dae_version": daeVer, "api": ver["api"]}:
	// daeVer is engine.version (may be any JSON value, including empty string or
	// nil when engine is absent), and api is the real dae version endpoint's
	// object value (nil when absent). Strictly allow string/null for dae_version
	// and null/string/object for api, rejecting wrong scalar/array types.
	if dv, has := m["dae_version"]; !has {
		return false
	} else if dv != nil {
		if _, ok := dv.(string); !ok {
			return false
		}
	}
	if _, has := m["api"]; !has {
		return false
	}
	if api := m["api"]; api != nil {
		switch api.(type) {
		case map[string]any, string:
		default:
			return false
		}
	}
	runtimeObj, ok := jsonObjectField(m, "runtime")
	if !ok {
		return false
	}
	if state, ok := jsonStringField(runtimeObj, "state"); !ok || state == "" {
		return false
	}
	if _, ok := jsonObjectField(m, "memory"); !ok {
		return false
	}
	ds, ok := jsonObjectField(m, "direct_stats")
	if !ok {
		return false
	}
	if _, ok := jsonBoolField(ds, "enabled"); !ok {
		return false
	}
	if _, ok := jsonBoolField(ds, "attached"); !ok {
		return false
	}
	if _, ok := jsonIntField(ds, "up_bytes"); !ok {
		return false
	}
	if _, ok := jsonIntField(ds, "down_bytes"); !ok {
		return false
	}
	if _, has := ds["last_error"]; !has {
		return false
	}
	if le := ds["last_error"]; le != nil {
		if _, ok := le.(string); !ok {
			return false
		}
	}
	if _, ok := jsonArrayField(m, "known_devices"); !ok {
		return false
	}
	return true
}

func validComponentUpdate(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if _, has := m["error_code"]; has {
		return false
	}
	for _, k := range []string{"name", "installed_version", "installed_version_status", "latest_version", "latest_version_status", "status", "arch", "os"} {
		if _, ok := jsonStringField(m, k); !ok {
			return false
		}
	}
	if _, ok := jsonBoolField(m, "checksum_material_available"); !ok {
		return false
	}
	if !optionalJSONString(m, "target_asset") || !optionalJSONString(m, "checksum_asset") {
		return false
	}
	binaryObj, ok := jsonObjectField(m, "binary")
	if !ok {
		return false
	}
	if _, ok := jsonStringField(binaryObj, "path"); !ok {
		return false
	}
	if _, ok := jsonBoolField(binaryObj, "exists"); !ok {
		return false
	}
	if size, ok := jsonIntField(binaryObj, "size_bytes"); !ok || size < 0 {
		return false
	}
	if !optionalJSONString(binaryObj, "modified_at") {
		return false
	}
	backupObj, ok := jsonObjectField(m, "backup")
	if !ok {
		return false
	}
	if _, ok := jsonStringField(backupObj, "directory"); !ok {
		return false
	}
	if _, ok := jsonStringField(backupObj, "prefix"); !ok {
		return false
	}
	if _, ok := jsonBoolField(backupObj, "exists"); !ok {
		return false
	}
	if count, ok := jsonIntField(backupObj, "count"); !ok || count < 0 {
		return false
	}
	if !optionalJSONString(backupObj, "latest_at") {
		return false
	}
	items, ok := jsonArrayField(backupObj, "items")
	if !ok {
		return false
	}
	for _, item := range items {
		im, ok := item.(map[string]any)
		if !ok {
			return false
		}
		if size, ok := jsonIntField(im, "size_bytes"); !ok || size < 0 {
			return false
		}
		if !optionalJSONString(im, "modified_at") {
			return false
		}
	}
	if _, has := m["disk_free_bytes"]; !has {
		return false
	}
	if dfb := m["disk_free_bytes"]; dfb != nil {
		if n, ok := jsonIntField(m, "disk_free_bytes"); !ok || n < 0 {
			return false
		}
	}
	return true
}

// validSystemUpdatesResponse accepts only the real 200 response shape emitted
// by server.handleSystemUpdates from systemupdates.Updates.
func validSystemUpdatesResponse(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if _, has := m["error_code"]; has {
		return false
	}
	if _, ok := jsonStringField(m, "latest_version"); !ok {
		return false
	}
	if cs, ok := jsonStringField(m, "check_status"); !ok || cs == "" {
		return false
	}
	if _, ok := jsonBoolField(m, "checksum_material_available"); !ok {
		return false
	}
	if _, ok := jsonBoolField(m, "rate_limited"); !ok {
		return false
	}
	if cd, ok := jsonIntField(m, "cooldown_remaining_seconds"); !ok || cd < 0 {
		return false
	}
	if !optionalJSONString(m, "checked_at") {
		return false
	}
	for _, k := range []string{"daepulse", "dae"} {
		comp, ok := jsonObjectField(m, k)
		if !ok || !validComponentUpdate(comp) {
			return false
		}
	}
	return true
}

// procdPanelCommandArgs builds the panel argv aligned with deploy/openwrt/daepulse.init
// and scripts/install.sh procd command line:
//   - deploy/openwrt/daepulse.init runs: "$BIN" -addr "$ADDR" -data-dir "$DATA_DIR"
//   - install.sh procd command runs:     "$PROG" -config "$CONF"
//
// Only flags actually defined by cmd/daepulse/main.go flag.Parse (-config,
// -addr, -data-dir) are ever emitted, and only with non-empty verified values
// (never an empty/phantom flag value). DAEPULSE_CONFIG env is NEVER relied upon.
func (e *prodRecoverEnv) procdPanelCommandArgs() []string {
	args := make([]string, 0, 6)
	if strings.TrimSpace(e.configPath) != "" {
		args = append(args, "-config", e.configPath)
	}
	if strings.TrimSpace(e.listen) != "" {
		args = append(args, "-addr", e.listen)
	}
	if strings.TrimSpace(e.dataDir) != "" {
		args = append(args, "-data-dir", e.dataDir)
	}
	return args
}

// start atomically installs the verified panel bytes onto panelBin (fixed target
// /usr/bin/daepulse in production) and starts the panel strictly through procd's
// init script (ProcdService.Start -> `<init> start`), NEVER direct-executing
// vault/panel. After start, it verifies procd reports running, the listener is
// owned by a live process whose /proc/<pid>/exe dev+ino equals the freshly
// installed on-disk panel inode (which recovery syncs into s.Live).
func (e *prodRecoverEnv) start(p proof, id fileID) bool {
	if err := e.effectiveConfigReady(); err != nil {
		return false
	}
	vaultPanelPath := filepath.Join(e.paths.VaultDir, "panel")
	pf, err := openConfinedPathEntry(vaultPanelPath, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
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
	port := listenPort(e.listen)
	if port <= 0 {
		return false
	}
	if err := e.validateInitCommandForm(); err != nil {
		return false
	}
	// Atomically place verified bytes onto the managed target path.
	if err := installPanelBinary(e.panelBin, data, 0755); err != nil {
		return false
	}
	managedID, ok := e.managedPanelExeID()
	if !ok || !e.managedDiskSHAOK(p.SHA) {
		return false
	}
	args := e.procdPanelCommandArgsForInit(e.initScript)
	var started bool
	if e.panelStartViaInitHook != nil {
		started = e.panelStartViaInitHook(e.configPath, args)
	} else {
		// Start strictly via procd init script — NEVER inject DAEPULSE_CONFIG
		// env into a script that does not consume it.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := e.svc.Start(ctx, 15*time.Second)
		cancel()
		started = err == nil
	}
	if !started {
		return false
	}

	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		running, rerr := e.svc.ServiceRunning(ctx)
		cancel()
		if rerr != nil {
			return false // supervisor query failed: fail closed, never progress
		}
		if running {
			if pr, exID, found := e.findPanelProcess(port); found && exID == managedID {
				e.mu.Lock()
				e.inst = pr
				e.startedID = managedID
				e.mu.Unlock()
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func (e *prodRecoverEnv) managedPanelExeID() (fileID, bool) {
	var st syscall.Stat_t
	if syscall.Stat(e.panelBin, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fileID{}, false
	}
	return fileID{st.Dev, st.Ino}, true
}

func (e *prodRecoverEnv) managedDiskSHAOK(wantSHA string) bool {
	f, err := openConfinedPathEntry(e.panelBin, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	b, rerr := io.ReadAll(io.LimitReader(f, binaryLimit+1))
	return rerr == nil && int64(len(b)) <= binaryLimit && digest(b) == wantSHA
}

func verifyConfinedDirIdentity(dir *os.File, dirPath string, want *syscall.Stat_t) error {
	if dir == nil || want == nil {
		return ErrUnsafeFS
	}
	var now syscall.Stat_t
	if syscall.Fstat(int(dir.Fd()), &now) != nil || now.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
		!trustedLeafDirOK(now, uint32(os.Geteuid())) ||
		now.Dev != want.Dev || now.Ino != want.Ino {
		return ErrUnsafeFS
	}
	li, err := os.Lstat(dirPath)
	if err != nil {
		return ErrUnsafeFS
	}
	lst, ok := li.Sys().(*syscall.Stat_t)
	if !ok || !li.IsDir() || !trustedLeafDirOK(*lst, uint32(os.Geteuid())) ||
		lst.Dev != want.Dev || lst.Ino != want.Ino {
		return ErrUnsafeFS
	}
	return nil
}

func installPanelBinary(target string, data []byte, mode uint32) error {
	clean := filepath.Clean(target)
	if target == "" || !filepath.IsAbs(target) || clean != target || clean == "/" {
		return ErrUnsafeFS
	}
	dirPath := filepath.Dir(clean)
	base := filepath.Base(clean)
	if err := ValidateName(base); err != nil {
		return err
	}
	euid := uint32(os.Geteuid())
	dir, err := openConfinedDir(dirPath)
	if err != nil {
		return err
	}
	defer dir.Close()
	var dirSt syscall.Stat_t
	if err := syscall.Fstat(int(dir.Fd()), &dirSt); err != nil || !trustedLeafDirOK(dirSt, euid) {
		return ErrUnsafeFS
	}
	if err := verifyConfinedDirIdentity(dir, dirPath, &dirSt); err != nil {
		return err
	}
	var tmpName string
	var fd int
	for attempt := 0; attempt < 8; attempt++ {
		tmpName = ".daepulse-panel-" + randomID()
		fd, err = openConfinedEntryFD(int(dir.Fd()), tmpName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0600)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EEXIST) {
			return err
		}
	}
	if err != nil {
		return err
	}
	tmp := os.NewFile(uintptr(fd), tmpName)
	renamed := false
	tmpClosed := false
	defer func() {
		if !tmpClosed {
			_ = tmp.Close()
		}
		if !renamed {
			_ = syscall.Unlinkat(int(dir.Fd()), tmpName)
		}
	}()
	if err := tmp.Chmod(os.FileMode(mode)); err != nil {
		return err
	}
	if n, werr := tmp.Write(data); werr != nil {
		return werr
	} else if n != len(data) {
		return ErrUnsafeFS
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	var tmpSt syscall.Stat_t
	if err := syscall.Fstat(int(tmp.Fd()), &tmpSt); err != nil ||
		tmpSt.Mode&syscall.S_IFMT != syscall.S_IFREG || tmpSt.Nlink != 1 ||
		uint32(tmpSt.Uid) != euid || tmpSt.Mode&07777 != mode&07777 {
		return ErrUnsafeFS
	}
	if err := syscall.Renameat(int(dir.Fd()), tmpName, int(dir.Fd()), base); err != nil {
		return err
	}
	renamed = true
	if installPanelAfterRenameHook != nil {
		installPanelAfterRenameHook(dir)
	}
	rfd, rerr := openConfinedEntryFD(int(dir.Fd()), base, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if rerr != nil {
		return rerr
	}
	var rSt syscall.Stat_t
	ferr := syscall.Fstat(rfd, &rSt)
	_ = syscall.Close(rfd)
	if ferr != nil || rSt.Mode&syscall.S_IFMT != syscall.S_IFREG || rSt.Nlink != 1 ||
		uint32(rSt.Uid) != euid || rSt.Mode&07777 != mode&07777 ||
		rSt.Dev != tmpSt.Dev || rSt.Ino != tmpSt.Ino {
		return ErrUnsafeFS
	}
	if err := verifyConfinedDirIdentity(dir, dirPath, &dirSt); err != nil {
		return err
	}
	// Keep the temp FD open across rename and the post-rename identity check;
	// the deferred close above guarantees zero FD leaks on every error path.
	cerr := tmp.Close()
	tmpClosed = true
	if cerr != nil {
		return cerr
	}
	if err := installDirFsyncHook(dir); err != nil {
		return err
	}
	return nil
}

// installDirFsyncHook wraps directory fsync after atomic rename (tests inject EIO).
var installDirFsyncHook = func(d *os.File) error { return d.Sync() }

// installPanelAfterRenameHook runs immediately after renameat and before the
// post-rename confined reopen identity check (tests inject replacement races).
var installPanelAfterRenameHook func(*os.File)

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

// processWithExeStat returns the process identity plus executable inode from
// stat() directly on /proc/<pid>/exe (follows deleted binary inode, never path).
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

// findPanelProcess finds the process owning the listen socket on port whose
// /proc/<pid>/exe inode matches the on-disk managed panel inode (or vault panel
// inode on initial pre-install baseline).
func (e *prodRecoverEnv) findPanelProcess(port int) (process, fileID, bool) {
	inodes, err := prodTCPInodesStrict(port)
	if err != nil || len(inodes) == 0 {
		return process{}, fileID{}, false
	}
	wantIno := map[uint64]bool{}
	for _, ino := range inodes {
		wantIno[ino] = true
	}
	allowedExe := map[fileID]bool{}
	if id, ok := e.managedPanelExeID(); ok {
		allowedExe[id] = true
	}
	if vf, verr := openConfinedPathEntry(filepath.Join(e.paths.VaultDir, "panel"), syscall.O_RDONLY|syscall.O_NONBLOCK, 0); verr == nil {
		var vst syscall.Stat_t
		_ = syscall.Fstat(int(vf.Fd()), &vst)
		_ = vf.Close()
		allowedExe[fileID{vst.Dev, vst.Ino}] = true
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
		if err != nil || !allowedExe[exID] {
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

// validDAEVersionBody rejects null, empty/whitespace, non-object JSON, `{}` and
// bodies lacking a real version/status identifier field.
// validDAEVersionBody requires a JSON object with an explicit non-empty string
// "version" field (rejects null, {}, {"api":false}, {"version":""}, non-strings).
func validDAEVersionBody(b []byte) bool {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) || t[0] != '{' {
		return false
	}
	var m map[string]any
	if json.Unmarshal(t, &m) != nil || len(m) == 0 {
		return false
	}
	v, ok := m["version"].(string)
	return ok && strings.TrimSpace(v) != ""
}

// daeAPIPort extracts the TCP port of configured dae API URL from explicit port
// (or standard scheme port when explicit port absent; missing invalid URL -> 0).
func (e *prodRecoverEnv) daeAPIPort() int {
	u, err := url.Parse(e.daeAPIURL)
	if err != nil || u.Hostname() == "" {
		return 0
	}
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n <= 0 || n > 65535 {
			return 0
		}
		return n
	}
	if u.Scheme == "https" {
		return 443
	}
	if u.Scheme == "http" {
		return 80
	}
	return 0
}

// findDaeProcess verifies a listener on the dae API port exists AND is owned by
// a real process whose executable inode (stat /proc/<pid>/exe) matches the pinned
// dae executable path inode (e.daeBin, default /usr/bin/dae) — never accepting an
// arbitrary process occupying the dae port.
func (e *prodRecoverEnv) findDaeProcess() (process, bool) {
	port := e.daeAPIPort()
	if port == 0 {
		return process{}, false
	}
	u, uerr := url.Parse(e.daeAPIURL)
	if uerr != nil {
		return process{}, false
	}
	wantIP := net.ParseIP(u.Hostname())
	if wantIP == nil {
		ips, rerr := net.LookupIP(u.Hostname())
		if rerr != nil || len(ips) == 0 {
			// DNS failure / unknown target IP: fail closed, NEVER fall back to
			// matching a foreign listener by port alone.
			return process{}, false
		}
		wantIP = ips[0]
	}
	inodes, err := e.tcpInodesForTarget(port, wantIP)
	if err != nil || len(inodes) == 0 {
		return process{}, false
	}
	var daeSt syscall.Stat_t
	if syscall.Stat(e.daeBin, &daeSt) != nil || daeSt.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return process{}, false
	}
	wantExe := fileID{daeSt.Dev, daeSt.Ino}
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
		pr, exID, err := processWithExeStat(pid)
		if err == nil && pr.valid() && exID == wantExe {
			return pr, true
		}
	}
	return process{}, false
}

// daeProbe returns true ONLY when:
//  1. a real listener on the dae API port is owned by the verified dae executable
//     inode (identity check), AND
//  2. HTTP GET <daeAPIURL>/version returns 200 with valid non-empty version/status
//     JSON (rejects 401, null, {}, empty body and malformed objects), AND
//  3. the verified dae process is still alive after the HTTP response.
func (e *prodRecoverEnv) daeProbe() bool {
	daeProc, ok := e.findDaeProcess()
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	base, err := url.Parse(e.daeAPIURL)
	if err != nil || !base.IsAbs() || base.Host == "" {
		return false
	}
	u := *base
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
	if resp.StatusCode != 200 || rerr != nil || !validDAEVersionBody(b) {
		return false
	}
	return e.confirmedAlive(daeProc)
}

func (e *prodRecoverEnv) baseline() (baseline, bool) {
	if err := e.effectiveConfigReady(); err != nil {
		return baseline{}, false
	}
	cfgH, err := e.hashConfigInputs()
	if err != nil {
		return baseline{}, false
	}
	daeProc, ok := e.findDaeProcess()
	if !ok || !e.daeProbe() {
		return baseline{}, false
	}
	return baseline{Dae: daeProc, Config: cfgH, Listen: e.listen}, true
}

func (e *prodRecoverEnv) observe() sample {
	if err := e.effectiveConfigReady(); err != nil {
		return sample{Listen: e.listen}
	}
	port := listenPort(e.listen)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	running, serr := e.svc.ServiceRunning(ctx)
	cancel()
	if serr != nil || !running {
		// Unsupervised or unknown-state panel: never report a healthy live sample.
		return sample{Listen: e.listen}
	}
	p, exID, ok := e.findPanelProcess(port)
	if !ok {
		return sample{Listen: e.listen}
	}
	e.mu.Lock()
	e.inst = p
	e.mu.Unlock()
	base, baseOK := e.baseline()
	daeOK := baseOK && e.daeProbe()
	s := sample{Panel: p, Listen: e.listen, Base: base, DaeHealthy: daeOK, Exe: exID}
	fds := fdSocketsForPID(int(p.PID))
	if tcpInos, terr := prodTCPInodesStrict(port); terr == nil {
		for _, ino := range tcpInos {
			if fds[ino] {
				s.Owned = append(s.Owned, ino)
				if s.Socket == 0 {
					s.Socket = ino
				}
			}
		}
	}
	if f, err := os.OpenFile(fmt.Sprintf("/proc/%d/exe", p.PID), os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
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
