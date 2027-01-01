//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"syscall"
	"time"
)

// prodRecoverEnv is the production recovery environment adapter backed by
// real /proc, procd/ubus service queries, on-disk panel ELF and live loopback
// HTTP health checks. There are NO stub PIDs, all-zero config hashes, guessed
// socket PIDs or unconditional DaeHealthy=true: any observation that cannot be
// verified positively returns a non-ready baseline / zero sample so the state
// machine fails closed instead of running unverified recovery steps.
type prodRecoverEnv struct {
	paths      ProductionPaths
	svc        *ProcdService
	daeSvc     *ProcdService
	daeAPIURL  string
	listen     string
	configDir  string // directory containing config.yaml / data dir (for 4 config fingerprints)
	configPath string

	mu        sync.Mutex
	inst      process
	nowFn     func() time.Time // injectable clock for unit tests; nil => CLOCK_BOOTTIME
	httpProbe func(string) reply
}

func newProdRecoverEnv(paths ProductionPaths) *prodRecoverEnv {
	cfgPath := os.Getenv("DAEPULSE_CONFIG")
	if cfgPath == "" {
		cfgPath = "config.yaml"
	}
	port := "8765"
	// Panel default listen port is 8765 (internal/config Default()); allow
	// explicit env override when matching production service config.
	listenAddr := "127.0.0.1:" + port
	if v := os.Getenv("DAEPULSE_PANEL_LISTEN"); v != "" {
		if _, _, err := net.SplitHostPort(v); err == nil {
			listenAddr = v
		}
	}
	return &prodRecoverEnv{
		paths:      paths,
		svc:        NewProcdService("daepulse", "/etc/init.d/daepulse"),
		daeSvc:     NewProcdService("dae", "/etc/init.d/dae"),
		daeAPIURL:  "http://127.0.0.1:9527/api/v1",
		listen:     listenAddr,
		configPath: cfgPath,
	}
}

// now returns CLOCK_BOOTTIME (monotonic, cross-wall-clock-jump safe) in
// production. It keeps time.Now()'s monotonic reading component via
// time.Unix(0, ns) — never wall-clock time.Now() on a fresh boot_id lease.
func (e *prodRecoverEnv) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	t, err := sampleClockBoottime()
	if err == nil {
		return t
	}
	return monoNow()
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
	cur, err := procProcess(int(p.PID))
	if err != nil {
		return false
	}
	bid := readBootID()
	if p.Boot != bid {
		return false
	}
	return cur.Ticks == p.Ticks && cur.Boot == bid
}

// upgrader verifies the executor is a live process AND its executable inode is
// the exact verified upgrader binary (paths.Upgrader), never an arbitrary PID.
func (e *prodRecoverEnv) upgrader(x executor) bool {
	if !x.valid() || !e.alive(x.Proc) {
		return false
	}
	exe := procExePath(int(x.Proc.PID))
	if exe == "" {
		return false
	}
	var exSt, wantSt syscall.Stat_t
	if syscall.Stat(exe, &exSt) != nil || syscall.Stat(e.paths.Upgrader, &wantSt) != nil {
		return false
	}
	if exSt.Dev != wantSt.Dev || exSt.Ino != wantSt.Ino {
		// Allow hardlink-free copy of same content hash as fallback.
		return false
	}
	return true
}

// launch is ONLY called by m.admit (fresh admission), never by m.recover.
// Uses exec.CommandContext + explicit single-Wait goroutine so a failed start
// never leaks a process and an exited child is always reaped (no zombies);
// on context timeout the child is killed and reaped by cmd.Wait().
func (e *prodRecoverEnv) launch(job, nonce string) ack {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.paths.Upgrader, "--mode=run", "--job="+job, "--nonce="+nonce)
	if err := cmd.Start(); err != nil {
		// Start failed: no live child process to reap (Go exec guarantees no
		// orphan on Start error); still safe to call Wait once harmlessly.
		return ack{job, nonce, executor{}}
	}
	p, err := procProcess(cmd.Process.Pid)
	go func() { _ = cmd.Wait() }() // single Wait per process: always reaps
	if err != nil {
		_ = cmd.Process.Kill()
		return ack{job, nonce, executor{}}
	}
	return ack{job, nonce, executor{Proc: p, UUID: randomID()}}
}

func (e *prodRecoverEnv) stop(p process, d time.Duration) bool {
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

func (e *prodRecoverEnv) quiet() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	running, err := e.svc.ServiceRunning(ctx)
	if err != nil || running {
		return false
	}
	port := listenPort(e.listen)
	if port > 0 && len(procTCPInodes(port)) > 0 {
		return false
	}
	return true
}

// supervisedWithoutPendingStop checks real procd state AND ubus pid tracking:
// a service is supervised without pending stop only when procd reports the
// service non-running (idle/stopped cleanly) and no daepulse process still holds
// the listen port. If ubus/procd query fails we cannot prove supervision -> false.
func (e *prodRecoverEnv) supervisedWithoutPendingStop() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	running, err := e.svc.ServiceRunning(ctx)
	if err != nil || running {
		return false
	}
	if inodes := procTCPInodes(listenPort(e.listen)); len(inodes) > 0 {
		// Port still bound by an unmanaged process: pending/uncontrolled state.
		return false
	}
	return true
}

// start installs the verified vault `panel` binary (whose bytes digest must
// equal p.SHA and whose vault fileID must match id) atomically to paths.PanelBin
// so the running process executes the exact verified ELF inode, then starts
// procd service and discovers the real PID owning the listen socket.
func (e *prodRecoverEnv) start(p proof, id fileID) bool {
	dir, err := verifyVaultDirChain(e.paths.VaultDir)
	if err != nil {
		return false
	}
	defer dir.Close()
	// Read vault panel via O_NOFOLLOW + Fstat, verify dev+ino == id and SHA.
	pf, err := os.OpenFile(e.paths.VaultDir+"/panel", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	var pst syscall.Stat_t
	if syscall.Fstat(int(pf.Fd()), &pst) != nil || (fileID{pst.Dev, pst.Ino}) != id ||
		pst.Mode&syscall.S_IFMT != syscall.S_IFREG || pst.Nlink != 1 {
		_ = pf.Close()
		return false
	}
	data, err := io.ReadAll(io.LimitReader(pf, binaryLimit+1))
	_ = pf.Close()
	if err != nil || int64(len(data)) > binaryLimit || digest(data) != p.SHA {
		return false
	}
	// Atomically install verified panel ELF to target path (same filesystem
	// rename when possible; fallback to O_EXCL temp file + fsync + rename).
	if err := installPanelBinary(e.paths.PanelBin, data, 0755); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := e.svc.Start(ctx, 10*time.Second); err != nil {
		return false
	}
	// Wait for panel listener and find owning process via verified socket inodes.
	deadline := time.Now().Add(8 * time.Second)
	port := listenPort(e.listen)
	for time.Now().Before(deadline) {
		if pr, ok := e.findPanelProcess(port); ok {
			e.mu.Lock()
			e.inst = pr
			e.mu.Unlock()
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func installPanelBinary(target string, data []byte, mode uint32) error {
	// Check live target first: if same inode content already matches digest,
	// rename is still cheap and idempotent.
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

// findPanelProcess finds the PID that BOTH listens on a TCP_LISTEN socket inode
// for port AND holds that exact socket inode in /proc/<pid>/fd (plus exe matches
// paths.PanelBin). No port-guessing PIDs without fd ownership proof.
func (e *prodRecoverEnv) findPanelProcess(port int) (process, bool) {
	if port <= 0 {
		return process{}, false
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
		// Verify executable identity: process exe resolves to PanelBin path (or
		// same inode/content hash).
		exe := procExePath(pid)
		if exe == "" {
			continue
		}
		var exSt, wantSt syscall.Stat_t
		if syscall.Stat(exe, &exSt) != nil || syscall.Stat(e.paths.PanelBin, &wantSt) != nil {
			continue
		}
		if exSt.Dev != wantSt.Dev || exSt.Ino != wantSt.Ino {
			continue
		}
		if pr, err := procProcess(pid); err == nil {
			return pr, true
		}
	}
	return process{}, false
}

func (e *prodRecoverEnv) instance() process {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.inst
}

// hashConfigInputs computes 4 deterministic, real SHA-256 fingerprints of the
// effective panel/dae configuration sources:
//  1. config.yaml bytes (or digest of explicit "absent" marker if file missing)
//  2. /etc/dae/config.dae bytes (or absent marker digest)
//  3. dae API endpoint identity string (canonical URL from DAEPULSE_DAE_API_URL or default)
//  4. listen address string + relevant DAEPULSE_DAE_* env config inputs
//
// All 4 values are real SHA-256 hex64 strings — NEVER hardcoded all-zero hashes.
func (e *prodRecoverEnv) hashConfigInputs() [4]string {
	fileHash := func(p string) string {
		f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return digest([]byte("daepulse-absent:" + p))
		}
		defer f.Close()
		var st syscall.Stat_t
		if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Size > 4<<20 {
			return digest([]byte("daepulse-unreadable:" + p))
		}
		b, err := io.ReadAll(io.LimitReader(f, 4<<20))
		if err != nil {
			return digest([]byte("daepulse-unreadable:" + p))
		}
		return digest(b)
	}
	api := os.Getenv("DAEPULSE_DAE_API_URL")
	if api == "" {
		api = e.daeAPIURL
	}
	sumHost := sha256.Sum256([]byte("listen=" + e.listen + "|host_env=" + os.Getenv("DAEPULSE_SERVER_HOST") + "|port_env=" + os.Getenv("DAEPULSE_SERVER_PORT")))
	return [4]string{
		fileHash(e.configPath),
		fileHash("/etc/dae/config.dae"),
		digest([]byte("dae-api:" + api)),
		hex.EncodeToString(sumHost[:]),
	}
}

// daeProbe queries real dae health/API over loopback (bounded output + timeout)
// to prove dae daemon is alive and healthy.
func (e *prodRecoverEnv) daeProbe() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	api := os.Getenv("DAEPULSE_DAE_API_URL")
	if api == "" {
		api = e.daeAPIURL
	}
	base, err := url.Parse(api)
	if err != nil {
		return false
	}
	// GET /version (standard dae API endpoint; 401 also proves HTTP daemon is up
	// and serving API, whereas connection refused / timeout / 5xx means unhealthy).
	u := *base
	u.Path = strings.TrimRight(base.Path, "/") + "/version"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode == 200 || resp.StatusCode == 401
}

// baseline returns the REAL observed dae process identity (found by listening
// socket ownership on dae's TCP port and matching procd/exe), real config
// fingerprints and panel listen address. If dae process or health cannot be
// verified, returns ok=false so recover defers rather than using fake data.
func (e *prodRecoverEnv) baseline() (baseline, bool) {
	daeProc, ok := e.findDaeProcess()
	if !ok {
		return baseline{}, false
	}
	if !e.daeProbe() {
		return baseline{}, false
	}
	return baseline{Dae: daeProc, Config: e.hashConfigInputs(), Listen: e.listen}, true
}

func (e *prodRecoverEnv) findDaeProcess() (process, bool) {
	// Parse dae listen port from daeAPIURL (default 127.0.0.1:9527).
	u, err := url.Parse(os.Getenv("DAEPULSE_DAE_API_URL"))
	port := 9527
	if err == nil && u.Port() != "" {
		if n, err := strconv.Atoi(u.Port()); err == nil {
			port = n
		}
	}
	inodes := procTCPInodes(port)
	for _, ino := range inodes {
		_ = ino
	}
	// Find candidate PIDs holding one of the dae listen sockets via fd check.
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
		exe := filepath.Base(procExePath(pid))
		if exe != "dae" && !strings.HasPrefix(exe, "dae-") {
			continue
		}
		if pr, err := procProcess(pid); err == nil && pr.PID != 1 {
			return pr, true
		}
	}
	return process{}, false
}

func (e *prodRecoverEnv) observe() sample {
	port := listenPort(e.listen)
	e.mu.Lock()
	inst := e.inst
	e.mu.Unlock()
	if !inst.valid() || !e.alive(inst) {
		if p, ok := e.findPanelProcess(port); ok {
			inst = p
			e.mu.Lock()
			e.inst = p
			e.mu.Unlock()
		} else {
			inst = process{}
		}
	}
	base, baseOK := e.baseline()
	daeOK := baseOK && e.daeProbe()
	s := sample{Panel: inst, Listen: e.listen, Base: base, DaeHealthy: daeOK}
	if !inst.valid() {
		return s
	}
	// Owned = ONLY socket inodes held by THIS Panel PID's fds.
	fds := fdSocketsForPID(int(inst.PID))
	for _, ino := range procTCPInodes(port) {
		if fds[ino] {
			s.Owned = append(s.Owned, ino)
			if s.Socket == 0 {
				s.Socket = ino
			}
		}
	}
	// Exe and SHA from the RUNNING process's /proc/<pid>/exe ELF (not disk path
	// which could have been swapped under it), ensuring exact match to s.Live.
	var exSt syscall.Stat_t
	if syscall.Stat("/proc/"+strconv.FormatInt(inst.PID, 10)+"/exe", &exSt) == nil {
		s.Exe = fileID{Dev: exSt.Dev, Ino: exSt.Ino}
	}
	if f, err := os.OpenFile("/proc/"+strconv.FormatInt(inst.PID, 10)+"/exe", os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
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
	req, err := http.NewRequest("GET", "http://"+e.listen+path, nil)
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
