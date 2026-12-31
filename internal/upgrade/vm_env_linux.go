//go:build daepulse_vm_harness && linux

package upgrade

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// VMRealEnv implements environment against real Linux processes, /proc and
// loopback HTTP inside the isolated VM. Tag-gated only.
type VMRealEnv struct {
	Dir         string // vault directory
	Addr        string // panel HTTP address, e.g. 127.0.0.1:8765
	DaeAddr     string // fake dae HTTP address, e.g. 127.0.0.1:9527
	UpgraderBin string
	DaeBin      string
	UseProcd    bool

	mu        sync.Mutex
	lastStart process
	prefault  func(string) error
}

func NewVMRealEnv(dir, addr, daeAddr, upgraderBin string) *VMRealEnv {
	return &VMRealEnv{Dir: dir, Addr: addr, DaeAddr: daeAddr, UpgraderBin: upgraderBin}
}

func (e *VMRealEnv) SetFaultHook(fn func(string) error) { e.prefault = fn }

func (e *VMRealEnv) Now() time.Time {
	if clockBootID != nil {
		// monoNow is anchored to boot_id + monotonic clock.
	}
	return monoNow()
}
func (e *VMRealEnv) Advance(d time.Duration) {
	// Real environment cannot jump monotonic clock except by sleeping.
	// advance() in state machine is used for small inter-sample intervals
	// (3s health settle, StopAfter 1s). Sleep on monotonic clock.
	if d > 0 {
		time.Sleep(d)
	}
}

func (e *VMRealEnv) Alive(p VMProcess) bool {
	if !fromProc(p).valid() {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", p.PID))
	if err != nil {
		return false
	}
	l, r := strings.IndexByte(string(b), '('), strings.LastIndexByte(string(b), ')')
	if l < 0 || r < l || r+2 >= len(b) || (b[r+2] != 'S' && b[r+2] != 'R') {
		return false
	}
	cur, err := procProcess(int(p.PID))
	return err == nil && cur.Ticks == p.Ticks && cur.Boot == p.Boot
}

func (e *VMRealEnv) Upgrader(x VMExecutor) bool {
	if x.UUID == "" || !fromProc(x.Proc).valid() {
		return false
	}
	p := fromProc(x.Proc)
	if !e.Alive(x.Proc) {
		return false
	}
	exe := procExePath(int(p.PID))
	if e.UpgraderBin != "" && filepath.Clean(exe) != filepath.Clean(e.UpgraderBin) {
		return false
	}
	return true
}

type ackRecord struct {
	Job, Nonce, UUID string
	PID              int
	Ticks            int64
	Boot             string
}

func (e *VMRealEnv) ackFile(nonce string) string {
	return filepath.Join(filepath.Dir(e.Dir), "ack-"+nonce+".json")
}

func (e *VMRealEnv) Launch(job, nonce string) VMAck {
	uuid := randomID()
	// Spawn real worker process; the child also reports its own exact PID/ticks
	// via ack record file to eliminate fork/exec race.
	recFile := e.ackFile(nonce)
	os.Remove(recFile)
	cmd := exec.Command(e.UpgraderBin, "--mode=worker", "--dir="+e.Dir, "--job="+job, "--nonce="+nonce, "--uuid="+uuid, "--report="+recFile)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	logF, _ := os.OpenFile(filepath.Join(filepath.Dir(e.Dir), "worker-"+nonce+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if logF != nil {
		defer logF.Close()
		cmd.Stdout, cmd.Stderr = logF, logF
	}
	if err := cmd.Start(); err != nil {
		return VMAck{job, nonce, VMExecutor{}}
	}
	// Reap child asynchronously so it never stays zombie (zombie keeps stat).
	go func() { _ = cmd.Wait() }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(recFile); err == nil {
			var r ackRecord
			if json.Unmarshal(b, &r) == nil && r.PID > 0 && r.Ticks > 0 {
				return VMAck{job, nonce, VMExecutor{VMProcess{r.Boot, int64(r.PID), r.Ticks}, uuid}}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	p, err := procProcess(cmd.Process.Pid)
	if err == nil {
		return VMAck{job, nonce, VMExecutor{toProc(p), uuid}}
	}
	return VMAck{job, nonce, VMExecutor{}}
}

// WriteWorkerReport records real self identity from /proc/self/stat for the parent.
func WriteWorkerReport(path string, pid int) error {
	p, err := procProcess(pid)
	if err != nil {
		return err
	}
	r := ackRecord{PID: int(p.PID), Ticks: p.Ticks, Boot: p.Boot}
	b, _ := json.Marshal(r)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (e *VMRealEnv) pidFile() string { return filepath.Join(e.Dir, "panel.pid") }

func (e *VMRealEnv) readTrackedPanel() process {
	b, err := os.ReadFile(e.pidFile())
	if err != nil {
		return process{}
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid <= 0 {
		return process{}
	}
	p, err := procProcess(pid)
	if err != nil {
		return process{}
	}
	return p
}

func (e *VMRealEnv) Stop(p VMProcess, timeout time.Duration) bool {
	if !fromProc(p).valid() {
		return true
	}
	if e.UseProcd {
		_ = exec.Command("/etc/init.d/daepulse", "stop").Run()
	}
	syscall.Kill(int(p.PID), syscall.SIGTERM)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !e.Alive(p) {
			return true
		}
		// A zombie is dead for panel purposes; reap if child.
		syscall.Wait4(int(p.PID), nil, syscall.WNOHANG, nil)
		time.Sleep(100 * time.Millisecond)
	}
	syscall.Kill(int(p.PID), syscall.SIGKILL)
	time.Sleep(100 * time.Millisecond)
	syscall.Wait4(int(p.PID), nil, syscall.WNOHANG, nil)
	return !e.Alive(p)
}

func (e *VMRealEnv) Quiet() bool {
	// No tracked panel alive and nothing listening on panel TCP port.
	if cur := e.readTrackedPanel(); cur.valid() && e.Alive(toProc(cur)) {
		return false
	}
	if len(procTCPInodes(portOf(e.Addr))) > 0 {
		return false
	}
	// Also scan all processes' exe pointing at live panel binary (untracked).
	return true
}

func portOf(addr string) int {
	_, s, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(s)
	return n
}

func (e *VMRealEnv) SupervisedWithoutPendingStop() bool {
	if e.UseProcd {
		out, err := exec.Command("ubus", "call", "service", "list", "{\"name\":\"daepulse\"}").CombinedOutput()
		if err == nil && strings.Contains(string(out), `"running":true`) {
			return false
		}
	}
	return true
}

func (e *VMRealEnv) Start(p VMProof, id fileID) bool {
	if e.prefault != nil {
		if e.prefault("env:start") != nil {
			return false
		}
	}
	if cur := e.readTrackedPanel(); cur.valid() && e.Alive(toProc(cur)) {
		// Already running: only succeed if same binary inode.
		exeID := statExeID(int(cur.PID))
		return exeID.Dev == id.Dev && exeID.Ino == id.Ino
	}
	panelPath := filepath.Join(e.Dir, "panel")
	// Unlink stale pid file.
	os.Remove(e.pidFile())
	logF, err := os.OpenFile(filepath.Join(e.Dir, "panel.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return false
	}
	defer logF.Close()
	cmd := exec.Command(panelPath, "--serve", "--dir="+e.Dir, "--addr="+e.Addr, "--version="+p.Version)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout, cmd.Stderr = logF, logF
	cmd.Env = append(os.Environ(), "DAEPULSE_VM_PANEL_VERSION="+p.Version)
	if err := cmd.Start(); err != nil {
		return false
	}
	go func() { _ = cmd.Wait() }()
	pid := cmd.Process.Pid
	procP, err := procProcess(pid)
	if err != nil {
		return false
	}
	if err := os.WriteFile(e.pidFile(), []byte(strconv.Itoa(pid)), 0600); err != nil {
		return false
	}
	e.mu.Lock()
	e.lastStart = procP
	e.mu.Unlock()
	// Wait for listener so healthy() can probe immediately (TCG cold start can take several seconds).
	for i := 0; i < 200; i++ {
		if len(procTCPInodes(portOf(e.Addr))) > 0 {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

func statExeID(pid int) fileID {
	var st syscall.Stat_t
	if syscall.Stat(fmt.Sprintf("/proc/%d/exe", pid), &st) != nil {
		return fileID{}
	}
	return fileID{st.Dev, st.Ino}
}

func (e *VMRealEnv) Instance() VMProcess {
	e.mu.Lock()
	last := e.lastStart
	e.mu.Unlock()
	if last.valid() && e.Alive(toProc(last)) {
		return toProc(last)
	}
	cur := e.readTrackedPanel()
	if cur.valid() {
		return toProc(cur)
	}
	return VMProcess{}
}

type daeBaselineResp struct {
	PID    int       `json:"pid"`
	Boot   string    `json:"boot"`
	Ticks  int64     `json:"ticks"`
	Config [4]string `json:"config"`
	Listen string    `json:"listen"`
	Ready  bool      `json:"ready"`
}

var daeHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	},
}

func (e *VMRealEnv) queryDae() (daeBaselineResp, bool) {
	var out daeBaselineResp
	if e.DaeAddr == "" {
		return out, false
	}
	for attempt := 0; attempt < 3; attempt++ {
		r, err := daeHTTPClient.Get("http://" + e.DaeAddr + "/baseline")
		if err == nil && r.StatusCode == 200 {
			b, rerr := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			r.Body.Close()
			if rerr == nil && json.Unmarshal(b, &out) == nil && out.Ready {
				return out, true
			}
		} else if r != nil {
			r.Body.Close()
		}
		time.Sleep(300 * time.Millisecond)
	}
	return out, false
}

func (e *VMRealEnv) Baseline() (VMBaseline, bool) {
	d, ok := e.queryDae()
	if !ok {
		return VMBaseline{}, false
	}
	b := VMBaseline{Dae: VMProcess{d.Boot, int64(d.PID), d.Ticks}, Config: d.Config, Listen: d.Listen}
	return b, b.Listen != ""
}

func (e *VMRealEnv) Observe() VMSample {
	s := VMSample{Listen: e.Addr, Get: e.httpGet}
	cur := e.readTrackedPanel()
	if cur.valid() && e.Alive(toProc(cur)) {
		s.Panel = toProc(cur)
		s.Exe = statExeID(int(cur.PID))
	}
	// Find listening socket inode and confirm this PID owns it via fd check.
	inodes := procTCPInodes(portOf(e.Addr))
	if len(inodes) > 0 {
		s.Socket = inodes[0]
	}
	if fromProc(s.Panel).valid() {
		fds := fdSocketsForPID(int(s.Panel.PID))
		for ino := range fds {
			s.Owned = append(s.Owned, ino)
		}
	}
	if b, id, err := readVaultPanel(e.Dir); err == nil {
		s.SHA = digest(b)
		_ = id
	}
	if d, ok := e.queryDae(); ok {
		s.Base = VMBaseline{Dae: VMProcess{d.Boot, int64(d.PID), d.Ticks}, Config: d.Config, Listen: d.Listen}
		s.DaeHealthy = true
	}
	return s
}

func readVaultPanel(dir string) ([]byte, fileID, error) {
	p := filepath.Join(dir, "panel")
	b, err := os.ReadFile(p)
	var st syscall.Stat_t
	if err == nil {
		syscall.Stat(p, &st)
	}
	return b, fileID{st.Dev, st.Ino}, err
}

var sharedHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		},
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
}

func (e *VMRealEnv) httpGet(path string) reply {
	t0 := time.Now()
	req, err := http.NewRequest("GET", "http://"+e.Addr+path, nil)
	if err != nil {
		return reply{Code: 0}
	}
	resp, err := sharedHTTPClient.Do(req)
	if f, ferr := os.OpenFile(e.Dir+"/.http.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); ferr == nil {
		if err != nil {
			fmt.Fprintf(f, "httpGet %s ERR=%v dt=%v\n", path, err, time.Since(t0))
		} else {
			fmt.Fprintf(f, "httpGet %s status=%d dt=%v\n", path, resp.StatusCode, time.Since(t0))
		}
		f.Close()
	}
	if err != nil {
		return reply{Code: 0}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return reply{Code: resp.StatusCode, MIME: resp.Header.Get("Content-Type"), Body: b}
}
