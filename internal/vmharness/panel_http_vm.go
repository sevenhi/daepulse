//go:build daepulse_vm_harness && linux

package vmharness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	upgrade "github.com/sevenhi/daepulse/internal/upgrade"
)

var selfExeCache struct {
	mu   sync.Mutex
	ino  uint64
	sha  string
	size int64
}

// selfExeSHA reads actual running ELF bytes via /proc/self/exe and returns its
// real SHA-256 digest plus (dev,ino) identity. Cached only while inode matches.
func selfExeSHA() (string, uint64, int64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/exe", &st); err != nil {
		return "", 0, 0, err
	}
	selfExeCache.mu.Lock()
	defer selfExeCache.mu.Unlock()
	if selfExeCache.ino == st.Ino && selfExeCache.sha != "" {
		return selfExeCache.sha, st.Ino, st.Size, nil
	}
	b, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return "", 0, 0, err
	}
	sum := sha256.Sum256(b)
	selfExeCache.ino = st.Ino
	selfExeCache.sha = hex.EncodeToString(sum[:])
	selfExeCache.size = int64(len(b))
	return selfExeCache.sha, st.Ino, int64(len(b)), nil
}

// localFromRemoteAddr computes local strictly from r.RemoteAddr IP IsLoopback.
func localFromRemoteAddr(remoteAddr string) (bool, string) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false, host
	}
	return ip.IsLoopback(), ip.String()
}

// AdminRequest asks the live fake panel (via loopback HTTP) to run admission.
type AdminRequest struct {
	Token     string `json:"token"`
	Action    string `json:"action"` // upgrade | rollback
	TargetSHA string `json:"target_sha"`
	JobID     string `json:"job_id"`
	BackupSHA string `json:"backup_sha"`
	Origin    string `json:"origin"`
	Auth      bool   `json:"auth"`
	Session   string `json:"session"`
}

type AdminResponse struct {
	Status     int    `json:"status"`
	JobID      string `json:"job_id"`
	ExecutorID string `json:"executor_id"`
	Body       string `json:"body"`
	Phase      string `json:"phase"`
}

// issueTicket returns a one-time UpgradeGate token bound to the current state.
func (p *PanelServer) issueTicket(action, targetSHA, jobID, backupSHA, session string) string {
	m, err := p.M()
	if err != nil {
		return ""
	}
	s, err := m.State()
	if err != nil {
		return ""
	}
	curVer := s.OldVersion
	if curVer == "" {
		curVer = p.Cfg.Version
	}
	return m.IssueToken(upgrade.VMBinding{
		Session: session, Action: action, Target: targetSHA, Current: curVer, Job: jobID, BackupSHA: backupSHA,
		// current state version from disk below
	})
}

func (p *PanelServer) doAdmin(r AdminRequest) AdminResponse {
	m, err := p.M()
	if err != nil {
		return AdminResponse{Status: 500, Body: err.Error()}
	}
	s, err := m.State()
	if err != nil {
		return AdminResponse{Status: 423, Body: err.Error()}
	}
	curProof := p.findProofByVersion(s.OldVersion)
	// Determine current proof from live file SHA.
	liveSHA, _, err := m.ReadLiveSHA()
	if err != nil {
		return AdminResponse{Status: 500, Body: "live missing: " + err.Error()}
	}
	curProof, ok := p.proofBySHA(liveSHA)
	if !ok {
		return AdminResponse{Status: 500, Body: "current live sha unknown to signer"}
	}
	nextProof := upgrade.VMProof{}
	var bin []byte
	// For rollback r.TargetSHA carries the backup job identifier (b.Target must
	// match ^[0-9a-f]{32}$ and identify the prior job whose backup is read);
	// r.JobID (if provided) is the NEW admission job id and must differ from prev.Job.
	targetSHA := r.TargetSHA
	if r.Action != "rollback" {
		nextProof, ok = p.proofBySHA(targetSHA)
		if ok {
			bin = p.binaryForProof(nextProof)
		}
	}
	job := r.JobID
	if job == "" {
		job = RandHexID()
	}
	bind := upgrade.VMBinding{
		Session: r.Session, Action: r.Action, Target: targetSHA, Current: curProof.Version,
		Job: job, BackupSHA: r.BackupSHA,
	}
	token := r.Token
	if token == "" && r.Origin == upgrade.VMOriginAddr() && r.Auth {
		token = m.IssueToken(bind)
	}
	parent := panelSelfProcess()
	b := m
	_ = b
	code, body, _, aerr := b.Admit(context.Background(), upgrade.VMRequest{
		Bind: bind, Token: token, Origin: r.Origin, Auth: r.Auth,
		Current: curProof, Next: nextProof, Binary: bin,
		Parent: parent, Base: baselineOfLiveEnv(p),
	})
	phase := m.RecordPhase()
	if aerr != nil {
		body += " err:" + aerr.Error()
	}
	resp := AdminResponse{Status: code, Body: body, Phase: phase, JobID: job}
	if code == 202 {
		var parsed struct {
			JobID      string `json:"job_id"`
			ExecutorID string `json:"executor_id"`
		}
		if json.Unmarshal([]byte(body), &parsed) == nil {
			resp.JobID = parsed.JobID
			resp.ExecutorID = parsed.ExecutorID
		}
	}
	return resp
}

func (p *PanelServer) findProofByVersion(v string) upgrade.VMProof {
	for _, pr := range p.Proofs {
		if pr.Version == v {
			return pr
		}
	}
	return upgrade.VMProof{}
}
func (p *PanelServer) proofBySHA(sha string) (upgrade.VMProof, bool) {
	for _, pr := range p.Proofs {
		if pr.SHA == sha {
			return pr, true
		}
	}
	return upgrade.VMProof{}, false
}
func (p *PanelServer) binaryForProof(pr upgrade.VMProof) []byte {
	// We write proof binaries to disk when provisioning; read exact cached file.
	for v := range p.Proofs {
		if p.Proofs[v].SHA == pr.SHA {
			b, _ := readFileBytes(fmt.Sprintf("%s/bin-%s", p.Dir, v))
			return b
		}
	}
	return nil
}

func readFileBytes(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (p *PanelServer) assetsForSHA(sha string) map[string][]byte {
	for v, pr := range p.Proofs {
		if pr.SHA == sha {
			return p.Assets[v]
		}
	}
	return nil
}

// ServePanel runs the fake panel HTTP server on cfg.Addr until context done.
func ServePanel(ctx context.Context, ps *PanelServer, version string) error {
	_, err := ps.M()
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		servePanelHTTP(w, r, ps, version)
	})
	srv := &http.Server{Addr: ps.Cfg.Addr, Handler: mux}
	go func() {
		<-ctx.Done()
		srv.Shutdown(context.Background())
	}()
	return srv.ListenAndServe()
}

func servePanelHTTP(w http.ResponseWriter, r *http.Request, ps *PanelServer, version string) {
	// All /__admin/* management endpoints are strictly loopback-only: enforce
	// localFromRemoteAddr(r.RemoteAddr) at the very top of the handler BEFORE
	// any endpoint logic or method dispatch. Non-loopback callers get HTTP 403.
	if strings.HasPrefix(r.URL.Path, "/__admin/") {
		localAdmin, remoteIP := localFromRemoteAddr(r.RemoteAddr)
		if !localAdmin {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": "admin endpoints require loopback RemoteAddr", "local": localAdmin, "remote_ip": remoteIP,
			})
			return
		}
	}
	if r.URL.Path == "/__admin/admit" && r.Method == "POST" {
		var ar AdminRequest
		json.NewDecoder(r.Body).Decode(&ar)
		resp := ps.doAdmin(ar)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		json.NewEncoder(w).Encode(resp)
		return
	}
	if r.URL.Path == "/__admin/state" && r.Method == "GET" {
		m, err := ps.M()
		if err != nil {
			w.WriteHeader(500)
			return
		}
		st, _ := m.State()
		liveSHA, liveID, _ := m.ReadLiveSHA()
		selfSHA, selfIno, selfSize, selfErr := selfExeSHA()
		selfVer, matchedProofSHA := selfIdentity(ps)
		selfProofOK := matchedProofSHA != ""
		local, remoteIP := localFromRemoteAddr(r.RemoteAddr)
		resp := map[string]any{
			"state": st, "live_sha": liveSHA, "live_ino": liveID.Ino, "version": version,
			"self_exe_sha256": selfSHA, "self_exe_ino": selfIno, "self_exe_size": selfSize, "self_exe_err": errString(selfErr),
			"self_version": selfVer, "self_proof_match": selfProofOK, "identity_matches_live": selfSHA != "" && selfSHA == liveSHA,
			"remote_addr": r.RemoteAddr, "remote_ip": remoteIP, "local": local,
			"pubkey_source": "ldflags-injected-TestPubHex", "pubkey_hex": pubHexPrefix(),
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
		return
	}
	if r.URL.Path == "/__admin/lock" {
		// Shared read gate for admission concurrency tests via m.enter().
		m, err := ps.M()
		if err != nil {
			w.WriteHeader(500)
			return
		}
		rel, err := m.EnterBarrier()
		if err != nil {
			w.WriteHeader(409)
			w.Write([]byte("busy"))
			return
		}
		defer rel()
		w.WriteHeader(200)
		w.Write([]byte("entered"))
		return
	}
	if r.URL.Path == "/__admin/gate-hold" && r.Method == "POST" {
		// In-process (same-process) UpgradeGate test harness inside the panel
		// process itself. mode=enter holds m.enter() barrier for hold_ms;
		// mode=drain closes in-process m.gate via m.gate.drain and keeps it
		// closed until mode=release. mode=probe reports gate state only.
		var req struct {
			Mode   string `json:"mode"`
			HoldMS int    `json:"hold_ms"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		m, err := ps.M()
		if err != nil {
			w.WriteHeader(500)
			return
		}
		switch req.Mode {
		case "drain":
			ok := m.GateDrainTest(context.Background())
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"mode": "drain", "drain_ok": ok, "gate_closed": m.EnterProbe(), "pid": os.Getpid()})
			return
		case "release":
			m.GateReleaseTest()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"mode": "release", "gate_closed": m.EnterProbe(), "pid": os.Getpid()})
			return
		case "probe":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"gate_closed": m.EnterProbe(), "gate_active": m.GateActive(), "pid": os.Getpid()})
			return
		case "enter":
			hold := req.HoldMS
			if hold <= 0 {
				hold = 3000
			}
			rel, err := m.EnterBarrier()
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(409)
				json.NewEncoder(w).Encode(map[string]any{"entered": false, "code": 409, "pid": os.Getpid()})
				return
			}
			monoBefore := time.Now()
			go func() {
				time.Sleep(time.Duration(hold) * time.Millisecond)
				rel()
			}()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"entered": true, "pid": os.Getpid(), "gate_active": m.GateActive(), "hold_ms": hold, "ts_ns": monoBefore.UnixNano()})
			return
		}
	}
	// Normal paths go through the real machine restricted access() gate.
	m, err := ps.M()
	if err != nil {
		w.WriteHeader(423)
		return
	}
	// Identity comes from real running ELF bytes (/proc/self/exe), never from
	// ExpectedLive() self-attestation. local comes from r.RemoteAddr IsLoopback.
	selfSHA, _, _, selfErr := selfExeSHA()
	selfVer, expVer := selfIdentity(ps)
	liveSHA, _, liveErr := m.ReadLiveSHA()
	_ = expVer
	local, _ := localFromRemoteAddr(r.RemoteAddr)
	code := m.Access(r.Method, selfSHA, r.URL.Path, local, false)
	if code != 0 && code != 200 {
		w.WriteHeader(code)
		return
	}
	// code==0 means open state (delegate to normal panel router). Even in open
	// state, require running ELF digest to equal the vault's active panel bytes
	// so a mismatched running binary identity cannot serve as active panel.
	if code == 0 {
		if selfErr != nil || liveErr != nil || selfSHA == "" || selfSHA != liveSHA {
			w.WriteHeader(423)
			fmt.Fprintf(w, "running ELF sha %s does not match active panel %s", selfSHA, liveSHA)
			return
		}
		serveOpenPanel(w, r, ps, selfVer)
		return
	}
	if r.URL.Path == "/api/health" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","version":%q}`, selfVer)
		return
	}
	serveRestrictedAssets(w, r, ps, selfSHA, selfVer)
}

func errString(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}

func pubHexPrefix() string {
	if len(TestPubHex) > 16 {
		return TestPubHex[:16]
	}
	return TestPubHex
}

// selfIdentity returns (runningELFVersion, fallbackProofVersion) derived from
// matching real /proc/self/exe SHA-256 against the signed proof set, never from
// m.ExpectedLive() self-attestation.
func selfIdentity(ps *PanelServer) (string, string) {
	selfSHA, _, _, err := selfExeSHA()
	if err == nil {
		if pr, ok := ps.proofBySHA(selfSHA); ok {
			return pr.Version, pr.SHA
		}
	}
	return "unmatched-elf:" + shortStr(selfSHA), ""
}

func shortStr(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

func versionSHAByVer(ps *PanelServer, ver string) string {
	for _, pr := range ps.Proofs {
		if pr.Version == ver {
			return pr.SHA
		}
	}
	return ""
}

func serveOpenPanel(w http.ResponseWriter, r *http.Request, ps *PanelServer, version string) {
	if r.URL.Path == "/api/health" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","version":%q}`, version)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		// Normal panel authenticated routes require auth.
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
		return
	}
	serveStatic(w, r, ps, versionSHAByVer(ps, version), ps)
}

func serveRestrictedAssets(w http.ResponseWriter, r *http.Request, ps *PanelServer, sha, ver string) {
	assets := ps.assetsForSHA(sha)
	if assets == nil {
		w.WriteHeader(423)
		return
	}
	serveAssetMap(w, r, assets)
}

func serveStatic(w http.ResponseWriter, r *http.Request, ps *PanelServer, sha string, _ *PanelServer) {
	assets := ps.assetsForSHA(sha)
	if assets == nil {
		w.WriteHeader(404)
		return
	}
	serveAssetMap(w, r, assets)
}

func serveAssetMap(w http.ResponseWriter, r *http.Request, assets map[string][]byte) {
	b, ok := assets[r.URL.Path]
	if !ok || len(b) == 0 {
		w.WriteHeader(404)
		return
	}
	w.Header().Set("Content-Type", mimeFor(r.URL.Path))
	w.WriteHeader(200)
	if r.Method != "HEAD" {
		w.Write(b)
	}
}

func panelSelfProcess() upgrade.VMProcess {
	p, err := upgrade.VMProcProcess(os.Getpid())
	if err != nil {
		return upgrade.VMProcess{}
	}
	return p
}
func baselineOfLiveEnv(ps *PanelServer) upgrade.VMBaseline {
	b, _ := ps.Env.Baseline()
	return b
}
