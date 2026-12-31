//go:build daepulse_vm_harness && linux

package vmharness

import (
	"os"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	upgrade "github.com/sevenhi/daepulse/internal/upgrade"
)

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
	targetSHA := r.TargetSHA
	if r.Action == "rollback" {
		targetSHA = r.JobID
	} else {
		nextProof, ok = p.proofBySHA(targetSHA)
		if ok {
			bin = p.binaryForProof(nextProof)
		}
	}
	job := r.JobID
	if job == "" {
		job = RandHexID()
	}
	if r.Action == "rollback" {
		job = r.JobID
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
	if code != 202 {
		ob := p.Env.Observe()
		extra := fmt.Sprintf(" parent=%v/%v obs.Panel=%v/%v obsSHA=%s curSHA=%s obsExe=%+v liveExe=%+v obsBaseEq=%v daeHealthy=%v",
			parent.PID, parent.Ticks, ob.Panel.PID, ob.Panel.Ticks, ob.SHA, curProof.SHA, ob.Exe, m.LiveFileID(), ob.Base == baselineOfLiveEnv(p), ob.DaeHealthy)
		_, lid, _ := m.ReadLiveSHA()
		sr, serr := m.State()
		_ = sr
		extra += fmt.Sprintf(" lockerr=%s mReadId=%+v phase=%v serr=%v", m.DiagLockErr(), lid, sr.Phase, serr)
		body += extra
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
	// Local host check is implicit (listener bound to 127.0.0.1 or local iface).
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
		resp := map[string]any{"state": st, "live_sha": liveSHA, "live_ino": liveID.Ino, "version": version}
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
	// Normal paths go through the real machine restricted access() gate.
	m, err := ps.M()
	if err != nil {
		w.WriteHeader(423)
		return
	}
	phase, expVer, expSHA := m.ExpectedLive()
	_ = phase
	liveSHA := expSHA
	if liveSHA == "" {
		liveSHA = versionSHAByVer(ps, version)
	}
	code := m.Access(r.Method, liveSHA, r.URL.Path, true, false)
	if code != 0 && code != 200 {
		w.WriteHeader(code)
		return
	}
	// code==0 means open state (delegate to normal panel router), code==200
	// means restricted route allowed.
	if code == 0 {
		serveOpenPanel(w, r, ps, version)
		return
	}
	if r.URL.Path == "/api/health" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","version":%q}`, expVer)
		return
	}
	serveRestrictedAssets(w, r, ps, liveSHA, expVer)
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
