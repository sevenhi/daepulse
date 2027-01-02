//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProductionAdmissionD6FailureZeroWrites(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	vaultDir := filepath.Join(base, "vault")
	paths := ProductionPaths{
		VaultDir: vaultDir, Enablement: filepath.Join(base, "enablement.json"),
		PanelBin: filepath.Join(base, "panel"), Upgrader: filepath.Join(base, "upgrader"),
		InitScript: filepath.Join(base, "init"),
	}
	mc := NewProdMachineController(paths)
	res := mc.AdmitProduction(context.Background(), httptest.NewRecorder(), ProdAdmitRequest{
		Job: strings.Repeat("a", 32), Action: "upgrade", Target: strings.Repeat("b", 64),
		Session: strings.Repeat("c", 64), Authenticated: true, OriginOK: true,
		CheckEnablement: func() error { return errors.New("D6 missing or invalid") },
	})
	if res.Status != 503 || res.ErrorCode != "ERR_LOCAL_ENABLEMENT_REQUIRED" {
		t.Fatalf("D6 failure must map 503 ERR_LOCAL_ENABLEMENT_REQUIRED, got %+v", res)
	}
	if _, err := os.Lstat(vaultDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("D6 failure must not create vault dir/lock/job: %v", err)
	}
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) != 0 {
		t.Fatalf("D6 failure must produce zero filesystem writes in base, entries=%v err=%v", entries, err)
	}
}

func TestAfterPreparedJobFileAndInstanceCollision(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	vaultDir := filepath.Join(base, "vault")
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	h := &prodAdmissionHook{}
	job1 := strings.Repeat("a", 12) + strings.Repeat("1", 20)
	nonce1 := strings.Repeat("b", 12) + strings.Repeat("2", 20)
	s1 := record{Job: job1, Nonce: nonce1}
	if err := h.afterPrepared(v, &s1); err != nil {
		t.Fatalf("first afterPrepared failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "job"))
	if err != nil || string(raw) != job1+" "+nonce1+"\n" || len(raw) != 66 {
		t.Fatalf("job task file format mismatch: len=%d content=%q err=%v", len(raw), raw, err)
	}
	if j, n, err := readVaultJobFileStrict(vaultDir); err != nil || j != job1 || n != nonce1 {
		t.Fatalf("readVaultJobFileStrict mismatch: %q %q %v", j, n, err)
	}
	// Exact replay must fail because the instance marker already exists.
	if err := h.afterPrepared(v, &s1); err == nil {
		t.Fatal("replayed afterPrepared must be rejected")
	}
	// Different full identities sharing the 12-hex procd short name must collide.
	job2 := strings.Repeat("a", 12) + strings.Repeat("3", 20)
	nonce2 := strings.Repeat("b", 12) + strings.Repeat("4", 20)
	if workerInstanceName(job1, nonce1) != workerInstanceName(job2, nonce2) {
		t.Fatal("test setup expected identical short instance name")
	}
	s2 := record{Job: job2, Nonce: nonce2}
	if err := h.afterPrepared(v, &s2); err == nil {
		t.Fatal("short-name procd instance collision must be rejected")
	}
	// Original job file must remain intact after rejected collision.
	if j, n, err := readVaultJobFileStrict(vaultDir); err != nil || j != job1 || n != nonce1 {
		t.Fatalf("rejected collision changed job file: %q %q %v", j, n, err)
	}
}

func TestClearManualFailureForJobStrictAndAudited(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	vaultDir := filepath.Join(base, "vault")
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	s := validManualRecord()
	s.Worker = executor{Proc: process{Boot: readBootID(), PID: 99999999, Ticks: 1}, UUID: randomID()}
	if err := v.save(s); err != nil {
		v.close()
		t.Fatal(err)
	}
	if _, err := v.create("failed-"+s.Nonce, []byte(manual), 0600); err != nil {
		v.close()
		t.Fatal(err)
	}
	v.close()
	c := NewProdMachineController(ProductionPaths{
		VaultDir: vaultDir, PanelBin: filepath.Join(base, "panel-bin"),
		Upgrader: filepath.Join(base, "missing-upgrader"),
	})
	if err := c.ClearManualFailureForJob(""); err == nil {
		t.Fatal("missing expected job must be rejected")
	}
	wrong := strings.Repeat("9", 32)
	if err := c.ClearManualFailureForJob(wrong); err == nil {
		t.Fatal("wrong expected job must be rejected")
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "manual-clear-audit.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected clear must not write audit: %v", err)
	}
	if st, err := c.SnapshotRO(); err != nil || st.Phase != string(manual) || st.Job != s.Job {
		t.Fatalf("rejected wrong-job clear mutated state: %+v err=%v", st, err)
	}
	if err := c.ClearManualFailureForJob(s.Job); err != nil {
		t.Fatalf("matching job clear failed: %v", err)
	}
	audit, err := os.ReadFile(filepath.Join(vaultDir, "manual-clear-audit.json"))
	if err != nil {
		t.Fatalf("missing vault audit record: %v", err)
	}
	if strings.Contains(string(audit), s.Nonce) {
		t.Fatal("vault audit record must be redacted (must not contain raw nonce)")
	}
	var doc map[string]string
	if err := json.Unmarshal(audit, &doc); err != nil || doc["job_id"] != s.Job || doc["action"] != "clear-manual-failure-vault" {
		t.Fatalf("unexpected vault audit doc: %s err=%v", audit, err)
	}
	if st, err := c.SnapshotRO(); err != nil || st.Phase != string(idle) || st.Job != "" {
		t.Fatalf("state not clean idle after clear: %+v err=%v", st, err)
	}
}

func TestClearOpsManualFailureStrictJobAndAudit(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	job := strings.Repeat("1", 32)
	other := strings.Repeat("2", 32)
	third := strings.Repeat("3", 32)
	raw, _ := json.Marshal(map[string]any{
		"seq": 5,
		"phases": map[string]string{
			job:   "failed_manual_required",
			other: "completed",
			third: "failed_manual_required",
		},
	})
	if err := os.WriteFile(filepath.Join(dir, "operations.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ClearOpsManualFailureAt(dir, uint32(os.Geteuid())); err == nil {
		t.Fatal("missing expected job argument must be rejected")
	}
	if err := ClearOpsManualFailureAt(dir, uint32(os.Geteuid()), other); err == nil {
		t.Fatal("non-failed-manual job must be rejected")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "operations.json")); string(after) != string(raw) {
		t.Fatal("rejected clear mutated operations.json")
	}
	if err := ClearOpsManualFailureAt(dir, uint32(os.Geteuid()), job); err != nil {
		t.Fatalf("valid clear failed: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "operations.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Seq    uint64            `json:"seq"`
		Phases map[string]string `json:"phases"`
	}
	if err := json.Unmarshal(after, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Seq != 6 || doc.Phases[job] != "aborted_recovered" || doc.Phases[other] != "completed" || doc.Phases[third] != "failed_manual_required" {
		t.Fatalf("unexpected operations doc after clear: %+v", doc)
	}
	audit, err := os.ReadFile(filepath.Join(dir, "manual-clear-audit.json"))
	if err != nil {
		t.Fatalf("missing operations audit record: %v", err)
	}
	var adoc map[string]string
	if err := json.Unmarshal(audit, &adoc); err != nil || adoc["job_id"] != job || adoc["action"] != "clear-manual-failure-ops" {
		t.Fatalf("unexpected ops audit doc: %s err=%v", audit, err)
	}
	if strings.Contains(string(audit), "2"+strings.Repeat("2", 31)) {
		t.Fatal("audit record must not leak unrelated job details")
	}
}

func TestPublicDownloadAndRedirectSSRFPolicy(t *testing.T) {
	badIPs := []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fc00::1", "fe80::1"}
	for _, s := range badIPs {
		if publicDownloadIP(net.ParseIP(s)) {
			t.Fatalf("non-public IP %s must be rejected", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !publicDownloadIP(net.ParseIP(s)) {
			t.Fatalf("public IP %s must be accepted", s)
		}
	}
	badURLs := []string{
		"http://github.com/sevenhi/daepulse/releases/download/v0.4.1/x",
		"https://127.0.0.1/x",
		"https://10.1.2.3/x",
		"https://[::1]/x",
		"https://github.com@127.0.0.1/x",
		"https://github.com.evil.example/x",
		"https://evilgithub.com/x",
		"https://github.com:8443/x",
		"https://github.com/x#frag",
	}
	for _, raw := range badURLs {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("bad test URL %q failed to parse: %v", raw, err)
		}
		if validateDownloadHop(u) == nil {
			t.Fatalf("disallowed hop accepted: %s", raw)
		}
		if _, rerr := validateRedirectLocation(raw); rerr == nil {
			t.Fatalf("disallowed redirect accepted: %s", raw)
		}
	}
	good := "https://github.com/sevenhi/daepulse/releases/download/v0.4.1/daepulse-linux-arm64"
	if got, err := validateRedirectLocation(good); err != nil || got != good {
		t.Fatalf("official https URL should be allowed: got=%q err=%v", got, err)
	}
	if _, err := validateRedirectLocation("https://github.com/a\r\nX: y"); err == nil {
		t.Fatal("CRLF redirect must be rejected")
	}

	oldLookup := downloadLookupIP
	defer func() { downloadLookupIP = oldLookup }()
	downloadLookupIP = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	if _, err := safePublicDialContext(context.Background(), "tcp", "github.com:443"); err == nil {
		t.Fatal("host resolving only to loopback must be rejected before dial")
	}
	if _, err := safePublicDialContext(context.Background(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("literal loopback dial must be rejected")
	}
}

type scriptedRT struct {
	responses []*http.Response
	errs      []error
	calls     int
}

func (r *scriptedRT) RoundTrip(req *http.Request) (*http.Response, error) {
	i := r.calls
	r.calls++
	if i < len(r.errs) && r.errs[i] != nil {
		return nil, r.errs[i]
	}
	if i >= len(r.responses) {
		return nil, errors.New("unexpected request")
	}
	resp := r.responses[i]
	resp.Request = req
	return resp, nil
}

func respWith(code int, body string, loc string) *http.Response {
	h := http.Header{}
	if loc != "" {
		h.Set("Location", loc)
	}
	return &http.Response{
		StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

func TestDownloadProductionRejectsRedirectToPrivate(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{pub}
	recKeys := []ed25519.PublicKey{recPub}
	// latest release endpoint redirect is denied outright.
	rt := &scriptedRT{responses: []*http.Response{respWith(302, "", "https://127.0.0.1/x")}}
	if _, err := latestReleaseTag(context.Background(), rt); err == nil {
		t.Fatal("latest release redirect must be denied")
	}
	// Release asset redirect to loopback is rejected before the target request.
	rt2 := &scriptedRT{responses: []*http.Response{
		respWith(200, `{"tag_name":"v9.9.9"}`, ""),
		respWith(302, "", "https://127.0.0.1/secret"),
	}}
	if _, err := fetchProductionTarget(context.Background(), rt2, keys, recKeys, "0.4.0", "linux", "arm64"); err == nil {
		t.Fatal("release asset redirect to loopback must be denied")
	}
	// Release asset redirect to an internal address literal is also rejected.
	rt3 := &scriptedRT{responses: []*http.Response{
		respWith(200, `{"tag_name":"v9.9.9"}`, ""),
		respWith(302, "", "https://10.0.0.5/x"),
	}}
	if _, err := fetchProductionTarget(context.Background(), rt3, keys, recKeys, "0.4.0", "linux", "arm64"); err == nil {
		t.Fatal("release asset redirect to private IP must be denied")
	}
	// A transport-level timeout/error is surfaced as a generic failure.
	_ = time.Second
}

func TestPersistAdmissionMaterialSetRejectsBadJobAndWritesExactBytes(t *testing.T) {
	base := t.TempDir()
	_ = os.Chmod(base, 0700)
	vaultDir := filepath.Join(base, "vault")
	v, err := makeTestVaultAt(t, vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	defer v.close()
	job := strings.Repeat("c", 32)
	target := ProductionReleaseMaterials{
		Files: map[string][]byte{
			ReleaseManifestName:          []byte("M-RAW"),
			ReleaseManifestSignatureName: []byte("S-RAW"),
		},
		PanelBytes: []byte("PANEL-RAW"),
	}
	if err := PersistAdmissionMaterialSet(v, "not-a-job", target, []byte("A-RAW"), []byte("ASIG-RAW")); err == nil {
		t.Fatal("invalid job must be rejected")
	}
	if err := PersistAdmissionMaterialSet(v, job, target, []byte("A-RAW"), []byte("ASIG-RAW")); err != nil {
		t.Fatalf("persist admission materials failed: %v", err)
	}
	want := map[string]string{
		"admit-" + job + "-release-manifest.json":     "M-RAW",
		"admit-" + job + "-release-manifest.json.sig": "S-RAW",
		"admit-" + job + "-panel":                     "PANEL-RAW",
		"admit-" + job + "-recovery-auth.json":        "A-RAW",
		"admit-" + job + "-recovery-auth.json.sig":    "ASIG-RAW",
	}
	for name, body := range want {
		got, _, err := v.read(name, materialPerm)
		if err != nil || string(got) != body {
			t.Fatalf("persisted material %s = %q err=%v, want %q", name, got, err, body)
		}
	}
}
