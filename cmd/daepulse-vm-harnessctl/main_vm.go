//go:build daepulse_vm_harness && linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	upgrade "github.com/sevenhi/daepulse/internal/upgrade"
	"github.com/sevenhi/daepulse/internal/vmharness"
)

func main() {
	isHostPack := len(os.Args) > 1 && os.Args[1] == "pack"
	if !isHostPack {
		if err := upgrade.VerifyHarnessSentinel(); err != nil {
			fmt.Fprintln(os.Stderr, "harness sentinel check failed:", err)
			os.Exit(2)
		}
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "harnessctl:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: harnessctl <init|admit|rollback|state|inject-bootuntil|start-dae|stop-dae>")
	}
	sub := args[0]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	dir := fs.String("dir", vmharness.DefaultBaseDir+"/vault", "vault dir")
	base := fs.String("base", vmharness.DefaultBaseDir, "base dir")
	keyFile := fs.String("key-file", "", "private signing key path (0600 root)")
	sha := fs.String("sha", "", "target sha")
	job := fs.String("job", "", "job id")
	bootUntilSec := fs.Int64("boot-until-sec", 0, "override BootUntil offset from mono now in seconds (0 = 0.001s past)")
	extraJSON := fs.String("extra", "", "extra JSON payload")
	fs.Parse(args[1:])

	switch sub {
	case "pack":
		return doPack(*base, *keyFile)
	case "init":
		return doInit(*base, *dir, *keyFile)
	case "ack-test":
		// Test real acknowledge() handshake against current vault phase.
		// -extra {"job":"...","nonce":"...","uuid":"...","pid":123}
		var spec struct {
			Job, Nonce, UUID string
			PID              int
		}
		_ = json.Unmarshal([]byte(*extraJSON), &spec)
		m, err := openM(*dir)
		if err != nil {
			return err
		}
		defer m.Close()
		pid := spec.PID
		if pid == 0 {
			pid = os.Getpid()
		}
		p, _ := upgrade.VMProcProcess(pid)
		a := upgrade.VMAck{Job: spec.Job, Nonce: spec.Nonce, Worker: upgrade.VMExecutor{Proc: p, UUID: spec.UUID}}
		err = m.Acknowledge(a)
		fmt.Printf(`{"ack_err":%q}`+"\n", errString(err))
		return nil
	case "statfs":
		fd, err := syscall.Open(*dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer syscall.Close(fd)
		free, total, dev, err := upgrade.VMStatfs(fd)
		if err != nil {
			return err
		}
		var fst syscall.Stat_t
		_ = syscall.Fstat(fd, &fst)
		fmt.Printf(`{"free":%d,"total":%d,"st_dev":%d,"dir_dev":%d}`+"\n", free, total, dev, fst.Dev)
		return nil
	case "lock-info":
		st, err := os.Lstat(filepath.Join(*dir, "upgrade.lock"))
		if err != nil {
			return err
		}
		var nlink uint64
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			nlink = uint64(sys.Nlink)
		}
		m, merr := openM(*dir)
		busy := false
		if merr == nil {
			busy = m.LockBusy()
			m.Close()
		}
		fmt.Printf(`{"is_symlink":%v,"nlink":%d,"mode":"%s","busy":%v}`+"\n", st.Mode()&os.ModeSymlink != 0, nlink, st.Mode().Perm(), busy)
		return nil
	case "seal-info":
		// Read whether negative seal marker failed-<nonce> exists on disk.
		sst, _ := os.ReadFile(filepath.Join(*dir, "upgrade-state.json"))
		_ = sst
		m, err := openM(*dir)
		if err != nil {
			return err
		}
		defer m.Close()
		s, err := m.State()
		if err != nil {
			return err
		}
		_, serr := os.Stat(filepath.Join(*dir, "failed-"+s.Nonce))
		fmt.Printf(`{"nonce":"%s","phase":"%s","sealed":%v}`+"\n", s.Nonce, s.Phase, serr == nil)
		return nil
	case "route":
		// Lock-free access() probe (m.access uses v.load without flock).
		m, err := openM(*dir)
		if err != nil {
			return err
		}
		defer m.Close()
		opt := struct {
			Method string `json:"method"`
			SHA    string `json:"sha"`
			Path   string `json:"path"`
			Local  bool   `json:"local"`
			Auth   bool   `json:"auth"`
		}{Method: "GET", Path: "/api/health", Local: true}
		if *extraJSON != "" {
			_ = json.Unmarshal([]byte(*extraJSON), &opt)
		}
		code := m.Access(opt.Method, opt.SHA, opt.Path, opt.Local, opt.Auth)
		fmt.Printf(`{"access":%d}`+"\n", code)
		return nil
	case "startup-tick":
		m, err := openM(*dir)
		if err != nil {
			return err
		}
		defer m.Close()
		bm, err := vmharness.LoadBundleMeta(*dir)
		if err != nil {
			return err
		}
		var pr upgrade.VMProof
		if *sha != "" {
			for _, x := range []upgrade.VMProof{bm.OldProof, bm.NextProof} {
				if x.SHA == *sha {
					pr = x
				}
			}
		}
		if pr.SHA == "" {
			pr = bm.OldProof
		}
		dl := upgrade.VMMonoNow().Add(time.Duration(*bootUntilSec+30) * time.Second)
		if *bootUntilSec == 0 {
			dl = upgrade.VMMonoNow().Add(20 * time.Second)
		}
		err = m.Startup(pr, dl)
		fmt.Printf("{\"startup_err\":%q}\n", errString(err))
		if err != nil {
			return fmt.Errorf("%v", err)
		}
		return nil
	case "hold-lock":
		// Fault injection helper: hold exclusive flock on upgrade.lock for -boot-until-sec seconds
		// (simulates wedged writer holding lock past job deadline so watchdog writes failed-<nonce> veto).
		sec := int(*bootUntilSec)
		if sec <= 0 {
			sec = 20
		}
		f, err := os.OpenFile(filepath.Join(*dir, "upgrade.lock"), os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
			return err
		}
		fmt.Printf("holding lock pid=%d sec=%d\n", os.Getpid(), sec)
		time.Sleep(time.Duration(sec) * time.Second)
		return nil
	case "gate-enter":
		// Calls real machine m.enter() (gate barrier + LOCK_SH lease) for -boot-until-sec seconds.
		sec := int(*bootUntilSec)
		if sec <= 0 {
			sec = 5
		}
		m, err := openM(*dir)
		if err != nil {
			return err
		}
		defer m.Close()
		rel, err := m.Enter()
		if err != nil {
			fmt.Printf("{\"enter_err\":%q}\n", errString(err))
			return err
		}
		fmt.Printf("entered gate pid=%d\n", os.Getpid())
		time.Sleep(time.Duration(sec) * time.Second)
		rel()
		fmt.Println("released gate")
		return nil
	case "admit", "rollback":
		act := "upgrade"
		if sub == "rollback" {
			act = "rollback"
		}
		return doAdmit(*dir, act, *sha, *job, *extraJSON)
	case "fd-stress":
		// Concurrent EnsureParentChain stress + /proc/self/fd stability check.
		// Explicit two-class accounting (never negative arithmetic):
		// - safe paths (/etc, /usr, ...): nil expected; non-nil => unexpected_errs++
		// - reject paths (nonexistent tail or extra -extra reject_dirs with unsafe
		//   uid/mode such as 0777 / chown non-root): non-nil expected; nil or wrong
		//   rejection => unexpected_errs++ (expected_reject counts actual rejections).
		workers := int(*bootUntilSec)
		if workers <= 0 {
			workers = 16
		}
		var extraSpec struct {
			Rounds     int      `json:"rounds"`
			RejectDirs []string `json:"reject_dirs"`
		}
		_ = json.Unmarshal([]byte(*extraJSON), &extraSpec)
		rounds := 200
		if extraSpec.Rounds > 0 {
			rounds = extraSpec.Rounds
		}
		rejectDirs := []string{"/etc/nonexistent-subdir", "/usr/nonexistent-subdir"}
		rejectDirs = append(rejectDirs, extraSpec.RejectDirs...)
		safeDirs := []string{"/etc", "/usr", "/bin", "/lib"}
		countFDs := func() int {
			ents, _ := os.ReadDir("/proc/self/fd")
			return len(ents)
		}
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
		before := countFDs()
		var mu sync.Mutex
		expectedReject, unexpectedErrs, totalCalls := 0, 0, 0
		firstUnexpected := ""
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				lExpRej, lUnexp, lCalls := 0, 0, 0
				var lFirst string
				for r := 0; r < rounds; r++ {
					sp := safeDirs[(id+r)%len(safeDirs)]
					lCalls++
					if err := upgrade.EnsureParentChain(sp); err != nil {
						lUnexp++
						if lFirst == "" {
							lFirst = "safe path " + sp + " rejected: " + err.Error()
						}
					}
					rp := rejectDirs[(id+r)%len(rejectDirs)]
					lCalls++
					if err := upgrade.EnsureParentChain(rp); err != nil {
						lExpRej++
					} else {
						lUnexp++
						if lFirst == "" {
							lFirst = "unsafe/missing path NOT rejected: " + rp
						}
					}
				}
				mu.Lock()
				expectedReject += lExpRej
				unexpectedErrs += lUnexp
				totalCalls += lCalls
				if firstUnexpected == "" {
					firstUnexpected = lFirst
				}
				mu.Unlock()
			}(w)
		}
		wg.Wait()
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
		after := countFDs()
		fmt.Printf("{\"workers\":%d,\"rounds_per_worker\":%d,\"total_calls\":%d,\"fd_before\":%d,\"fd_after\":%d,\"expected_reject\":%d,\"unexpected_errs\":%d,\"first_unexpected\":%q}\n",
			workers, rounds, totalCalls, before, after, expectedReject, unexpectedErrs, firstUnexpected)
		return nil
	case "http-src":
		// Send a real HTTP request with explicit source IP binding (LocalAddr).
		// Used to verify local=IP.IsLoopback() for non-loopback RemoteAddr inside
		// a -nic none isolated VM (e.g. src_ip=10.99.0.2 -> dst 10.99.0.1).
		var spec struct {
			URL    string `json:"url"`
			SrcIP  string `json:"src_ip"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(*extraJSON), &spec)
		if spec.Method == "" {
			spec.Method = "GET"
		}
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		if spec.SrcIP != "" {
			dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(spec.SrcIP)}
		}
		tr := &http.Transport{DialContext: dialer.DialContext, Proxy: nil}
		cl := &http.Client{Timeout: 15 * time.Second, Transport: tr}
		req, _ := http.NewRequest(spec.Method, spec.URL, nil)
		resp, err := cl.Do(req)
		if err != nil {
			fmt.Printf(`{"http_err":%q}`+"\n", err.Error())
			return err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		fmt.Printf("{\"status\":%d,\"remote_ip\":%q,\"src_ip\":%q,\"body\":%q}\n", resp.StatusCode, spec.URL, spec.SrcIP, string(b))
		return nil
	case "deadline-info":
		m, err := openM(*dir)
		if err != nil {
			return err
		}
		defer m.Close()
		_, until, derr := m.BootDeadlineInfo()
		s, serr := m.State()
		bid := ""
		if bf, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
			bid = strings.TrimSpace(string(bf))
		}
		mt, merr := upgrade.VMMonoNowStrict()
		fmt.Printf("{\"boot_id\":%q,\"deadline_boot_id\":%q,\"boot_until_ns\":%d,\"mono_now_ns\":%d,\"mono_clock_err\":%q,\"wall_now_unix\":%d,\"phase\":%q,\"deadline_err\":%q,\"state_err\":%q}\n",
			bid, m.BootDeadlineBootID(), until.UnixNano(), mt.UnixNano(), errString(merr), time.Now().Unix(), s.Phase, errString(derr), errString(serr))
		return nil
	case "state":
		m, err := openM(*dir)
		if err != nil {
			return err
		}
		defer m.Close()
		s, err := m.State()
		if err != nil {
			return err
		}
		liveSHA, liveID, _ := m.ReadLiveSHA()
		b, _ := json.Marshal(map[string]any{"state": s, "live_sha": liveSHA, "live_ino": liveID.Ino})
		fmt.Println(string(b))
		return nil
	case "inject-bootuntil":
		m, err := openM(*dir)
		if err != nil {
			return err
		}
		defer m.Close()
		t := upgrade.VMMonoNow().Add(time.Duration(*bootUntilSec) * time.Second)
		if *bootUntilSec == 0 {
			t = upgrade.VMMonoNow().Add(-time.Millisecond)
		}
		if err := m.InjectBootUntilForTest(t); err != nil {
			return err
		}
		fmt.Println("injected BootUntil", t.UnixNano())
		return nil
	case "panel-start":
		// Direct helper to launch panel ELF outside procd (for tests that
		// intentionally run untracked by procd, e.g. direct exec/cgroup).
		pid, err := vmharness.StartDetached(filepath.Join(*dir, "panel"), "--serve", "--dir="+*dir)
		if err != nil {
			return err
		}
		fmt.Printf("started pid=%d\n", pid)
		time.Sleep(500 * time.Millisecond)
		return nil
	}
	return fmt.Errorf("unknown subcommand %s", sub)
}

func pubKeys() ([]ed25519.PublicKey, error) { return vmharness.TestPublicKeys() }

func TestPubHexForBuild() string {
	if TestPubHexOverride != "" {
		return TestPubHexOverride
	}
	return vmharness.TestPubHexValue()
}

var TestPubHexOverride string

func openM(dir string) (*upgrade.VMMachine, error) {
	k, err := pubKeys()
	if err != nil {
		return nil, err
	}
	daeAddr := "127.0.0.1:9527"
	if bm, err := vmharness.LoadBundleMeta(dir); err == nil && bm.Config.DaeAddr != "" {
		daeAddr = bm.Config.DaeAddr
	}
	env := upgrade.NewVMRealEnv(dir, "127.0.0.1:8765", daeAddr, upgraderPath())
	return upgrade.ReopenVMMachine(dir, k, k, "arm64", env)
}

func upgraderPath() string {
	return "/usr/libexec/daepulse-upgrader"
}

func doPack(baseDir, keyFile string) error {
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		return err
	}
	priv, err := vmharness.LoadPrivateKey(keyFile)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubs, _ := pubKeys()
	if len(pubs) == 0 || !bytes.Equal(pubs[0], pub) {
		return fmt.Errorf("private key does not match injected public key")
	}
	commit := gitCommit()
	jsBody := []byte("console.log('vm-harness');\n")
	iconSVG := []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"></svg>`)
	manifestJSON := []byte(`{"name":"DaePulse","icons":[]}`)
	page := []byte(`<!doctype html><html><body><script src="/assets/app-vm.js"></script></body></html>`)
	webFiles := map[string][]byte{
		"/": page, "/assets/app-vm.js": jsBody, "/icon.svg": iconSVG, "/manifest.webmanifest": manifestJSON,
	}
	binOld, err := buildPanelELF(baseDir, "old", commit)
	if err != nil {
		return err
	}
	binNext, err := buildPanelELF(baseDir, "next", commit)
	if err != nil {
		return err
	}
	os.WriteFile(filepath.Join(baseDir, "old-panel.bin"), binOld, 0555)
	os.WriteFile(filepath.Join(baseDir, "next-panel.bin"), binNext, 0555)
	webMap := map[string]string{}
	for k, v := range webFiles {
		webMap[k] = digestHex(v)
	}
	oldP, err := upgrade.MakeVMProof(priv, "0.4.0", commit, binOld, webMap)
	if err != nil {
		return err
	}
	nextP, err := upgrade.MakeVMProof(priv, "0.5.0", commit, binNext, webMap)
	if err != nil {
		return err
	}

	return savePack(baseDir, commit, pub, oldP, nextP, webFiles)
}

func savePack(baseDir string, commit string, pub ed25519.PublicKey, oldP, nextP upgrade.VMProof, webFiles map[string][]byte) error {
	binOld, _ := os.ReadFile(filepath.Join(baseDir, "old-panel.bin"))
	binNew, _ := os.ReadFile(filepath.Join(baseDir, "next-panel.bin"))
	_ = binOld
	_ = binNew
	meta := vmharnessBuildMeta("0.4.0", "0.5.0", commit, hex.EncodeToString(pub), oldP, nextP, webFiles)
	return vmharness.SavePackMeta(baseDir, meta)
}

func doInit(base, dir, keyFile string) error {
	// Inside the VM: read prebuilt signed bundle.json + binaries from base dir
	// (copied into /overlay/daepulse-vm/pack) and install into real vault dir.
	bundleSrc := filepath.Join(base, "bundle.json")
	b, err := os.ReadFile(bundleSrc)
	if err != nil {
		return err
	}
	var meta vmharness.BundleMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return err
	}
	pub, err := vmharness.PublicKey(&meta.Config)
	if err != nil {
		return err
	}
	pubs, _ := pubKeys()
	if len(pubs) == 0 || !bytes.Equal(pubs[0], pub) {
		return fmt.Errorf("bundle pub key mismatch injected TestPubHex")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	os.Chmod(dir, 0700)
	upSrc := "/usr/libexec/daepulse-upgrader"
	if err := copyFile(upSrc, filepath.Join(dir, "upgrader"), 0555); err != nil {
		// fallback to self dir copy
		if err := copyFile("/bin/daepack-upgrader", filepath.Join(dir, "upgrader"), 0555); err != nil {
			return err
		}
	}
	copyFile(filepath.Join(base, "old-panel.bin"), filepath.Join(dir, "old-panel.bin"), 0555)
	copyFile(filepath.Join(base, "next-panel.bin"), filepath.Join(dir, "next-panel.bin"), 0555)
	// Place versioned names expected by PanelServer.binaryForProof.
	bo, _ := os.ReadFile(filepath.Join(dir, "old-panel.bin"))
	bn, _ := os.ReadFile(filepath.Join(dir, "next-panel.bin"))
	os.WriteFile(filepath.Join(dir, "bin-0.4.0"), bo, 0555)
	os.WriteFile(filepath.Join(dir, "bin-0.5.0"), bn, 0555)

	meta.Config.Dir = dir
	if meta.Config.DaeAddr == "" {
		meta.Config.DaeAddr = "127.0.0.1:9527"
	}
	if meta.Config.Addr == "" {
		meta.Config.Addr = "127.0.0.1:8765"
	}
	if err := vmharness.SaveBundleMeta(dir, meta); err != nil {
		return err
	}

	// Fresh vault: remove prior state only when dir has no stateName.
	m, err := upgrade.NewVMMachine(dir, pubs, pubs, "arm64", upgrade.NewVMRealEnv(dir, meta.Config.Addr, meta.Config.DaeAddr, filepath.Join(dir, "upgrader")))
	if err != nil {
		return err
	}
	if err := m.InstallInitialPanel(bo); err != nil {
		m.Close()
		return err
	}
	m.Close()
	fmt.Printf("init ok old_sha=%s next_sha=%s commit=%s\n", meta.OldProof.SHA, meta.NextProof.SHA, meta.Config.Commit)
	return nil
}

func vmharnessBuildMeta(ov, nv, commit, pubHex string, oldP, nextP upgrade.VMProof, web map[string][]byte) vmharness.BundleMeta {
	return vmharness.BundleMeta{
		OldVersion: ov, NextVersion: nv, OldProof: oldP, NextProof: nextP,
		OldBinFile: "old-panel.bin", NextBinFile: "next-panel.bin",
		Config:    vmharness.Config{Addr: "127.0.0.1:8765", DaeAddr: "127.0.0.1:9527", Version: ov, OldVersion: ov, Commit: commit, PubHex: pubHex, OldWeb: webMapFrom(web)},
		AssetsOld: web, AssetsNext: web,
	}
}
func webMapFrom(m map[string][]byte) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = digestHex(v)
	}
	return out
}

func buildPanelELF(dir, variant, commit string) ([]byte, error) {
	tmpDir := filepath.Join(dir, "build-"+variant)
	os.MkdirAll(tmpDir, 0700)
	altMain := filepath.Join(tmpDir, "main.go")
	src := `package main
import "github.com/sevenhi/daepulse/internal/vmharness"
var vmVariant = "` + variant + `"
func main() { _ = vmVariant; vmharness.RunPanelMain() }
`
	if err := os.WriteFile(altMain, []byte(src), 0600); err != nil {
		return nil, err
	}
	repoRoot := findRepoRoot()
	ov := filepath.Join(tmpDir, "overlay.json")
	ovJSON := fmt.Sprintf(`{"Replace":{%q:%q}}`, filepath.Join(repoRoot, "cmd", "daepulse", "main.go"), altMain)
	if err := os.WriteFile(ov, []byte(ovJSON), 0600); err != nil {
		return nil, err
	}
	out := filepath.Join(tmpDir, "daepulse")
	ldf := "-s -w -X github.com/sevenhi/daepulse/internal/vmharness.TestPubHex=" + TestPubHexForBuild()
	cmd := exec.Command("go", "build", "-tags", "daepulse_vm_harness", "-overlay="+ov, "-buildvcs=true", "-trimpath", "-ldflags="+ldf, "-o", out, "./cmd/daepulse")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=arm64", "GOTOOLCHAIN=local", "GOPROXY=off")
	outB, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("build panel: %v %s", err, outB)
	}
	f, err := os.OpenFile(out, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open after build: %w", err)
	}
	defer f.Close()
	fi, _ := f.Stat()
	buf := make([]byte, fi.Size())
	_, err = io.ReadFull(f, buf)
	return buf, err
}

func findRepoRoot() string {
	if r := os.Getenv("VM_HARNESS_SRC"); r != "" {
		return r
	}
	// Walk cwd up until go.mod found.
	cwd, _ := os.Getwd()
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(cwd, "go.mod")); err == nil {
			return cwd
		}
		cwd = filepath.Dir(cwd)
	}
	return "/overlay/src"
}

func gitCommit() string {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = findRepoRoot()
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func doAdmit(dir, action, sha, job, extra string) error {
	if job == "" {
		job = vmharness.RandHexID()
	}
	opt := struct {
		Token     string `json:"token"`
		Origin    string `json:"origin"`
		Auth      bool   `json:"auth"`
		BackupSHA string `json:"backup_sha"`
	}{Origin: upgrade.VMOriginAddr(), Auth: true}
	if extra != "" {
		_ = json.Unmarshal([]byte(extra), &opt)
	}
	if opt.Origin == "" {
		opt.Origin = upgrade.VMOriginAddr()
	}
	// Admission happens in the panel process (like real daepulse API) so its
	// gate and parent PID match the running panel instance.
	addr := "127.0.0.1:8765"
	payload, _ := json.Marshal(map[string]any{
		"token": opt.Token, "action": action, "target_sha": sha, "job_id": job,
		"backup_sha": opt.BackupSHA, "origin": opt.Origin, "auth": opt.Auth, "session": "vm-session",
	})
	client := &http.Client{Timeout: 110 * time.Second}
	resp, err := client.Post("http://"+addr+"/__admin/admit", "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	_ = mime.TypeByExtension(".json")
	fmt.Println(string(b))
	return nil
}

func digestHex(b []byte) string {
	s := sha256Sum(b)
	return fmt.Sprintf("%x", s)
}
func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	out.Close()
	os.Chmod(dst, mode)
	return err
}

var _ = syscall.Getpid

func errString(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}
