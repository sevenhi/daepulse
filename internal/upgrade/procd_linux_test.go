//go:build linux

package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestPackagingExactFourWhitelistAndInitScript verifies packaging/ has NO 5th
// wrapper script and init boot/service args conform to parseMode (exactly one
// --mode=... arg) and inline worker deletes via name+instance.
func TestPackagingExactFourWhitelistAndInitScript(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	entries, err := os.ReadDir(filepath.Join(repoRoot, "packaging", "openwrt"))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	if len(names) != 1 || names[0] != "daepulse-upgrader.init" {
		t.Fatalf("packaging/openwrt must contain ONLY daepulse-upgrader.init, got %v", names)
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "packaging", "openwrt", "daepulse-upgrader-wrapper")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("deleted 5th wrapper daepulse-upgrader-wrapper must not exist")
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "packaging", "openwrt", "daepulse-upgrader.init"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	// boot uses only --mode=boot-recover (single arg) wrapped in bounded timeout.
	if !strings.Contains(s, `--mode=boot-recover`) {
		t.Fatal("init boot() must invoke --mode=boot-recover")
	}
	if !strings.Contains(s, "timeout -k 5 75") {
		t.Fatal("init boot() must wrap foreground boot-recover with bounded timeout -k 5 75")
	}
	if !strings.Contains(s, `SERVICE_NAME="daepulse-upgrader"`) || !strings.Contains(s, `[ "$SERVICE_NAME" = "daepulse-upgrader" ]`) {
		t.Fatal("init must fix and validate SERVICE_NAME == daepulse-upgrader")
	}
	if strings.Contains(s, "--timeout=60s") || strings.Contains(s, "--dir=") || strings.Contains(s, "--job=") || strings.Contains(s, "upgrader-wrapper") {
		t.Fatal("init must not pass extra args rejected by parseMode or reference wrapper")
	}
	// Inline body matches WorkerInstanceScript verbatim and carries name+instance.
	body := strings.Split(s, "procd_set_param command /bin/sh -c '")[1]
	body = strings.Split(body, "' sh \"$UPGRADER_BIN\" \"$INSTANCE_NAME\" \"$SERVICE_NAME\"")[0]
	if body != WorkerInstanceScript {
		t.Fatal("init inline worker script must equal WorkerInstanceScript verbatim")
	}
	if !strings.Contains(body, `\"name\":\"$3\"`) || !strings.Contains(body, `\"instance\":\"$2\"`) {
		t.Fatal("worker delete payload must contain both name and instance")
	}
	if !strings.Contains(s, "procd_set_param respawn 300 5 3") {
		t.Fatal("respawn 300 5 3 parameter missing")
	}
}

func TestInstanceDeletePayloadAndStructuredProcdJSON(t *testing.T) {
	if _, err := InstanceDeletePayload("daepulse-upgrader", ""); err == nil {
		t.Fatal("empty instance must be rejected (service-wide delete forbidden)")
	}
	if _, err := InstanceDeletePayload("daepulse-upgrader", "inst\"x"); err == nil {
		t.Fatal("malicious instance string must be rejected")
	}
	p, err := InstanceDeletePayload("daepulse-upgrader", "upgrader-aaaaaaaaaaaa-bbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if json.Unmarshal([]byte(p), &m) != nil || m["name"] != "daepulse-upgrader" || m["instance"] != "upgrader-aaaaaaaaaaaa-bbbbbbbbbbbb" || len(m) != 2 {
		t.Fatalf("delete payload mismatch: %s", p)
	}

	// Structured ubus JSON parsing: sibling service running must NOT be confused
	// with target service, and instance lookup must be exact.
	ubusJSON := `{"other-svc":{"instances":{"i1":{"running":true}}},"daepulse":{"instances":{"a":{"running":false},"b":{"running":true}}}}`
	calls := [][]string{}
	ps := NewProcdService("daepulse", "/etc/init.d/daepulse")
	ps.Runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		if len(args) >= 2 && args[1] == "delete" {
			return []byte("{}"), nil
		}
		return []byte(ubusJSON), nil
	}
	running, err := ps.ServiceRunning(context.Background())
	if err != nil || !running {
		t.Fatalf("expected running=true, got %v %v", running, err)
	}
	ra, err := ps.InstanceRunning(context.Background(), "a")
	if err != nil || ra {
		t.Fatalf("instance a must be stopped, got %v", ra)
	}
	rb, err := ps.InstanceRunning(context.Background(), "b")
	if err != nil || !rb {
		t.Fatalf("instance b must be running, got %v", rb)
	}
	if err := ps.DeleteInstance(context.Background(), "b", 2); err != nil {
		t.Fatal(err)
	}
	last := calls[len(calls)-1]
	if last[0] != "ubus" || last[1] != "call" || last[2] != "service" || last[3] != "delete" || !strings.Contains(last[4], `"instance":"b"`) {
		t.Fatalf("unexpected ubus delete invocation: %v", last)
	}
}

// TestConcurrentTwoInstanceOldExitDoesNotDeleteNew executes the REAL inline
// worker script via /bin/sh -c with fake upgrader and fake ubus binaries on PATH.
// New instance is already running in fake ubus registry; when the old instance
// exits cleanly it must call ubus delete with its exact name+instance and the
// fake registry's new instance MUST remain untouched.
func TestConcurrentTwoInstanceOldExitDoesNotDeleteNew(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	regDir := filepath.Join(tmp, "registry")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(regDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Fake ubus: handles `service delete <json>` by removing registry/<instance>.
	fakeUbus := `#!/bin/sh
if [ "$1" = "call" ] && [ "$2" = "service" ] && [ "$3" = "delete" ]; then
  p="$4"
  inst=$(printf '%s' "$p" | sed -n 's/.*"instance":"\([^"]*\)".*/\1/p')
  if [ -z "$inst" ]; then
    # Any call WITHOUT instance is a dangerous service-wide delete: record it!
    echo "SERVICE_WIDE:$p" >> "$REG_DIR/wide.log"
    for f in "$REG_DIR"/*.alive; do rm -f "$f"; done
    exit 0
  fi
  echo "TARGETED:$inst" >> "$REG_DIR/calls.log"
  rm -f "$REG_DIR/$inst.alive"
  exit 0
fi
exit 1
`
	fakeUpgrader := `#!/bin/sh
# args must be exactly ["--mode=run"]
if [ "$#" -ne 1 ] || [ "$1" != "--mode=run" ]; then
  echo "bad upgrader args: $*" >&2
  exit 64
fi
sleep 0.2
exit 0
`
	for name, body := range map[string]string{"ubus": fakeUbus, "upgrader": fakeUpgrader} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte(body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Register both old and new instances alive.
	svc := "daepulse-upgrader"
	oldInst := "upgrader-aaaaaaaaaaaa-bbbbbbbbbbbb"
	newInst := "upgrader-cccccccccccc-dddddddddddd"
	_ = os.WriteFile(filepath.Join(regDir, oldInst+".alive"), []byte("1"), 0644)
	_ = os.WriteFile(filepath.Join(regDir, newInst+".alive"), []byte("1"), 0644)

	// Run old worker via WorkerInstanceCommand; override PATH via env on cmd.
	argv, err := WorkerInstanceCommand(filepath.Join(binDir, "upgrader"), oldInst, svc)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"), "REG_DIR="+regDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("old worker exited non-zero: %v %s", err, out)
	}
	// Old instance deleted; new instance STILL alive; zero service-wide deletes.
	if _, err := os.Stat(filepath.Join(regDir, oldInst+".alive")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old instance must delete itself")
	}
	if _, err := os.Stat(filepath.Join(regDir, newInst+".alive")); err != nil {
		t.Fatal("new concurrent instance was wrongly deleted by old instance exit")
	}
	if _, err := os.Stat(filepath.Join(regDir, "wide.log")); err == nil {
		t.Fatal("a service-wide delete without instance occurred")
	}

	// Also test non-zero worker exit propagates rc and does NOT delete instance.
	atomic.AddInt32(new(int32), 1) // keep sync/atomic import used if needed
	argvFail, _ := WorkerInstanceCommand(filepath.Join(binDir, "fail-upgrader"), newInst, svc)
	_ = os.WriteFile(filepath.Join(binDir, "fail-upgrader"), []byte("#!/bin/sh\n[ \"$1\" = \"--mode=run\" ] && exit 42\nexit 64\n"), 0755)
	_ = argvFail
	cmd2 := exec.Command("/bin/sh", "-c", WorkerInstanceScript, "sh", filepath.Join(binDir, "fail-upgrader"), newInst, svc)
	cmd2.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"), "REG_DIR="+regDir)
	err2 := cmd2.Run()
	if exitCode(err2) != 42 {
		t.Fatalf("non-zero worker rc must propagate 42 for procd respawn, got %v", err2)
	}
	if _, err := os.Stat(filepath.Join(regDir, newInst+".alive")); err != nil {
		t.Fatal("non-zero exit must not delete instance (respawn 300 5 3 applies)")
	}
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// TestProcdBoundedContextNoUnboundedHang verifies runner gets a context with
// deadline even when caller passes context.Background().
func TestProcdBoundedContextNoUnboundedHang(t *testing.T) {
	ps := NewProcdService("daepulse", "/etc/init.d/daepulse")
	sawDeadline := false
	ps.Runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		_, sawDeadline = ctx.Deadline()
		return []byte(`{"daepulse":{"instances":{}}}`), nil
	}
	_, _ = ps.ServiceRunning(context.Background())
	if !sawDeadline {
		t.Fatal("ServiceRunning must pass a bounded deadline context to runner")
	}
	// Start with unreachable fake init script fails fast (bounded, no panic/hang).
	ps2 := NewProcdService("daepulse", "/etc/init.d/nonexistent-daepulse")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	ps2.Runner = func(c context.Context, name string, args ...string) ([]byte, error) {
		<-c.Done() // simulate hanging init until ctx expires
		return nil, c.Err()
	}
	if err := ps2.Stop(ctx, 300*time.Millisecond); err == nil {
		t.Fatal("hanging Stop must return error when bounded context expires")
	}
}

func TestProcdNullResponseAndInitServiceNameGuard(t *testing.T) {
	ps := NewProcdService("daepulse-upgrader", "/etc/init.d/daepulse-upgrader")
	for _, bad := range []string{"null", " null\n", "", "   ", `{"daepulse-upgrader":null}`, `{"daepulse-upgrader":{"instances":null}}`, `{"daepulse-upgrader":{"instances": null }}`} {
		badResp := bad
		ps.Runner = func(ctx context.Context, name string, args ...string) ([]byte, error) { return []byte(badResp), nil }
		if running, err := ps.ServiceRunning(context.Background()); err == nil || running {
			t.Fatalf("ubus null/empty response %q must return unknown/error, never running=false success (got %v %v)", bad, running, err)
		}
	}
	// Service absent from object map is legitimately 0 instances (stopped).
	ps.Runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte(`{"other":{}}`), nil
	}
	if running, err := ps.ServiceRunning(context.Background()); err != nil || running {
		t.Fatalf("omitted service key should report not running, got %v %v", running, err)
	}

	// Execute real init script logic in sh with rc.common stub to verify service name guard and timeout wrapper.
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	_ = os.MkdirAll(binDir, 0755)
	initSrc, err := os.ReadFile(filepath.Join("..", "..", "packaging", "openwrt", "daepulse-upgrader.init"))
	if err != nil {
		t.Fatal(err)
	}
	// Strip shebang `/bin/sh /etc/rc.common` for direct /bin/sh harness sourcing.
	body := strings.Join(strings.Split(string(initSrc), "\n")[1:], "\n")
	logFile := filepath.Join(tmp, "timeout-calls.log")
	_ = os.WriteFile(filepath.Join(binDir, "timeout"), []byte("#!/bin/sh\necho \"$@\" >> "+logFile+"\nexit 0\n"), 0755)
	_ = os.WriteFile(filepath.Join(binDir, "logger"), []byte("#!/bin/sh\nexit 0\n"), 0755)
	_ = os.WriteFile(filepath.Join(binDir, "procd_open_instance"), []byte("#!/bin/sh\nexit 0\n"), 0755)
	upgPath := filepath.Join(tmp, "upg")
	rcPath := filepath.Join(tmp, "rc")
	harness := "cat > " + rcPath + "; . " + rcPath +
		"; validate_service_name || exit 91; SERVICE_NAME='evil'; if validate_service_name; then exit 92; fi" +
		"; SERVICE_NAME='daepulse-upgrader'; validate_service_name || exit 93" +
		"; export PATH='" + binDir + ":" + os.Getenv("PATH") + "'; UPGRADER_BIN=" + upgPath + "; touch \"$UPGRADER_BIN\"; chmod 755 \"$UPGRADER_BIN\"; boot || exit 94"
	cmd := exec.Command("/bin/sh", "-c", harness)
	cmd.Stdin = strings.NewReader(body)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("init guard/timeout harness failed: %v %s", err, out)
	}
	calls, _ := os.ReadFile(logFile)
	if !strings.Contains(string(calls), "-k 5 75 "+filepath.Join(tmp, "upg")+" --mode=boot-recover") {
		t.Fatalf("expected timeout -k 5 75 wrapper invocation, got %s", calls)
	}

	// Exit code propagation: fallback watchdog branch (PATH without timeout) and
	// timeout branch must BOTH propagate child exit code 7 (not kill/wait status).
	nbDir := filepath.Join(tmp, "no-timeout-bin")
	if err := os.MkdirAll(nbDir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"logger": "#!/bin/sh\nexit 0\n",
		// Immediate sleep stub keeps the watchdog subshell from lingering after kill.
		"sleep": "#!/bin/sh\nexit 0\n",
		"child": "#!/bin/sh\nexit 7\n",
	} {
		if err := os.WriteFile(filepath.Join(nbDir, name), []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Case A: no `timeout` in PATH -> watchdog fallback runs child (exit 7).
	hA := ". " + rcPath + "; PATH='" + nbDir + "'; UPGRADER_BIN='" + filepath.Join(nbDir, "child") + "'; boot"
	cA := exec.Command("/bin/sh", "-c", hA)
	cA.Stdin = strings.NewReader(body)
	outA, errA := cA.CombinedOutput()
	eeA, okA := errA.(*exec.ExitError)
	if !okA || eeA.ExitCode() != 7 {
		t.Fatalf("fallback watchdog boot must exit 7, got err=%v out=%s", errA, outA)
	}

	// Case B: `timeout` present in PATH and exits 7 -> boot returns 7.
	tDir := filepath.Join(tmp, "with-timeout-bin")
	if err := os.MkdirAll(tDir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"logger":  "#!/bin/sh\nexit 0\n",
		"timeout": "#!/bin/sh\nexit 7\n",
	} {
		if err := os.WriteFile(filepath.Join(tDir, name), []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
	hB := ". " + rcPath + "; PATH='" + tDir + "'; UPGRADER_BIN='" + filepath.Join(nbDir, "child") + "'; boot"
	cB := exec.Command("/bin/sh", "-c", hB)
	cB.Stdin = strings.NewReader(body)
	outB, errB := cB.CombinedOutput()
	eeB, okB := errB.(*exec.ExitError)
	if !okB || eeB.ExitCode() != 7 {
		t.Fatalf("timeout branch boot must exit 7, got err=%v out=%s", errB, outB)
	}
}
