//go:build linux

package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// OpenWrt procd lifecycle primitives. Structured ubus JSON parsing is used so
// service-level and per-instance matching never confuse sibling instances or
// accidentally trigger a service-wide delete.

type commandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

const (
	defaultUbusTimeout = 5 * time.Second
	procdNameREPattern = `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`
)

var procdNameRE = regexp.MustCompile(procdNameREPattern)

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && stderr.Len() > 0 {
		return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, err
}

// ProcdService wraps procd ubus queries and OpenWrt /etc/init.d control for a
// fixed service name. It refuses shell metacharacters.
type ProcdService struct {
	Name       string // ubus service name, e.g. "daepulse"
	InitScript string // e.g. "/etc/init.d/daepulse"
	Runner     commandRunner
}

func NewProcdService(name, initScript string) *ProcdService {
	return &ProcdService{Name: name, InitScript: initScript, Runner: defaultRunner}
}

func validProcdToken(s string) bool { return procdNameRE.MatchString(s) }

func (p *ProcdService) validate() error {
	if !validProcdToken(p.Name) {
		return errors.New("invalid procd service name")
	}
	if !strings.HasPrefix(p.InitScript, "/etc/init.d/") || strings.Contains(p.InitScript, "..") || len(p.InitScript) > 128 {
		return errors.New("invalid procd init script path")
	}
	return nil
}

func (p *ProcdService) runner() commandRunner {
	if p.Runner != nil {
		return p.Runner
	}
	return defaultRunner
}

// boundedCtx guarantees every external ubus/init invocation has a finite
// deadline even when the caller passes context.Background() or nil.
func boundedCtx(ctx context.Context, maxWait time.Duration) (context.Context, context.CancelFunc) {
	if maxWait <= 0 || maxWait > defaultUbusTimeout {
		maxWait = defaultUbusTimeout
	}
	if ctx == nil {
		return context.WithTimeout(context.Background(), maxWait)
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= maxWait {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, maxWait)
}

type ubusInstance struct {
	Running bool `json:"running"`
}

type ubusServiceEntry struct {
	Instances map[string]ubusInstance `json:"instances"`
}

// parseServiceInstances decodes ubus service list JSON strictly and returns
// the instance map for the exact requested service name (never other services).
func parseServiceInstances(out []byte, serviceName string) (map[string]ubusInstance, error) {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("ubus service list returned null/empty (unknown state, not stopped)")
	}
	var table map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(out))
	if err := dec.Decode(&table); err != nil {
		return nil, fmt.Errorf("ubus service list JSON decode: %w", err)
	}
	if table == nil {
		return nil, errors.New("ubus service list top-level null")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("ubus service list trailing data")
	}
	raw, ok := table[serviceName]
	if !ok {
		// ubus omitted the service from its list: service absent -> 0 instances.
		return map[string]ubusInstance{}, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || raw == nil {
		return nil, errors.New("ubus service entry is null (unknown state, refusing stopped assumption)")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, errors.New("ubus service entry malformed or non-object")
	}
	instRaw, hasInstances := fields["instances"]
	if hasInstances && bytes.Equal(bytes.TrimSpace(instRaw), []byte("null")) {
		return nil, errors.New("ubus service instances is explicit null (unknown state, refusing stopped assumption)")
	}
	var entry ubusServiceEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, err
	}
	if entry.Instances == nil {
		// Only omitted "instances" key (not explicit null) maps to 0 instances.
		return map[string]ubusInstance{}, nil
	}
	return entry.Instances, nil
}

func (p *ProcdService) listInstances(ctx context.Context) (map[string]ubusInstance, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	bctx, cancel := boundedCtx(ctx, defaultUbusTimeout)
	defer cancel()
	req, _ := json.Marshal(map[string]string{"name": p.Name})
	out, err := p.runner()(bctx, "ubus", "call", "service", "list", string(req))
	if err != nil {
		return nil, err
	}
	return parseServiceInstances(out, p.Name)
}

// ServiceRunning reports whether ANY instance of the exact service is running.
func (p *ProcdService) ServiceRunning(ctx context.Context) (bool, error) {
	insts, err := p.listInstances(ctx)
	if err != nil {
		return false, err
	}
	for _, in := range insts {
		if in.Running {
			return true, nil
		}
	}
	return false, nil
}

// InstanceRunning reports whether the exact named instance is running.
func (p *ProcdService) InstanceRunning(ctx context.Context, instance string) (bool, error) {
	if !validProcdToken(instance) {
		return false, errors.New("invalid procd instance name")
	}
	insts, err := p.listInstances(ctx)
	if err != nil {
		return false, err
	}
	in, ok := insts[instance]
	return ok && in.Running, nil
}

// InstanceDeletePayload builds the exact ubus service delete argument carrying
// BOTH "name" and "instance". Instance is mandatory so a service-wide delete
// (which would terminate concurrent sibling instances) is impossible.
func InstanceDeletePayload(serviceName, instance string) (string, error) {
	if !validProcdToken(serviceName) || !validProcdToken(instance) {
		return "", errors.New("service name and instance are required for targeted procd delete")
	}
	b, err := json.Marshal(struct {
		Name     string `json:"name"`
		Instance string `json:"instance"`
	}{Name: serviceName, Instance: instance})
	return string(b), err
}

// DeleteInstance calls `ubus call service delete '{"name":...,"instance":...}'`
// for ONLY the given instance, with bounded retries and backoff.
func (p *ProcdService) DeleteInstance(ctx context.Context, instance string, attempts int) error {
	if err := p.validate(); err != nil {
		return err
	}
	payload, err := InstanceDeletePayload(p.Name, instance)
	if err != nil {
		return err
	}
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 5 {
		attempts = 5
	}
	for i := 1; i <= attempts; i++ {
		bctx, cancel := boundedCtx(ctx, defaultUbusTimeout)
		_, rerr := p.runner()(bctx, "ubus", "call", "service", "delete", payload)
		cancel()
		if rerr == nil {
			return nil
		}
		if i < attempts {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1 * time.Second):
			}
		}
	}
	return errors.New("ubus targeted instance delete failed after bounded retries")
}

// WorkerInstanceScript is the inline POSIX sh self-cleaning worker body run by
// procd via `sh -c` with positional args (NO separate wrapper script file on
// disk — signed whitelist X has exactly 4 deliverables).
// Positional args: $1=upgrader binary, $2=instance name, $3=ubus service name.
// It runs the upgrader with EXACTLY one arg `--mode=run` (parseMode contract),
// syncs terminal state, and on exit 0 deletes ONLY this instance via ubus
// name+instance with 3 retries 1s apart (exit 70 on delete failure). Non-zero
// exits propagate rc so procd `respawn 300 5 3` governs retries.
const WorkerInstanceScript = `if [ -n "$4" ] && [ -n "$5" ]; then
	"$1" --mode=run --job "$4" --nonce "$5"
else
	"$1" --mode=run
fi
rc=$?
sync
if [ "$rc" -eq 0 ]; then
	payload="{\"name\":\"$3\",\"instance\":\"$2\"}"
	attempt=1
	while [ "$attempt" -le 3 ]; do
		if ubus call service delete "$payload" >/dev/null 2>&1; then
			exit 0
		fi
		attempt=$((attempt + 1))
		[ "$attempt" -le 3 ] && sleep 1
	done
	exit 70
fi
exit "$rc"`

// WorkerInstanceCommand returns the procd command argv for instance self-run:
// ["/bin/sh", "-c", WorkerInstanceScript, "sh", upgraderBin, instance, service].
func WorkerInstanceCommand(upgraderBin, instance, service string) ([]string, error) {
	if !strings.HasPrefix(upgraderBin, "/") || strings.Contains(upgraderBin, "..") {
		return nil, errors.New("invalid upgrader binary path")
	}
	if !validProcdToken(instance) || !validProcdToken(service) {
		return nil, errors.New("invalid instance or service name")
	}
	return []string{"/bin/sh", "-c", WorkerInstanceScript, "sh", upgraderBin, instance, service}, nil
}

// BootRecoverArgs returns the single-argument argv accepted by parseMode.
func BootRecoverArgs() []string { return []string{"--mode=boot-recover"} }

// WaitStopped polls until the service is not running or timeout expires.
func (p *ProcdService) WaitStopped(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		running, err := p.ServiceRunning(ctx)
		if err != nil {
			return err
		}
		if !running {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for procd service to stop")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Stop executes `/etc/init.d/<svc> stop` with bounded timeout and waits for stop.
func (p *ProcdService) Stop(ctx context.Context, timeout time.Duration) error {
	if err := p.validate(); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(nonNilCtx(ctx), timeout)
	defer cancel()
	actx, acancel := boundedCtx(cctx, defaultUbusTimeout)
	_, err := p.runner()(actx, p.InitScript, "stop")
	acancel()
	if err != nil {
		return err
	}
	return p.WaitStopped(cctx, timeout)
}

// Start executes `/etc/init.d/<svc> start` with bounded timeout and waits.
func (p *ProcdService) Start(ctx context.Context, timeout time.Duration) error {
	if err := p.validate(); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(nonNilCtx(ctx), timeout)
	defer cancel()
	actx, acancel := boundedCtx(cctx, defaultUbusTimeout)
	_, err := p.runner()(actx, p.InitScript, "start")
	acancel()
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		running, rerr := p.ServiceRunning(cctx)
		if rerr != nil {
			return rerr
		}
		if running {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for procd service to run")
		}
		select {
		case <-cctx.Done():
			return cctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func nonNilCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// InitStatus executes `/etc/init.d/<svc> status` via procd init script with bound.
func (p *ProcdService) InitStatus(ctx context.Context) (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	bctx, cancel := boundedCtx(ctx, defaultUbusTimeout)
	defer cancel()
	out, err := p.runner()(bctx, p.InitScript, "status")
	return string(out), err
}
