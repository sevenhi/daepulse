//go:build linux

package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// OpenWrt procd lifecycle primitives. These provide real procd supervision
// probing and stop/start primitives (never direct spawning of the panel binary).
// Execution admission remains gated by UpgradeExecutionEnabled=false on the
// callers; these primitives themselves perform no upgrade admission.

type commandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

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
// fixed service name (default daepulse). It refuses shell metacharacters.
type ProcdService struct {
	Name       string // ubus service name, e.g. "daepulse"
	InitScript string // e.g. "/etc/init.d/daepulse"
	Runner     commandRunner
}

func NewProcdService(name, initScript string) *ProcdService {
	return &ProcdService{Name: name, InitScript: initScript, Runner: defaultRunner}
}

func (p *ProcdService) validate() error {
	if p.Name == "" || strings.ContainsAny(p.Name, " \t\n\"'{}[]") || len(p.Name) > 64 {
		return errors.New("invalid procd service name")
	}
	if !strings.HasPrefix(p.InitScript, "/etc/init.d/") || strings.Contains(p.InitScript, "..") {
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

// ServiceRunning queries `ubus call service list {"name": "<name>"}` and checks
// for an instance with running=true (exact JSON token check on `"running":true`).
func (p *ProcdService) ServiceRunning(ctx context.Context) (bool, error) {
	if err := p.validate(); err != nil {
		return false, err
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	req, _ := json.Marshal(map[string]string{"name": p.Name})
	out, err := p.runner()(ctx, "ubus", "call", "service", "list", string(req))
	if err != nil {
		return false, err
	}
	// Look for compact or indented JSON boolean running=true.
	for _, pat := range []string{`"running":true`, `"running": true`} {
		if bytes.Contains(out, []byte(pat)) {
			return true, nil
		}
	}
	return false, nil
}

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

// Stop executes `/etc/init.d/<svc> stop` and waits until procd no longer reports running.
func (p *ProcdService) Stop(ctx context.Context, timeout time.Duration) error {
	if err := p.validate(); err != nil {
		return err
	}
	if _, err := p.runner()(ctx, p.InitScript, "stop"); err != nil {
		return err
	}
	return p.WaitStopped(ctx, timeout)
}

// Start executes `/etc/init.d/<svc> start` (procd-supervised start) and waits for running.
func (p *ProcdService) Start(ctx context.Context, timeout time.Duration) error {
	if err := p.validate(); err != nil {
		return err
	}
	if _, err := p.runner()(ctx, p.InitScript, "start"); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		running, err := p.ServiceRunning(ctx)
		if err != nil {
			return err
		}
		if running {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for procd service to run")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// InitStatus executes `/etc/init.d/<svc> status` via procd init script.
func (p *ProcdService) InitStatus(ctx context.Context) (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	out, err := p.runner()(ctx, p.InitScript, "status")
	return string(out), err
}
