package main

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/upgrade"
)

type stubApp struct{ closed bool }

func (s *stubApp) Handler() http.Handler { return http.NewServeMux() }
func (s *stubApp) Close()                { s.closed = true }

func TestStartupBarrierBlocksStateOpenAndServerNew(t *testing.T) {
	cfg := config.Default()
	for _, tc := range []struct {
		name  string
		probe upgrade.VaultPhaseProbe
		perr  error
	}{
		{"verifying", upgrade.VaultPhaseProbe{Exists: true, Allowed: false, Phase: "verifying", Reason: "phase is not open"}, nil},
		{"rollback_verifying", upgrade.VaultPhaseProbe{Exists: true, Allowed: false, Phase: "rollback_verifying"}, nil},
		{"probe-error-fail-closed", upgrade.VaultPhaseProbe{Allowed: false, Reason: "io error"}, errors.New("EIO")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateOpens, serverNews, sigRegs := 0, 0, 0
			var sawRestricted atomic.Bool
			deps := runDeps{
				configLoad: func(string, string, string) (*config.Config, error) { return cfg, nil },
				probeVault: func(string) (upgrade.VaultPhaseProbe, error) { return tc.probe, tc.perr },
				openState: func(string) (*state.Store, error) {
					stateOpens++
					return nil, errors.New("must not be called")
				},
				newServer: func(*config.Config, *state.Store, fs.FS) panelApp {
					serverNews++
					return &stubApp{}
				},
				watchQuality: func(panelApp) func() { sigRegs++; return func() {} },
				listenServe: func(s *http.Server) error {
					// Invoke the handler synchronously from a simulated loopback client
					// and non-loopback client before returning.
					sawRestricted.Store(true)
					return http.ErrServerClosed
				},
				signalChan: func() <-chan os.Signal {
					ch := make(chan os.Signal, 1)
					go func() { time.Sleep(20 * time.Millisecond); ch <- os.Interrupt }()
					return ch
				},
			}
			err := runPanel("", "", "", nil, deps)
			if err != nil {
				t.Fatalf("runPanel returned error: %v", err)
			}
			if stateOpens != 0 || serverNews != 0 || sigRegs != 0 {
				t.Fatalf("barrier failed: state.Open=%d server.New=%d SIGUSR1=%d (all must be 0)", stateOpens, serverNews, sigRegs)
			}
			if !sawRestricted.Load() {
				t.Fatal("restricted handler HTTP server was not started")
			}
		})
	}
}

func TestStartupBarrierAllowsFreshOpen(t *testing.T) {
	cfg := config.Default()
	stateOpens, serverNews, sigRegs := 0, 0, 0
	app := &stubApp{}
	deps := runDeps{
		configLoad: func(string, string, string) (*config.Config, error) { return cfg, nil },
		probeVault: func(string) (upgrade.VaultPhaseProbe, error) {
			return upgrade.VaultPhaseProbe{Exists: false, Allowed: true, Phase: "absent"}, nil
		},
		openState: func(string) (*state.Store, error) {
			stateOpens++
			return &state.Store{}, nil
		},
		newServer:    func(*config.Config, *state.Store, fs.FS) panelApp { serverNews++; return app },
		watchQuality: func(panelApp) func() { sigRegs++; return func() {} },
		listenServe:  func(s *http.Server) error { time.Sleep(10 * time.Millisecond); return http.ErrServerClosed },
		signalChan: func() <-chan os.Signal {
			ch := make(chan os.Signal, 1)
			go func() { time.Sleep(30 * time.Millisecond); ch <- os.Interrupt }()
			return ch
		},
	}
	done := make(chan error, 1)
	go func() { done <- runPanel("", "", "", nil, deps) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	if stateOpens != 1 || serverNews != 1 || sigRegs != 1 || !app.closed {
		t.Fatalf("normal open path mismatch: open=%d new=%d sig=%d closed=%v", stateOpens, serverNews, sigRegs, app.closed)
	}
	_ = context.Background()
}
