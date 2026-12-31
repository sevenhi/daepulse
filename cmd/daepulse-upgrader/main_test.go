package main

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// An isolated fault fixture, not an implementation of service management.
// The real candidate validation and recovery matrix live in internal/upgrade.
type fakeService struct {
	running, crash, unhealthy bool
	stops                     int
}
type sandbox struct {
	dir string
	key ed25519.PublicKey
	svc *fakeService
}

func (s sandbox) state() string { b, _ := os.ReadFile(filepath.Join(s.dir, "phase")); return string(b) }
func (s sandbox) save(p string) error {
	return os.WriteFile(filepath.Join(s.dir, "phase"), []byte(p), 0600)
}
func (s sandbox) Apply() error {
	if s.state() != "idle" {
		return errDisabled
	}
	raw, _ := os.ReadFile(filepath.Join(s.dir, "manifest"))
	sig, _ := os.ReadFile(filepath.Join(s.dir, "signature"))
	if !ed25519.Verify(s.key, raw, sig) {
		return errors.New("invalid signature")
	}
	if e := s.save("switching"); e != nil {
		return e
	}
	s.svc.stops++
	s.svc.running = false
	if s.svc.crash {
		return errors.New("interrupted")
	}
	return s.Run()
}
func (s sandbox) Rollback() error {
	if s.state() == "failed_manual_required" {
		return errDisabled
	}
	s.svc.running = true
	if s.svc.unhealthy {
		return s.save("failed_manual_required")
	}
	return s.save("rolled_back")
}
func (s sandbox) Recover() error {
	if s.state() == "switching" {
		return s.Rollback()
	}
	return nil
}
func (s sandbox) Run() error {
	if s.state() != "switching" {
		return errDisabled
	}
	if s.svc.unhealthy {
		return s.Rollback()
	}
	s.svc.running = true
	return s.save("completed")
}
func (s sandbox) ClearManualFailure() error { return errDisabled }

func TestClosedCLI(t *testing.T) {
	t.Setenv("UPGRADE_EXECUTION_ENABLED", "true")
	if UpgradeExecutionEnabled {
		t.Fatal("production enabled")
	}
	for _, mode := range []string{"apply", "rollback", "run", "boot-recover", "clear-manual-failure"} {
		if production([]string{"--mode=" + mode}) != errDisabled {
			t.Fatal(mode)
		}
	}
	for _, args := range [][]string{nil, {"--mode=apply", "--root=/tmp"}, {"--mode=apply", "--mode=run"}, {"--mode=../run"}, {"--mode=run/file"}, {"--mode=unknown"}, {"--mode", "run"}} {
		if production(args) != errMode {
			t.Fatal(args)
		}
	}
}
func TestOfflineDispatch(t *testing.T) {
	for _, mode := range []string{"success", "tamper", "interruption", "unhealthy"} {
		t.Run(mode, func(t *testing.T) {
			pub, key, _ := ed25519.GenerateKey(nil)
			s := sandbox{t.TempDir(), pub, &fakeService{running: true, crash: mode == "interruption", unhealthy: mode == "unhealthy"}}
			raw := []byte("offline fixture")
			sig := ed25519.Sign(key, raw)
			if mode == "tamper" {
				sig[0] ^= 1
			}
			for name, b := range map[string][]byte{"manifest": raw, "signature": sig, "phase": []byte("idle")} {
				if e := os.WriteFile(filepath.Join(s.dir, name), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			run := func(op string) error { return dispatch([]string{"--mode=" + op}, s) }
			e := run("apply")
			switch mode {
			case "success":
				if e != nil || s.state() != "completed" || run("rollback") != nil || s.state() != "rolled_back" {
					t.Fatal()
				}
			case "tamper":
				if e == nil || s.svc.stops != 0 {
					t.Fatal()
				}
			case "interruption":
				if e == nil || s.svc.running || run("boot-recover") != nil || !s.svc.running || s.state() != "rolled_back" {
					t.Fatal()
				}
			case "unhealthy":
				if s.state() != "failed_manual_required" || run("run") == nil || run("clear-manual-failure") == nil || run("boot-recover") != nil || s.state() != "failed_manual_required" {
					t.Fatal()
				}
			}
		})
	}
}
