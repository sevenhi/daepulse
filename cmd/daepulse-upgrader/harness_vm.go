//go:build daepulse_vm_harness && linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
	"github.com/sevenhi/daepulse/internal/vmharness"
)

// Default build keeps UpgradeExecutionEnabled=false and dispatch->errDisabled
// in main.go + harness_disabled.go. Only this tagged build enables real runs.

func main() {
	// Mandatory fuse FIRST before any work, network, vault or signal handling.
	if err := upgrade.VerifyHarnessSentinel(); err != nil {
		fmt.Fprintln(os.Stderr, "harness sentinel check failed:", err)
		os.Exit(2)
	}
	if err := harnessMain(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "harness:", err)
		os.Exit(1)
	}
}

func harnessMain(args []string) error {
	fs := flag.NewFlagSet("daepulse-upgrader", flag.ContinueOnError)
	mode := fs.String("mode", "run", "worker mode")
	dir := fs.String("dir", vmharness.DefaultBaseDir+"/vault", "vault directory")
	job := fs.String("job", "", "job id")
	nonce := fs.String("nonce", "", "nonce")
	uuid := fs.String("uuid", "", "executor uuid")
	report := fs.String("report", "", "worker identity report file")
	timeoutSec := fs.Int("timeout-sec", 60, "deadline budget seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	env := newRealEnv(*dir)
	if ex, err := os.Executable(); err == nil {
		env.UpgraderBin = ex
	}

	switch *mode {
	case "worker", "worker-exec":
		// Spawned by machine's env.Launch. Report real PID/ticks, then wait for
		// phase armed owned by this process and execute the real state machine.
		if *report != "" {
			if err := upgrade.WriteWorkerReport(*report, os.Getpid()); err != nil {
				return err
			}
		}
		m, err := openTaggedMachine(*dir, env)
		if err != nil {
			return err
		}
		defer m.Close()
		myUUID := *uuid
		deadline := time.Now().Add(time.Duration(*timeoutSec) * time.Second)
		for time.Now().Before(deadline) {
			s, e := m.State()
			if e != nil {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if myUUID == "" {
				myUUID = s.Worker.UUID
			}
			if s.Phase == "armed" && int(s.Worker.Proc.PID) == os.Getpid() {
				self := selfExecutor(myUUID)
				if s.Worker.Proc.PID != self.Proc.PID || s.Worker.Proc.Ticks != self.Proc.Ticks {
					return nil
				}
				err := m.Execute(upgrade.VMAck{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker})
				s2, _ := m.State()
				fmt.Printf("execute done phase=%s err=%v\n", s2.Phase, err)
				return err
			}
			if isOpenPhase(s.Phase) && s.Phase != "idle" {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return fmt.Errorf("worker timed out waiting for armed")

	case "ack-worker":
		m, err := openTaggedMachine(*dir, env)
		if err != nil {
			return err
		}
		defer m.Close()
		w := selfExecutor(*uuid)
		return m.Acknowledge(upgrade.VMAck{Job: *job, Nonce: *nonce, Worker: w})

	case "run", "boot-recover":
		// S95 entry points: drive non-terminal jobs until an open (terminal)
		// phase is persisted, fsync vault dir, then exit 0 so procd respawn
		// 300 5 3 never respawns a successful terminal process.
		m, err := openTaggedMachine(*dir, env)
		if err != nil {
			return err
		}
		defer m.Close()
		deadline := time.Now().Add(time.Duration(*timeoutSec) * time.Second)
		for {
			s, e := m.State()
			if e != nil {
				return e
			}
			if isOpenPhase(s.Phase) {
				if fd, oerr := syscall.Open(*dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0); oerr == nil {
					_ = syscall.Fsync(fd)
					_ = syscall.Close(fd)
				}
				fmt.Printf("terminal phase=%s attempts=%d\n", s.Phase, s.Attempts)
				return nil
			}
			if s.Phase == "failed_manual_required" {
				return fmt.Errorf("state failed_manual_required requires manual action")
			}
			if time.Now().After(deadline) {
				_ = m.Watch()
				return fmt.Errorf("timeout with non-terminal phase %s", s.Phase)
			}
			if s.Phase == "armed" {
				_ = m.Execute(upgrade.VMAck{Job: s.Job, Nonce: s.Nonce, Worker: s.Worker})
			} else {
				x := selfExecutor(vmharnessID())
				_ = m.Recover(s.Job, x)
			}
			time.Sleep(250 * time.Millisecond)
		}

	case "supervise":
		m, err := openTaggedMachine(*dir, env)
		if err != nil {
			return err
		}
		defer m.Close()
		return m.Supervise(context.Background())

	case "clear-manual-failure":
		m, err := openTaggedMachine(*dir, env)
		if err != nil {
			return err
		}
		defer m.Close()
		return m.ClearManual()

	case "status":
		m, err := openTaggedMachine(*dir, env)
		if err != nil {
			return err
		}
		defer m.Close()
		s, err := m.State()
		if err != nil {
			return err
		}
		b, _ := json.Marshal(s)
		fmt.Println(string(b))
		return nil
	}
	return fmt.Errorf("unsupported mode %s", *mode)
}

func isOpenPhase(p string) bool {
	switch p {
	case "idle", "completed", "rolled_back", "aborted_executor_exited", "aborted_arm_failed", "aborted_lock_timeout", "aborted_parent_not_stopped", "aborted_recovered":
		return true
	}
	return false
}
func isTerminalOpen(p string) bool { return isOpenPhase(p) && p != "idle" }

func vmharnessID() string { return vmharness.RandHexID() }

func selfExecutor(uuid string) upgrade.VMExecutor {
	p, _ := upgrade.VMProcProcess(os.Getpid())
	return upgrade.VMExecutor{Proc: p, UUID: uuid}
}

func pubKeys() []ed25519.PublicKey {
	k, err := vmharness.TestPublicKeys()
	if err != nil {
		return nil
	}
	return k
}

func newRealEnv(dir string) *upgrade.VMRealEnv {
	return upgrade.NewVMRealEnv(dir, "127.0.0.1:8765", "127.0.0.1:9527", filepath.Join(dir, "upgrader"))
}

func openTaggedMachine(dir string, env *upgrade.VMRealEnv) (*upgrade.VMMachine, error) {
	k := pubKeys()
	if env == nil {
		env = newRealEnv(dir)
	}
	m, err := upgrade.ReopenVMMachine(dir, k, k, "arm64", upgrade.VMEnv(traceEnv{env}))
	if err != nil {
		return nil, err
	}
	// For ack workers or panel startup on fresh vault, keys must be non-empty.
	return m, nil
}

var _ = syscall.Kill
var _ = filepath.Join

type traceEnv struct{ *upgrade.VMRealEnv }

func (t traceEnv) Observe() upgrade.VMSample {
	o := t.VMRealEnv.Observe()
	if f, err := os.OpenFile(t.VMRealEnv.Dir+"/.trace.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
		fmt.Fprintf(f, "Obs pid=%d ino=%d sha=%.10s owned=%v listen=%s dh=%v baseDae=%d\n", o.Panel.PID, o.Exe.Ino, o.SHA, o.Owned, o.Listen, o.DaeHealthy, o.Base.Dae.PID)
		f.Close()
	}
	return o
}
func (t traceEnv) Start(p upgrade.VMProof, id upgrade.FileIDExport) bool {
	ok := t.VMRealEnv.Start(p, id)
	if f, err := os.OpenFile(t.VMRealEnv.Dir+"/.trace.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
		fmt.Fprintf(f, "Start ver=%s ok=%v id=%+v\n", p.Version, ok, id)
		f.Close()
	}
	return ok
}
