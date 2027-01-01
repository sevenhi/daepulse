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
	targetPID := fs.Int64("target-pid", 0, "ack-target worker pid")
	targetTicks := fs.Int64("target-ticks", 0, "ack-target worker start ticks")
	targetBoot := fs.String("target-boot", "", "ack-target worker boot id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	env := newRealEnv(*dir)

	switch *mode {
	case "worker", "worker-exec":
		// Spawned by machine's env.Launch with --job and --nonce. Bind retry
		// identity STRICTLY to CLI startup parameters (never to first-read disk
		// state Job/Nonce); missing/empty parameters exit immediately non-zero.
		if *job == "" || *nonce == "" {
			return fmt.Errorf("missing required --job and --nonce CLI flags in worker mode (job=%q nonce=%q)", *job, *nonce)
		}
		capturedJob, capturedNonce := *job, *nonce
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
				// Retry ONLY pure lock contention (ErrVaultLockBusy) while the
				// durable vault still matches CLI-captured (job, nonce, armed)
				// and clock is healthy/unexpired. Lease expiry, cross-domain
				// busy, mismatched job/nonce or exhausted retries exit non-zero.
				calls, err := executeWorkerWithBusyRetry(
					capturedJob, capturedNonce,
					func() (time.Time, error) { return upgrade.VMMonoNowStrict() },
					func() error {
						return m.Execute(upgrade.VMAck{Job: capturedJob, Nonce: capturedNonce, Worker: s.Worker})
					},
					m.State,
				)
				fmt.Printf("execute done attempts=%d job=%s nonce=%s err=%v\n", calls, capturedJob, capturedNonce, err)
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

	case "ack-target":
		// Executed as an INDEPENDENT child process spawned by the parent
		// machine's dispatch (NewVMMachine / SetWorkerSpawner). Completes the
		// real process-start + ACK handshake against the target worker identity.
		if os.Getenv("DAEPULSE_VM_ACK_FAULT") == "die" {
			fmt.Printf("ack-target fault=die child_pid=%d killing self via SIGKILL\n", os.Getpid())
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			os.Exit(42)
		}
		if os.Getenv("DAEPULSE_VM_ACK_FAULT") == "noack" {
			fmt.Printf("ack-target fault=noack child_pid=%d withholding ACK\n", os.Getpid())
			time.Sleep(60 * time.Second)
			return nil
		}
		m, err := openTaggedMachine(*dir, env)
		if err != nil {
			fmt.Printf("ack-target open err child_pid=%d err=%v\n", os.Getpid(), err)
			return err
		}
		defer m.Close()
		w := upgrade.VMExecutor{
			Proc: upgrade.VMProcess{Boot: *targetBoot, PID: *targetPID, Ticks: *targetTicks},
			UUID: *uuid,
		}
		err = m.Acknowledge(upgrade.VMAck{Job: *job, Nonce: *nonce, Worker: w})
		fmt.Printf("ack-target child_pid=%d target_pid=%d uuid=%s ack_err=%v\n", os.Getpid(), *targetPID, *uuid, err)
		return err

	case "run", "boot-recover":
		// S95 entry points: drive non-terminal jobs until an open (terminal)
		// phase is persisted, fsync vault dir, then exit 0 so procd respawn
		// 300 5 3 never respawns a successful terminal process.
		m, err := openTaggedMachine(*dir, env)
		if err != nil {
			return err
		}
		defer m.Close()
		// Monotonic CLOCK_BOOTTIME budget: immune to wall-clock `date -s` jumps.
		startMono := upgrade.VMMonoNow()
		recoveryUUID := vmharnessID()
		for {
			s, e := m.State()
			if e != nil {
				return e
			}
			if isOpenPhase(s.Phase) || s.Phase == "failed_manual_required" {
				// Strict file + parent directory fsync; any failure returns
				// non-zero (never swallowed).
				if ferr := fsyncVaultStrict(*dir); ferr != nil {
					fmt.Printf("terminal fsync failed phase=%s err=%v\n", s.Phase, ferr)
					return fmt.Errorf("terminal fsync failed: %w", ferr)
				}
				fmt.Printf("terminal phase=%s attempts=%d start_count_marker=1\n", s.Phase, s.Attempts)
				return nil
			}
			if upgrade.VMMonoNow().Sub(startMono) > time.Duration(*timeoutSec)*time.Second {
				_ = m.Watch()
				return fmt.Errorf("timeout with non-terminal phase %s", s.Phase)
			}
			// Non-terminal phase: run watchdog tick and attempt recovery.
			// recover() re-uses the same executor identity across iterations
			// (resume) without consuming extra attempts when already owner.
			x := selfExecutor(recoveryUUID)
			_ = m.Recover(s.Job, x)
			_ = m.Watch()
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

// fsyncVaultStrict fsyncs the vault directory file descriptor and its parent
// directory chain component, returning any open/fsync/close error.
func fsyncVaultStrict(dir string) error {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open vault dir for fsync: %w", err)
	}
	syncErr := syscall.Fsync(fd)
	closeErr := syscall.Close(fd)
	if syncErr != nil {
		return fmt.Errorf("fsync vault dir: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close vault dir: %w", closeErr)
	}
	pfd, err := syscall.Open(filepath.Dir(filepath.Clean(dir)), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open parent dir for fsync: %w", err)
	}
	pSyncErr := syscall.Fsync(pfd)
	pCloseErr := syscall.Close(pfd)
	if pSyncErr != nil {
		return fmt.Errorf("fsync parent dir: %w", pSyncErr)
	}
	if pCloseErr != nil {
		return fmt.Errorf("close parent dir: %w", pCloseErr)
	}
	return nil
}

func pubKeys() []ed25519.PublicKey {
	k, err := vmharness.TestPublicKeys()
	if err != nil {
		return nil
	}
	return k
}

func newRealEnv(dir string) *upgrade.VMRealEnv {
	return upgrade.NewVMRealEnv(dir, "127.0.0.1:8765", "127.0.0.1:9527", vmharness.UpgradeBinPath)
}

func openTaggedMachine(dir string, env *upgrade.VMRealEnv) (*upgrade.VMMachine, error) {
	k := pubKeys()
	if env == nil {
		env = newRealEnv(dir)
	}
	m, err := upgrade.ReopenVMMachine(dir, k, k, "arm64", env)
	if err != nil {
		return nil, err
	}
	// For ack workers or panel startup on fresh vault, keys must be non-empty.
	return m, nil
}

var _ = syscall.Kill
var _ = filepath.Join
