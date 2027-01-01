//go:build daepulse_vm_harness && linux

package vmharness

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	upgrade "github.com/sevenhi/daepulse/internal/upgrade"
)

// RunFakeDae starts the fake dae HTTP server. readyDelay delays /baseline
// readiness (0 by default, 8s for case 6).
func RunFakeDae(addr string, readyDelay time.Duration, config [4]string, listen string) error {
	start := time.Now()
	self, _ := upgrade.VMProcProcess(os.Getpid())
	mux := http.NewServeMux()
	mux.HandleFunc("/baseline", func(w http.ResponseWriter, r *http.Request) {
		ready := time.Since(start) >= readyDelay
		resp := map[string]any{
			"pid": self.PID, "boot": self.Boot, "ticks": self.Ticks,
			"config": config, "listen": listen, "ready": ready,
		}
		if !ready {
			resp["ready"] = false
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if time.Since(start) < readyDelay {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
	})
	return http.ListenAndServe(addr, mux)
}

// BuildProofBundle creates candidate panel ELF(s) and signs release manifests
// with the ephemeral VM key. The private key is passed in memory and never
// persisted by this code.
type BuiltAssets struct {
	Version string
	Commit  string
	Binary  []byte
	Proof   upgrade.VMProof
	Web     map[string][]byte
}

func BuildAndSignAssets(priv ed25519.PrivateKey, oldBin []byte, oldVer, nextVer, commit string, oldWeb, nextWeb map[string][]byte) (*BuiltAssets, *BuiltAssets, error) {
	webMap := func(m map[string][]byte) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			sum := sha256Hex(v)
			out[k] = sum
		}
		return out
	}
	// Panel ELF must satisfy candidate.go inspect(): arm64 static ET_EXEC,
	// path == cmd/daepulse, commit provenance, and pass p.check() with arch.
	oldSHA := sha256Hex(oldBin)
	// Append nothing to ELF (that would change hash unless manifest hashes appended bytes, which is fine:
	// ELF parser tolerates trailing bytes; check() verifies SHA256 of whole byte slice).
	nextBin := append(append([]byte(nil), oldBin...), []byte("\n# harness-next\n")...)
	_ = oldSHA
	oldP, err := upgrade.MakeVMProof(priv, oldVer, commit, oldBin, webMap(oldWeb))
	if err != nil {
		return nil, nil, err
	}
	nextP, err := upgrade.MakeVMProof(priv, nextVer, commit, nextBin, webMap(nextWeb))
	if err != nil {
		return nil, nil, err
	}
	return &BuiltAssets{oldVer, commit, oldBin, oldP, oldWeb}, &BuiltAssets{nextVer, commit, nextBin, nextP, nextWeb}, nil
}

func sha256Hex(b []byte) string {
	h := sha256Sum(b)
	return fmt.Sprintf("%x", h[:])
}

func StartDetached(bin string, args ...string) (int, error) {
	logF, err := os.OpenFile("/tmp/daepulse-vm-child.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return 0, err
	}
	defer logF.Close()
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdout, cmd.Stderr = logF, logF
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	go func() { _ = cmd.Wait() }()
	return cmd.Process.Pid, nil
}

func CheckSentinelAndDie() {
	if err := upgrade.VerifyHarnessSentinel(); err != nil {
		fmt.Fprintln(os.Stderr, "VM harness sentinel check failed:", err)
		os.Exit(2)
	}
}

func FileSHA(path string) (string, uint64) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", 0
	}
	st, _ := os.Stat(path)
	var ino uint64
	if st != nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			ino = sys.Ino
		}
	}
	return sha256Hex(b), ino
}

func RandHexID() string { return newID() }

func stringsJoin(fields []string) string { return strings.Join(fields, ",") }

var ErrNotFound = errors.New("not found")

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }
func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
