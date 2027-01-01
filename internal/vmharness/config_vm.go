//go:build daepulse_vm_harness && linux

package vmharness

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	upgrade "github.com/sevenhi/daepulse/internal/upgrade"
)

const DefaultBaseDir = "/overlay/daepulse-vm"

// UpgradeBinPath is the canonical installed path of daepulse-upgrader in the VM.
const UpgradeBinPath = "/usr/libexec/daepulse-upgrader"

// TestPubHex is ONLY injected via -ldflags -X into tagged harness binaries.
// It has no default value and lives only in this build-tagged package.
var TestPubHex string

type Config struct {
	Dir        string
	Addr       string
	DaeAddr    string
	Version    string
	OldVersion string
	Commit     string
	PubHex     string
	OldWeb     map[string]string
}

func LoadOrInitConfig(base string) (*Config, error) {
	cfgPath := filepath.Join(base, "harness.json")
	if b, err := os.ReadFile(cfgPath); err == nil {
		var c Config
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, err
		}
		return &c, nil
	}
	if TestPubHex == "" {
		return nil, errors.New("TestPubHex not injected at build time")
	}
	return nil, os.ErrNotExist
}

func SaveConfig(c *Config) error {
	if err := upgrade.VMEnsureParentChain(filepath.Dir(c.Dir)); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(c.Dir, "harness.json"), b, 0600)
}

// PublicKey returns the ONLY trust anchor permitted in tagged harness builds:
// the -ldflags -X injected TestPubHex constant. Config.PubHex (from bundle.json
// or any ordinary bundle metadata) is NEVER consulted as a trust root.
func PublicKey(c *Config) (ed25519.PublicKey, error) {
	return TestPublicKeysFirst()
}

func TestPublicKeysFirst() (ed25519.PublicKey, error) {
	h := TestPubHex
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid injected public key")
	}
	return ed25519.PublicKey(b), nil
}

// LoadPrivateKey reads the 64-byte (or 32-byte seed) Ed25519 key from a file
// that must be owned by root with mode 0600 and not a symlink.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) || st.Mode&077 != 0 {
		return nil, errors.New("private key file must be root-owned 0600")
	}
	f := os.NewFile(uintptr(fd), path)
	buf := make([]byte, 256)
	n, err := f.Read(buf)
	if err != nil || n == 0 {
		return nil, errors.New("empty key")
	}
	b := bytes.TrimSpace(buf[:n])
	if k, err := hex.DecodeString(string(b)); err == nil && (len(k) == 64 || len(k) == 32) {
		if len(k) == 32 {
			return ed25519.NewKeyFromSeed(k), nil
		}
		return ed25519.PrivateKey(k), nil
	}
	if len(b) == 64 {
		return ed25519.PrivateKey(b), nil
	}
	if len(b) == 32 {
		return ed25519.NewKeyFromSeed(b), nil
	}
	return nil, fmt.Errorf("unexpected key length %d", n)
}

type Reply = upgrade.WebReply

// mimeFor returns the exact MIME for signed web paths (same rules as internal/upgrade/web.go).
func mimeFor(path string) string {
	switch {
	case path == "/" || strings.HasSuffix(path, ".html"):
		return "text/html; charset=utf-8"
	case path == "/icon.svg":
		return "image/svg+xml"
	case path == "/manifest.webmanifest":
		return "application/manifest+json"
	case strings.HasSuffix(path, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(path, ".js"):
		return "text/javascript; charset=utf-8"
	}
	return "application/octet-stream"
}

// PanelServer is the fake daepulse panel HTTP service. All upgrade admission,
// gate leasing and restricted mode access decisions call internal/upgrade.
type PanelServer struct {
	Cfg     *Config
	Dir     string
	Proofs  map[string]upgrade.VMProof   // version -> signed proof
	Assets  map[string]map[string][]byte // version -> path -> bytes
	Keys    []ed25519.PublicKey
	RecKeys []ed25519.PublicKey
	Env     *upgrade.VMRealEnv

	mu      sync.Mutex
	machine *upgrade.VMMachine
	port    int
	calls   int
}

func (p *PanelServer) M() (*upgrade.VMMachine, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.machine == nil {
		m, err := upgrade.ReopenVMMachine(p.Dir, p.keysForNext(), p.RecKeys, "arm64", &panelEnv{Panel: p})
		if err != nil {
			return nil, err
		}
		p.machine = m
	}
	return p.machine, nil
}

func (p *PanelServer) keysForNext() []ed25519.PublicKey {
	// Recovery must work even when len(keys)==0? Admission returns 503 if keys
	// is empty; we provision the test signing public key for harness runs.
	return p.Keys
}

// NewPanelServer builds a panel server from config and preloaded manifests/proofs.
func NewPanelServer(cfg *Config, oldProof, nextProof upgrade.VMProof, assetsOld, assetsNext map[string][]byte, dir string) *PanelServer {
	pub, err := PublicKey(cfg)
	if err != nil {
		panic(err)
	}
	rec := []ed25519.PublicKey{pub}
	keys := []ed25519.PublicKey{pub}
	ps := &PanelServer{
		Cfg: cfg, Dir: dir, Keys: keys, RecKeys: rec, Proofs: map[string]upgrade.VMProof{},
		Assets: map[string]map[string][]byte{}, port: portNum(cfg.Addr),
	}
	ps.Env = upgrade.NewVMRealEnv(dir, cfg.Addr, cfg.DaeAddr, UpgradeBinPath)
	ps.Proofs[oldProof.Version] = oldProof
	ps.Proofs[nextProof.Version] = nextProof
	ps.Assets[oldProof.Version] = assetsOld
	ps.Assets[nextProof.Version] = assetsNext
	return ps
}

func portNum(addr string) int {
	_, s, _ := strings.Cut(addr, ":")
	n, _ := strconv.Atoi(s)
	return n
}

// panelEnv adapts PanelServer to VMEnv (used when panel itself calls recover/watch).
type panelEnv struct{ Panel *PanelServer }

func (e *panelEnv) Now() time.Time                 { return upgrade.VMMonoNow() }
func (e *panelEnv) Advance(d time.Duration)        { time.Sleep(d) }
func (e *panelEnv) Alive(p upgrade.VMProcess) bool { return vmAlive(p) }
func (e *panelEnv) Upgrader(x upgrade.VMExecutor) bool {
	return e.Panel.Env.Upgrader(x)
}
func (e *panelEnv) Launch(job, nonce string) upgrade.VMAck { return e.Panel.Env.Launch(job, nonce) }
func (e *panelEnv) Stop(p upgrade.VMProcess, t time.Duration) bool {
	return e.Panel.Env.Stop(p, t)
}
func (e *panelEnv) Quiet() bool { return e.Panel.Env.Quiet() }
func (e *panelEnv) SupervisedWithoutPendingStop() bool {
	return e.Panel.Env.SupervisedWithoutPendingStop()
}
func (e *panelEnv) Start(p upgrade.VMProof, id upgradeFileID) bool {
	return e.Panel.Env.Start(p, id)
}
func (e *panelEnv) Instance() upgrade.VMProcess          { return e.Panel.Env.Instance() }
func (e *panelEnv) Baseline() (upgrade.VMBaseline, bool) { return e.Panel.Env.Baseline() }
func (e *panelEnv) Observe() upgrade.VMSample            { return e.Panel.Env.Observe() }

type upgradeFileID = upgrade.FileIDExport

func vmAlive(p upgrade.VMProcess) bool {
	if p.PID <= 0 || p.Ticks <= 0 {
		return false
	}
	q, err := upgrade.VMProcProcess(int(p.PID))
	return err == nil && q.Ticks == p.Ticks && q.Boot == p.Boot
}
func procExe(pid int) string { return upgrade.VMProcExePath(pid) }

// TestPubHexValue returns the raw injected hex constant (build-time anchor).
func TestPubHexValue() string { return TestPubHex }

// TestPublicKeys returns the injected test trust key slice for VM machine open.
func TestPublicKeys() ([]ed25519.PublicKey, error) {
	if TestPubHex == "" {
		return nil, errors.New("TestPubHex empty")
	}
	b, err := hex.DecodeString(TestPubHex)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("bad TestPubHex")
	}
	return []ed25519.PublicKey{ed25519.PublicKey(b)}, nil
}
