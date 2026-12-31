//go:build daepulse_vm_harness && linux

package vmharness

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	upgrade "github.com/sevenhi/daepulse/internal/upgrade"
)

type AssetBundle struct {
	Version string
	Proof   upgrade.VMProof
	Web     map[string][]byte
}

type BundleMeta struct {
	OldVersion  string
	NextVersion string
	OldProof    upgrade.VMProof
	NextProof   upgrade.VMProof
	OldBinFile  string
	NextBinFile string
	OldWeb      map[string]string
	NextWeb     map[string]string
	AssetsOld   map[string][]byte
	AssetsNext  map[string][]byte
	Config      Config
}

func BundleMetaPath(dir string) string { return filepath.Join(dir, "bundle.json") }

func SaveBundleMeta(dir string, m BundleMeta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(BundleMetaPath(dir), b, 0600)
}

func LoadBundleMeta(dir string) (*BundleMeta, error) {
	b, err := os.ReadFile(BundleMetaPath(dir))
	if err != nil {
		return nil, err
	}
	var m BundleMeta
	return &m, json.Unmarshal(b, &m)
}

func NewPanelServerFromMeta(dir string) (*PanelServer, string, error) {
	meta, err := LoadBundleMeta(dir)
	if err != nil {
		return nil, "", err
	}
	ps := NewPanelServer(&meta.Config, meta.OldProof, meta.NextProof, meta.AssetsOld, meta.AssetsNext, dir)
	ver := meta.OldVersion
	// Detect version matching current on-disk panel sha.
	m, err := ps.M()
	if err == nil {
		if sha, _, e := m.ReadLiveSHA(); e == nil {
			if sha == meta.NextProof.SHA {
				ver = meta.NextVersion
			}
		}
	}
	return ps, ver, nil
}

// RunPanelMain is the entrypoint of the fake daepulse panel binary. When
// built via go build -overlay as ./cmd/daepulse, its ELF provenance matches
// path github.com/sevenhi/daepulse/cmd/daepulse.
func RunPanelMain() {
	// Fuse MUST run before flag.Parse: --help under FlagSet/ExitOnError exits 0
	// and must never bypass the sentinel check.
	CheckSentinelAndDie()

	// Allow custom args after --serve when spawned by state machine env.Start.
	dirFlag := flag.String("dir", DefaultBaseDir+"/vault", "vault directory")
	addrFlag := flag.String("addr", "", "listen address")
	verFlag := flag.String("version", "", "reported version")
	serveFlag := flag.Bool("serve", false, "serve mode")
	flag.Parse()
	_ = serveFlag
	// When spawned by vault rename, executable path is <dir>/panel, so --dir may
	// default to filepath.Dir(os.Executable()).
	dir := *dirFlag
	if ex, err := os.Executable(); err == nil {
		parent := filepath.Dir(ex)
		if _, err := os.Stat(filepath.Join(parent, "bundle.json")); err == nil {
			dir = parent
		}
	}
	meta, err := LoadBundleMeta(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load bundle meta:", err)
		os.Exit(1)
	}
	if *addrFlag != "" {
		meta.Config.Addr = *addrFlag
	}
	ps := NewPanelServer(&meta.Config, meta.OldProof, meta.NextProof, meta.AssetsOld, meta.AssetsNext, dir)
	ver := *verFlag
	if ver == "" {
		ver = meta.OldVersion
		if m, e := ps.M(); e == nil {
			_ = m
			if s, _, err := m.ReadLiveSHA(); err == nil && s == meta.NextProof.SHA {
				ver = meta.NextVersion
			}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		cancel()
	}()

	// Self-register pid file so Observe()/Quiet() see us.
	self, err := upgrade.VMProcProcess(os.Getpid())
	if err == nil {
		_ = os.WriteFile(filepath.Join(dir, "panel.pid"), []byte(fmt.Sprintf("%d", self.PID)), 0600)
	}
	time.Sleep(50 * time.Millisecond)
	if err := ServePanel(ctx, ps, ver); err != nil && err != context.Canceled && err.Error() != "http: Server closed" {
		fmt.Fprintln(os.Stderr, "panel serve:", err)
		os.Exit(1)
	}
}

func SavePackMeta(dir string, m BundleMeta) error {
	return SaveBundleMeta(dir, m)
}
