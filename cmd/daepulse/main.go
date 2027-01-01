package main

import (
	"context"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/server"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/upgrade"
	"github.com/sevenhi/daepulse/internal/web"
)

type panelApp interface {
	Handler() http.Handler
	Close()
}

type runDeps struct {
	configLoad   func(string, string, string) (*config.Config, error)
	probeVault   func(string) (upgrade.VaultPhaseProbe, error)
	openState    func(string) (*state.Store, error)
	newServer    func(*config.Config, *state.Store, fs.FS) panelApp
	watchQuality func(panelApp) func()
	listenServe  func(*http.Server) error
	signalChan   func() <-chan os.Signal
	distFS       fs.FS
}

func defaultRunDeps(dist fs.FS) runDeps {
	return runDeps{
		configLoad: config.Load,
		probeVault: upgrade.ProbeVaultPhaseReadOnly,
		openState:  state.Open,
		newServer: func(c *config.Config, st *state.Store, f fs.FS) panelApp {
			return server.New(c, st, f)
		},
		watchQuality: func(a panelApp) func() {
			return watchQuality(a.(*server.Server))
		},
		listenServe: func(s *http.Server) error { return s.ListenAndServe() },
		signalChan: func() <-chan os.Signal {
			ch := make(chan os.Signal, 1)
			signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
			return ch
		},
		distFS: dist,
	}
}

func main() {
	cfgPath := flag.String("config", "", "path to optional YAML config file")
	addr := flag.String("addr", "", "listen address override (e.g. 0.0.0.0:8765)")
	dataDir := flag.String("data-dir", "", "data directory override for state.json and audit.jsonl")
	showVersion := flag.Bool("version", false, "print version and exit")
	review := flag.Bool("review-nodes", false, "review existing local node scores without starting services")
	flag.Parse()

	if *showVersion {
		fmt.Printf("daepulse %s\n", server.Version)
		return
	}
	if *review {
		cfg, err := config.Load(*cfgPath, *addr, *dataDir)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		if err := server.ReviewNodes(cfg, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	distFS, err := web.DistFS()
	if err != nil {
		log.Printf("warning: embedded web dist unavailable: %v", err)
	}
	if err := runPanel(*cfgPath, *addr, *dataDir, distFS, defaultRunDeps(distFS)); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

// runPanel executes the strict read-only vault barrier AFTER config.Load and
// BEFORE state.Open / server.New / watchQuality (SIGUSR1) / HTTP routes.
// When the barrier fails closed, state.Open and server.New are never invoked and
// only a minimal loopback-restricted HTTP handler is served.
func runPanel(cfgPath, addr, dataDir string, distFS fs.FS, deps runDeps) error {
	cfg, err := deps.configLoad(cfgPath, addr, dataDir)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	probe, perr := deps.probeVault(upgrade.ProductionVaultDir)
	if perr != nil || !probe.Allowed {
		reason := probe.Reason
		if reason == "" {
			reason = "vault probe error (fail-closed)"
		}
		log.Printf("startup barrier active (read-only): phase=%q reason=%s", probe.Phase, reason)
		rh := server.NewRestrictedHandler(distFS, probe.ExpectedWeb, reason)
		// Health must report this binary's real compiled Version (server.Version),
		// never a placeholder or vault ExpectedVer override.
		rh.Version = server.Version
		if probe.Restricted {
			rh.ExpectedExeSHA = probe.ExpectedPanel
		}
		return serveWithClose(deps, cfg.ListenAddr(), rh, func() {})
	}

	st, err := deps.openState(cfg.ResolvedDataDir())
	if err != nil {
		return fmt.Errorf("open state store: %w", err)
	}
	srv := deps.newServer(cfg, st, distFS)
	stopQuality := deps.watchQuality(srv)
	defer stopQuality()
	return serveWithClose(deps, cfg.ListenAddr(), srv.Handler(), func() { srv.Close() })
}

func serveWithClose(deps runDeps, addr string, h http.Handler, closeFn func()) error {
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// No global WriteTimeout or ReadTimeout: SSE/long-poll streams must not
		// be truncated. IdleTimeout bounds keep-alive connections only.
		IdleTimeout: 90 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := deps.listenServe(httpSrv); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case sig := <-deps.signalChan():
		log.Printf("received %s, shutting down", sig)
	case err := <-errCh:
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	closeFn()
	_ = httpSrv.Shutdown(ctx)
	return nil
}
