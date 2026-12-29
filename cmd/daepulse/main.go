package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
	"github.com/sevenhi/daepulse/internal/server"
	"github.com/sevenhi/daepulse/internal/state"
	"github.com/sevenhi/daepulse/internal/web"
)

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

	cfg, err := config.Load(*cfgPath, *addr, *dataDir)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if *review {
		if err := server.ReviewNodes(cfg, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	st, err := state.Open(cfg.ResolvedDataDir())
	if err != nil {
		log.Fatalf("open state store: %v", err)
	}
	distFS, err := web.DistFS()
	if err != nil {
		log.Printf("warning: embedded web dist unavailable: %v", err)
	}

	srv := server.New(cfg, st, distFS)
	stopQuality := watchQuality(srv)
	defer stopQuality()
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr(),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("DaePulse %s listening on http://%s (dae=%s, data=%s)", server.Version, cfg.ListenAddr(), srv.DaeClient().Endpoint().APIURL, cfg.ResolvedDataDir())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		log.Printf("received %s, shutting down", sig)
	case err := <-errCh:
		log.Fatalf("server error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Close()
	_ = httpSrv.Shutdown(ctx)
}
