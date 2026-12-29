//go:build linux

package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/sevenhi/daepulse/internal/server"
)

// A local operator with permission to signal the service can request the same
// manual evaluation as the panel. There is deliberately no publish signal.
func watchQuality(s *server.Server) func() {
	requests := make(chan os.Signal, 1)
	signal.Notify(requests, syscall.SIGUSR1)
	go func() {
		for range requests {
			if err := s.RequestManualEvaluation(); err != nil {
				log.Printf("manual evaluation unavailable: %v", err)
			}
		}
	}()
	return func() { signal.Stop(requests); close(requests) }
}
