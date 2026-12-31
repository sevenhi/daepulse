//go:build daepulse_vm_harness && linux

package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/vmharness"
)

func main() {
	vmharness.CheckSentinelAndDie()
	addr := flag.String("addr", "127.0.0.1:9527", "listen addr")
	delay := flag.Int("delay", 0, "ready delay in seconds")
	listen := flag.String("panel-listen", "127.0.0.1:8765", "expected panel listen")
	flag.Parse()
	var cfg [4]string
	for i := range cfg {
		cfg[i] = fmt.Sprintf("%064x", i+1)
	}
	_ = strings.TrimSpace("")
	if err := vmharness.RunFakeDae(*addr, time.Duration(*delay)*time.Second, cfg, *listen); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
