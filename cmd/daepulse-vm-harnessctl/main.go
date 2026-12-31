//go:build !daepulse_vm_harness

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "daepulse-vm-harnessctl: disabled in default builds (requires -tags daepulse_vm_harness)")
	os.Exit(1)
}
