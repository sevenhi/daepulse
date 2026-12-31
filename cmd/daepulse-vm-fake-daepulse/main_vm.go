//go:build daepulse_vm_harness && linux

package main

import (
	"github.com/sevenhi/daepulse/internal/vmharness"
)

func main() {
	vmharness.RunPanelMain()
}
