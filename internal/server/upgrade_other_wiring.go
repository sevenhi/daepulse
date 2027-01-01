//go:build !linux && !daepulse_vm_harness

package server

// buildProductionUpgradeAPI on non-Linux platforms (darwin/windows) keeps the
// API disabled with nil controller and nil production journal (mirrors baseline
// non-production behaviour; internal/upgrade production paths are Linux-only).
func buildProductionUpgradeAPI() *upgradeAPI {
	return &upgradeAPI{enabled: false}
}
