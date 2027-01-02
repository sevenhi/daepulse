//go:build daepulse_vm_harness

package server

// buildProductionUpgradeAPI keeps VM harness behavior isolated: capability is
// compiled out on harness builds, and tests wire their own isolated controller.
func buildProductionUpgradeAPI() *upgradeAPI {
	return &upgradeAPI{enabled: UpgradeExecutionEnabled}
}

// wireUpgradeWriterGate is a no-op on VM harness builds.
func wireUpgradeWriterGate(*upgradeAPI, func()) {}
