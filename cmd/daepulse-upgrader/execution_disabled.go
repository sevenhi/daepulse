//go:build !(linux && arm64) || daepulse_vm_harness

package main

// UpgradeExecutionEnabled is false on non-linux/arm64 builds and in VM harness.
const UpgradeExecutionEnabled = false
