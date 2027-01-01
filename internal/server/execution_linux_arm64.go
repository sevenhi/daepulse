//go:build linux && arm64 && !daepulse_vm_harness

package server

// UpgradeExecutionEnabled is the compile-time platform capability. Actual local
// device admission is separately gated by CheckLocalEnablement at runtime.
const UpgradeExecutionEnabled = true
