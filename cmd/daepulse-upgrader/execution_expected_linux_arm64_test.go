//go:build linux && arm64 && !daepulse_vm_harness

package main

// expectedBuildExecEnabled mirrors UpgradeExecutionEnabled's build-tag target
// so cross-compiled arm64 test binaries assert true while amd64/host tests
// assert false.
const expectedBuildExecEnabled = true
