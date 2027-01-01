// Command daepulse-upgrader validates the offline CLI contract only.
// No production service adapter, path selector or enable switch is linked.
package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

// UpgradeExecutionEnabled is defined per build target in execution_*.go.
// platformExecEnabled mirrors it; tests on amd64 may set it true to exercise the
// arm64 local-enablement gate without touching host filesystem paths.
var platformExecEnabled = UpgradeExecutionEnabled

var (
	errMode     = errors.New("expected exactly one supported --mode")
	errDisabled = errors.New("upgrade execution disabled in this build")
	errLocalEn  = errors.New("local enablement credential check failed")
)

// Production fixed paths (package variables so tests can redirect to t.TempDir()
// without ever writing to host /etc/daepulse or /usr/libexec).
var (
	enablementFilePath = upgrade.ProductionEnablementPath
	upgraderBinPath    = upgrade.EnablementTargetUpgraderPath
	upgraderInitPath   = upgrade.EnablementTargetInitPath
	checkEnablementFn  = func() error {
		_, err := upgrade.CheckLocalEnablement(enablementFilePath, upgraderBinPath, upgraderInitPath, 0, 0)
		return err
	}
)

type controller interface {
	Apply() error
	Rollback() error
	Recover() error
	Run() error
	ClearManualFailure() error
}

func parseMode(args []string) (string, error) {
	if len(args) != 1 || !strings.HasPrefix(args[0], "--mode=") {
		return "", errMode
	}
	mode := strings.TrimPrefix(args[0], "--mode=")
	switch mode {
	case "apply", "rollback", "boot-recover", "run", "clear-manual-failure":
	default:
		return "", errMode
	}
	return mode, nil
}

func dispatch(args []string, sandbox controller) error {
	mode, err := parseMode(args)
	if err != nil {
		return err
	}
	if sandbox == nil {
		return errDisabled
	}
	switch mode {
	case "apply":
		return sandbox.Apply()
	case "rollback":
		return sandbox.Rollback()
	case "boot-recover":
		return sandbox.Recover()
	case "run":
		return sandbox.Run()
	default:
		return sandbox.ClearManualFailure()
	}
}

// Keep validation available while production execution is compiled out.
func production(args []string) error {
	if _, err := parseMode(args); err != nil {
		return err
	}
	if !platformExecEnabled {
		return errDisabled
	}
	// Platform capability is enabled (linux/arm64 non-harness build). Local device
	// admission still requires a valid root-only enablement credential bound to the
	// current on-disk upgrader binary + init script SHA-256. Missing/invalid credential
	// fails closed non-zero BEFORE touching state/vault or dispatching a worker.
	if err := checkEnablementFn(); err != nil {
		return fmt.Errorf("%w: %v", errLocalEn, err)
	}
	return dispatch(args, nil)
}
