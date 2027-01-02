// Command daepulse-upgrader runs the OpenWrt upgrade/recovery state machine.
package main

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

// UpgradeExecutionEnabled is defined per build target in execution_*.go.
// platformExecEnabled mirrors it; tests on amd64 may set it true to exercise the
// arm64 local-enablement gate without touching host filesystem paths.
var platformExecEnabled = UpgradeExecutionEnabled
var productionIdentifier = regexp.MustCompile("^[0-9a-f]{32}$")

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
	// newProdControllerFn constructs the real vault/machine controller. Defined
	// in controller_prod.go for !daepulse_vm_harness builds; tests may override.
	newProdControllerFn func() (controller, error)
)

type controller interface {
	Apply() error
	Rollback() error
	Recover() error
	Run() error
	ClearManualFailure() error
}

// inFlightInspector is optionally implemented by the production controller to
// decide whether --mode=run is recovering an existing on-disk in-flight job
// (which must NOT be blocked by a missing enablement.json) or starting new work.
type inFlightInspector interface {
	matchesInFlight(job, nonce string) (bool, error)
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

// parseProductionArgs accepts --mode=X plus optional --job/--nonce (both
// `--flag=value` and two-token `--flag value` forms). Identity flags are
// allowed for --mode=run and --mode=boot-recover; --mode=clear-manual-failure
// REQUIRES an explicit full 32-hex --job matching the failed operation (missing
// or malformed values are rejected). Any other flag/positional is errMode.
func parseProductionArgs(args []string) (mode, job, nonce string, err error) {
	modeSeen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--mode="):
			if modeSeen || len(a) <= len("--mode=") {
				return "", "", "", errMode
			}
			modeSeen = true
			mode = strings.TrimPrefix(a, "--mode=")
			switch mode {
			case "apply", "rollback", "boot-recover", "run", "clear-manual-failure":
			default:
				return "", "", "", errMode
			}
		case a == "--mode":
			return "", "", "", errMode
		case strings.HasPrefix(a, "--job="):
			if job != "" || len(a) <= len("--job=") {
				return "", "", "", errMode
			}
			job = strings.TrimPrefix(a, "--job=")
		case a == "--job":
			if job != "" || i+1 >= len(args) || args[i+1] == "" {
				return "", "", "", errMode
			}
			i++
			job = args[i]
		case strings.HasPrefix(a, "--nonce="):
			if nonce != "" || len(a) <= len("--nonce=") {
				return "", "", "", errMode
			}
			nonce = strings.TrimPrefix(a, "--nonce=")
		case a == "--nonce":
			if nonce != "" || i+1 >= len(args) || args[i+1] == "" {
				return "", "", "", errMode
			}
			i++
			nonce = args[i]
		default:
			return "", "", "", errMode
		}
	}
	if !modeSeen {
		return "", "", "", errMode
	}
	// Identity flags: optional on run/boot-recover, never on apply/rollback.
	if (job != "" || nonce != "") && mode != "run" && mode != "boot-recover" && mode != "clear-manual-failure" {
		return "", "", "", errMode
	}
	if job != "" && !productionIdentifier.MatchString(job) {
		return "", "", "", errMode
	}
	if nonce != "" && !productionIdentifier.MatchString(nonce) {
		return "", "", "", errMode
	}
	if mode == "clear-manual-failure" {
		// Mandatory expected failed job; no nonce (only failed_manual_required
		// job identity may be released).
		if job == "" || nonce != "" {
			return "", "", "", errMode
		}
	}
	return mode, job, nonce, nil
}

// boundJobController is optionally implemented by the production controller to
// receive the exact CLI --job / --nonce for strict on-disk identity matching.
type boundJobController interface {
	setBoundIdentity(job, nonce string)
}

// runModeWithIdentity binds job/nonce on controllers that support it, then
// dispatches the requested mode to its corresponding method (no args mutation).
func runModeWithIdentity(mode, job, nonce string, sandbox controller) error {
	if sandbox == nil {
		return errDisabled
	}
	if bc, ok := sandbox.(boundJobController); ok {
		bc.setBoundIdentity(job, nonce)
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

// production separates NEW business admission from EXISTING task recovery:
//   - boot-recover and clear-manual-failure NEVER check enablement.json and
//     dispatch directly to the production controller's recovery paths (an
//     untrusted in-flight job transitions to failed_manual_required per the
//     state-machine contract rather than failing closed on missing credential).
//   - --mode=run with an on-disk armed/in-flight job matching --job/--nonce also
//     runs recovery WITHOUT enablement.json. A fresh run (no matching in-flight
//     job) and apply/rollback (new business writes) MUST pass enablement.json
//     BEFORE touching state/vault or constructing a worker admission.
func production(args []string) error {
	mode, job, nonce, err := parseProductionArgs(args)
	if err != nil {
		return errMode
	}
	if !platformExecEnabled {
		return errDisabled
	}

	// Pure recovery / manual-clear entry points bypass enablement.json entirely.
	if mode == "boot-recover" || mode == "clear-manual-failure" {
		c, err := newProdControllerFn()
		if err != nil {
			return err
		}
		return runModeWithIdentity(mode, job, nonce, c)
	}

	// In-flight --mode=run recovery: if disk already has an armed/in-flight job
	// matching --job/--nonce, recover it without enablement.json.
	if mode == "run" {
		c, err := newProdControllerFn()
		if err != nil {
			return err
		}
		inFlight := false
		if insp, ok := c.(inFlightInspector); ok {
			inFlight, err = insp.matchesInFlight(job, nonce)
			if err != nil {
				return err
			}
		}
		if inFlight {
			return runModeWithIdentity(mode, job, nonce, c)
		}
		// Fresh run: fall through to strict enablement check.
		if err := checkEnablementFn(); err != nil {
			return fmt.Errorf("%w: %v", errLocalEn, err)
		}
		return runModeWithIdentity(mode, job, nonce, c)
	}

	// Fresh business write (apply / rollback): enablement gate FIRST, zero
	// state/disk touch before passing. Controller was NOT constructed yet here.
	if err := checkEnablementFn(); err != nil {
		return fmt.Errorf("%w: %v", errLocalEn, err)
	}
	c, err := newProdControllerFn()
	if err != nil {
		return err
	}
	return runModeWithIdentity(mode, job, nonce, c)
}
