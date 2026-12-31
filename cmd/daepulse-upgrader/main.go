// Command daepulse-upgrader validates the offline CLI contract only.
// No production service adapter, path selector or enable switch is linked.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const UpgradeExecutionEnabled = false

var (
	errMode     = errors.New("expected exactly one supported --mode")
	errDisabled = errors.New("upgrade execution disabled in this build")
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
	if !UpgradeExecutionEnabled {
		return errDisabled
	}
	return dispatch(args, nil)
}

func main() {
	if err := production(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
