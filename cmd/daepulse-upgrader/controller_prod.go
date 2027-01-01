//go:build !daepulse_vm_harness

package main

import (
	"context"
	"errors"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

func init() {
	newProdControllerFn = func() (controller, error) {
		return &prodVaultController{mc: upgrade.NewProdMachineController(upgrade.DefaultProductionPaths())}, nil
	}
}

// prodVaultController adapts upgrade.ProdMachineController to the narrow
// controller interface dispatched by production(). Apply/Run without an
// in-flight job return explicit admission-required errors (new jobs must
// enter via the authenticated server admit path, never bare CLI apply).
type prodVaultController struct {
	mc *upgrade.ProdMachineController
}

func (p *prodVaultController) matchesInFlight(job, nonce string) (bool, error) {
	// For --mode=run: an existing non-open phase counts as in-flight only when
	// it is one of the active worker phases (armed/preparing/prepared/switching/
	// verifying/rolling_back/rollback_verifying/boot_recovering). Idle, terminal
	// and manual phases are NOT in-flight new work.
	ok, st, err := p.mc.HasInFlightJob("", "")
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	// Match explicit job if provided via CLI arg.
	if job != "" && st.Job != job {
		return false, nil
	}
	return true, nil
}

func (p *prodVaultController) Apply() error {
	return errors.New("new upgrade admission must be initiated through the authenticated panel controller")
}

func (p *prodVaultController) Rollback() error {
	// CLI --mode=rollback is a recovery of a verified backup for an existing
	// failed/manual job; drive machine recovery which rolls back when owned.
	_, _, err := p.mc.RecoverInFlight(context.Background(), "", "", 60*time.Second)
	return err
}

func (p *prodVaultController) Recover() error {
	_, _, err := p.mc.RecoverInFlight(context.Background(), "", "", 60*time.Second)
	return err
}

func (p *prodVaultController) Run() error {
	_, _, err := p.mc.RunJob(context.Background(), "", "", 60*time.Second)
	return err
}

func (p *prodVaultController) ClearManualFailure() error {
	return p.mc.ClearManualFailure()
}
