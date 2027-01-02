//go:build linux && !daepulse_vm_harness

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

func init() {
	// Production (non-test) binds CLOCK_BOOTTIME + boot_id monotonic hooks once.
	upgrade.BindProductionMonotonicHooks()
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

	mu    sync.Mutex
	job   string
	nonce string
}

func (p *prodVaultController) setBoundIdentity(job, nonce string) {
	p.mu.Lock()
	p.job, p.nonce = job, nonce
	p.mu.Unlock()
}

func (p *prodVaultController) bound() (string, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.job, p.nonce
}

func (p *prodVaultController) matchesInFlight(job, nonce string) (bool, error) {
	p.setBoundIdentity(job, nonce)
	// Strict identity check against on-disk armed/in-flight job:
	// - if --job is supplied, it must equal on-disk Job exactly (mismatch -> false,
	//   so the run is treated as fresh admission and cannot hijack recovery);
	// - if --nonce is supplied, nonce must match too (HasInFlightJob checks it).
	ok, _, err := p.mc.HasInFlightMatching("", job, nonce)
	return ok, err
}

func (p *prodVaultController) Apply() error {
	return errors.New("new upgrade admission must be initiated through the authenticated panel controller")
}

func (p *prodVaultController) Rollback() error {
	job, nonce := p.bound()
	_, _, err := p.mc.RecoverInFlight(context.Background(), job, nonce, 60*time.Second)
	return err
}

func (p *prodVaultController) Recover() error {
	job, nonce := p.bound()
	// boot-recover: if --job or --nonce specified it must match the on-disk
	// in-flight identity exactly; otherwise recover the single on-disk in-flight
	// job (recovering the wrong job is refused by exact identity comparison).
	_, _, err := p.mc.RecoverInFlight(context.Background(), job, nonce, 60*time.Second)
	return err
}

func (p *prodVaultController) Run() error {
	job, nonce := p.bound()
	// For --mode=run (called ONLY after enablement passed when fresh, or after
	// matchesInFlight succeeded for in-flight recovery): recover the exact
	// matching job. RunJob refuses when no matching in-flight job exists.
	_, _, err := p.mc.RunJob(context.Background(), job, nonce, 60*time.Second)
	return err
}

// opsManualClearDir (overridable in tests) points at the strict production
// operations.json directory (default /etc/daepulse/upgrade).
var opsManualClearDir = "/etc/daepulse/upgrade"

func (p *prodVaultController) ClearManualFailure() error {
	job, _ := p.bound()
	if job == "" {
		return errors.New("clear-manual-failure requires explicit --job=<32hex>")
	}
	if err := p.mc.ClearManualFailureForJob(job); err != nil {
		return err
	}
	// After vault manual failure is durably cleared, also release the persisted
	// operations.json failed_manual_required lock for the SAME job only (same
	// operations.lock inode as the panel); unrelated failures are never cleared.
	if err := upgrade.ClearOpsManualFailureAt(opsManualClearDir, uint32(os.Geteuid()), job); err != nil {
		return fmt.Errorf("vault manual failure cleared, but operations.json unlock failed for job %s: %w", job, err)
	}
	return nil
}
