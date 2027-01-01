//go:build linux && !daepulse_vm_harness

package server

import (
	"os"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

func syscallGeteuid() int { return os.Geteuid() }

// prodVaultCleanIdlePaths returns the vault paths probed for clean-idle status.
// Overridden only in unit tests to point at a temporary vault directory.
var prodVaultCleanIdlePaths = upgrade.DefaultProductionPaths

func init() {
	prodVaultCleanIdleProbeFn = func() bool {
		mc := upgrade.NewProdMachineController(prodVaultCleanIdlePaths())
		st, err := mc.SnapshotRO()
		// Strictly require vault to explicitly exist and load cleanly to idle
		// with empty job and no manual seal (missing/unreadable vault -> false).
		return err == nil && st.Phase == "idle" && st.Job == ""
	}
}

// productionJournalOpener opens an existing strict operations.json via
// ProductionOpsStore (Load/SaveNext) without ever creating or initializing it
// at startup. Tests override the directory/uid through productionOpsTestDir.
var productionOpsTestDir string

func openProductionOpsJournalStore() (*ProductionOpsStore, error) {
	if productionOpsTestDir != "" {
		return OpenOpsStoreAt(productionOpsTestDir, uint32(syscallGeteuid()))
	}
	return OpenProductionOpsStore()
}

// buildProductionUpgradeAPI wires the production upgrade API for non-harness
// builds. On linux/arm64 (UpgradeExecutionEnabled=true) controller is non-nil so
// anonymous requests hit 401 (mountUpgrade) and authenticated write requests
// hit the local enablement check (503 ERR_LOCAL_ENABLEMENT_REQUIRED) before any
// trust-anchor / controller==nil short-circuit. Neither controller nor server.New
// creates any file, directory, operations.json or vault at startup.
func buildProductionUpgradeAPI() *upgradeAPI {
	return &upgradeAPI{
		enabled:    platformExecutionEnabled,
		trusted:    upgrade.TrustAnchorConfigured(),
		controller: prodServerController{},
		journal:    &operationStore{prodOpen: openProductionOpsJournalStore},
	}
}

type prodServerController struct{}

func (prodServerController) status(string) upgradeStatus {
	mc := upgrade.NewProdMachineController(upgrade.DefaultProductionPaths())
	st, err := mc.SnapshotRO()
	if err != nil {
		return upgradeStatus{Phase: "unknown", From: Version}
	}
	return upgradeStatus{Phase: st.Phase, Job: st.Job, From: st.From, To: st.To}
}

// accept is intentionally FALSE in A2-2 transitional wiring: fresh business
// admission from the panel is NOT yet connected to machine.admit (which needs
// signed proof + gate token). With production journal wired, upgrade.go records
// the rejected attempt as `aborted_rejected` in operations.json (keeping the ID
// in phases for anti-replay, marking phase finished so busy is released) and
// returns HTTP 409 (zero 202). If journal persistence fails it returns 503 and
// never leaves a stuck `preparing` placeholder.
func (prodServerController) accept(job, action, target string, parts map[string][]byte) bool {
	return false
}
