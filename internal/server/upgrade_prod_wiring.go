//go:build !daepulse_vm_harness

package server

import (
	"github.com/sevenhi/daepulse/internal/upgrade"
)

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

func (prodServerController) accept(job, action, target string, parts map[string][]byte) bool {
	// Fresh admission requires the full signed panel proof + gate token bound to
	// the live process (machine.admit); bare accept without those proof artifacts
	// refuses safely so no unverified job is persisted or launched.
	return false
}
