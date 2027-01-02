//go:build linux && !daepulse_vm_harness

package server

import (
	"net/http"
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

type prodServerController struct {
	// armed is installed by Server.routes for production builds; it closes the
	// writer gate middleware immediately after takeover/ACK and before 202 is
	// flushed, without blocking on in-flight writers.
	armed func()
}

func (prodServerController) status(string) upgradeStatus {
	mc := upgrade.NewProdMachineController(upgrade.DefaultProductionPaths())
	st, err := mc.SnapshotRO()
	if err != nil {
		return upgradeStatus{Phase: "unknown", From: Version}
	}
	return upgradeStatus{Phase: st.Phase, Job: st.Job, From: st.From, To: st.To}
}

// acceptProduction is the real production admission path: UpgradeGate ticket +
// readBundle raw material + P/R signature verification + signed 0.4.0 floor +
// D6 recheck + machine.admit state machine and S95/procd worker launch.
func (p prodServerController) acceptProduction(w http.ResponseWriter, r *http.Request, job, action, target, session string, parts map[string][]byte, checkEnablement func() error) upgrade.ProdAdmitResult {
	return p.acceptProductionWithReserve(w, r, job, action, target, session, parts, checkEnablement, nil)
}

func (p prodServerController) acceptProductionWithReserve(w http.ResponseWriter, r *http.Request, job, action, target, session string, parts map[string][]byte, checkEnablement func() error, reserve func() (bool, error)) upgrade.ProdAdmitResult {
	paths := prodVaultCleanIdlePaths()
	mc := upgrade.NewProdMachineController(paths)
	reqAction := action
	if action == "offline" {
		reqAction = "upgrade"
	}
	req := upgrade.ProdAdmitRequest{
		Job: reqActionJob(job), Action: reqAction, Target: target, Session: session,
		Origin: r.Header.Get("Origin"), Authenticated: upgradeRequestAuthenticated(r), OriginOK: sameOrigin(r),
		OnArmed: p.armed, CheckEnablement: checkEnablement, ReserveJournal: reserve,
	}
	if action == "offline" {
		req.Parts = parts
	}
	return mc.AdmitProduction(r.Context(), w, req)
}

func reqActionJob(job string) string { return job }

// wireUpgradeWriterGate installs the server's non-blocking writer gate close
// callback on the production admission controller only in production builds.
func wireUpgradeWriterGate(a *upgradeAPI, closeGate func()) {
	if a == nil || closeGate == nil {
		return
	}
	if pc, ok := a.controller.(prodServerController); ok {
		pc.armed = closeGate
		a.controller = pc
	}
}
