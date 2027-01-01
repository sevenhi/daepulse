//go:build !linux

package upgrade

import "errors"

const (
	ProductionEnablementPath     = "/etc/daepulse/upgrade/enablement.json"
	EnablementTargetUpgraderPath = "/usr/libexec/daepulse-upgrader"
	EnablementTargetInitPath     = "/etc/init.d/daepulse-upgrader"
)

var ErrLocalEnablement = errors.New("local enablement credential invalid or target SHA mismatch (fail-closed)")

var ErrLocalEnablementUnsupported = errors.New("local enablement check unsupported on this platform (fail-closed)")

type LocalEnablement struct {
	Schema       int    `json:"schema"`
	InstallID    string `json:"install_id"`
	UpgraderSHA  string `json:"upgrader_sha256"`
	UpgraderInit string `json:"upgrader_init_sha256"`
}

// CheckLocalEnablement fails closed on non-Linux platforms.
func CheckLocalEnablement(credPath, upgraderBinPath, initScriptPath string, wantUID, wantGID uint32) (LocalEnablement, error) {
	return LocalEnablement{}, ErrLocalEnablementUnsupported
}
