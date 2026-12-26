//go:build !linux

package quality

import "syscall"

func setDSCPControl(_ int) func(network, address string, c syscall.RawConn) error {
	return nil
}
