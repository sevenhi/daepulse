//go:build linux

package quality

import "syscall"

func setDSCPControl(dscp int) func(network, address string, c syscall.RawConn) error {
	if dscp <= 0 {
		return nil
	}
	tos := (dscp & 0x3f) << 2
	return func(network, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if network == "tcp6" || network == "udp6" {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, tos)
			} else {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, tos)
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}
