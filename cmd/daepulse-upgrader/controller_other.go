//go:build !linux && !daepulse_vm_harness

package main

func init() {
	newProdControllerFn = func() (controller, error) {
		return nil, errDisabled
	}
}
