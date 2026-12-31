//go:build daepulse_vm_harness && linux

package upgrade

import "testing"

func TestVMParseProcStatCommWithParen(t *testing.T) {
	comm, ticks, err := VMParseProcStat("123 (daepulse) worker) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 999")
	if err != nil || comm != "daepulse) worker" || ticks != 999 {
		t.Fatalf("got comm=%q ticks=%d err=%v", comm, ticks, err)
	}
}
