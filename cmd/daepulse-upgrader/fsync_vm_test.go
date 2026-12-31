//go:build daepulse_vm_harness && linux

package main

import (
	"testing"
)

func TestFsyncVaultStrict(t *testing.T) {
	d := t.TempDir()
	if err := fsyncVaultStrict(d); err != nil {
		t.Fatalf("expected success on real tmpfs/ext4 dir, got %v", err)
	}
	// /proc/sys does not support directory fsync (EINVAL) -> must return error.
	if err := fsyncVaultStrict("/proc/sys"); err == nil {
		t.Fatal("expected fsync error on /proc/sys to propagate, got nil")
	}
	// Nonexistent directory -> open error must propagate.
	if err := fsyncVaultStrict(d + "/does-not-exist"); err == nil {
		t.Fatal("expected open error for nonexistent dir, got nil")
	}
}
