package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPolicyBackupMetadataRequiresImmediateCopy(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	bdir, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer bdir.Close()
	content := []byte(`{"mode":"protected"}`)
	doc := policyEvidence{
		Before: policySnapshot{
			Present: true, Rel: policyRel, SHA256: shaHex(content), Size: int64(len(content)),
		},
		BackupFile: policyBackupFile, BackupSHA256: shaHex(content), BackupMode: permReadOnly,
	}
	if err := writePolicyEvidence(bdir, doc); err != nil {
		t.Fatal(err)
	}
	if err := verifyReadOnlyPolicyBackup(bdir); !errors.Is(err, ErrFingerprint) {
		t.Fatalf("missing policy-backup.json with backup metadata must fail ErrFingerprint, got %v", err)
	}
	// A partial metadata record must also fail closed.
	for _, partial := range []policyEvidence{
		{Before: doc.Before, BackupFile: policyBackupFile},
		{Before: doc.Before, BackupSHA256: doc.Before.SHA256},
		{Before: doc.Before, BackupMode: permReadOnly},
	} {
		if err := writePolicyEvidence(bdir, partial); err != nil {
			t.Fatal(err)
		}
		if err := verifyReadOnlyPolicyBackup(bdir); !errors.Is(err, ErrFingerprint) {
			t.Fatalf("partial backup metadata %+v must fail ErrFingerprint, got %v", partial, err)
		}
	}
	if err := writePolicyEvidence(bdir, doc); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, policyBackupFile)
	if err := os.WriteFile(p, content, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0400); err != nil {
		t.Fatal(err)
	}
	if err := verifyReadOnlyPolicyBackup(bdir); err != nil {
		t.Fatalf("complete read-only backup should verify: %v", err)
	}
}

func TestTargetSHAOpenatNoFollowNonBlockingOnFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "target"), 0600); err != nil {
		t.Fatal(err)
	}
	pdir, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer pdir.Close()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := targetSHAOpenatNoFollow(pdir, "target")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnsafeTarget) {
			t.Fatalf("FIFO target must fail ErrUnsafeTarget, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("targetSHAOpenatNoFollow blocked opening FIFO (missing O_NONBLOCK)")
	}
}

func TestStatfsAbnormalCountsBlockRoundingAndDataMount(t *testing.T) {
	if err := validateStatfsCounts(0, 1); err == nil {
		t.Fatal("Files=0,Ffree>0 must be rejected")
	}
	if err := validateStatfsCounts(0, 0); err != nil {
		t.Fatalf("empty filesystem counters should be accepted: %v", err)
	}
	if err := validateStatfsCounts(10, 5); err != nil {
		t.Fatalf("normal counters should be accepted: %v", err)
	}
	if got := roundUpBlock(1, 4096); got != 4096 {
		t.Fatalf("roundUpBlock(1,4096)=%d", got)
	}
	if got := roundUpBlock(4096, 4096); got != 4096 {
		t.Fatalf("roundUpBlock(4096,4096)=%d", got)
	}
	if got := roundUpBlock(4097, 4096); got != 8192 {
		t.Fatalf("roundUpBlock(4097,4096)=%d", got)
	}

	oldLookup := capacityLookupFn
	defer func() { capacityLookupFn = oldLookup }()
	capacityLookupFn = func(path string) (filesystemCapacity, error) {
		return filesystemCapacity{Path: path, Dev: 7, BlockSize: 4096, AvailBytes: 5000, AvailInodes: 10}, nil
	}
	if err := preflightCapacityDemands([]capacityDemand{{Path: "/x", Bytes: 1, Inodes: 1}}); err != nil {
		t.Fatalf("rounded 1 byte to 4096 should fit 5000 avail: %v", err)
	}
	if err := preflightCapacityDemands([]capacityDemand{{Path: "/x", Bytes: 4097, Inodes: 1}}); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("4097 bytes rounds to 8192 and must fail, got %v", err)
	}

	effectiveData := "/etc/daepulse"
	demands := rollbackCapacityDemandsForLayouts("/usr/bin", effectiveData, 11, 100, 2, 200, 3)
	var legacy, data *capacityDemand
	for i := range demands {
		switch demands[i].Path {
		case effectiveData:
			if demands[i].Bytes == 100 {
				legacy = &demands[i]
			}
		case filepath.Join(effectiveData, stateLayoutData):
			if demands[i].Bytes == 200 {
				data = &demands[i]
			}
		}
	}
	if legacy == nil || data == nil {
		t.Fatalf("legacy/data demands not split onto separate mounts: %+v", demands)
	}
	entries := map[string]stateFileEntry{
		"state.json":                 {Layout: stateLayoutLegacy, Size: 10},
		filepath.Join("data", "x"):   {Layout: stateLayoutData, Size: 20},
		"quality/policy.json":        {Layout: stateLayoutLegacy, Size: 30},
		filepath.Join("data", "y"):   {Layout: stateLayoutData, Size: 0},
		filepath.Join("data", "run"): {Layout: stateLayoutData, Size: 1},
	}
	lb, li, db, di, pb, pi := stateEntriesCapacityUsageByLayout(entries)
	if lb != 10 || db != 21 || pb != 30 || li == 0 || di == 0 || pi != 1 {
		t.Fatalf("layout capacity split mismatch: lb=%d li=%d db=%d di=%d pb=%d pi=%d", lb, li, db, di, pb, pi)
	}
}
