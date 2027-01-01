//go:build linux

package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// ClearOpsManualFailureAt unlocks failed_manual_required entries in the strict
// production operations.json at dirPath (0700, wantUID) by atomically mapping
// them to aborted_recovered while KEEPING every operation ID in phases (so
// anti-replay of the old ID stays blocked). It acquires the SAME sibling
// operations.lock (LOCK_EX with bounded 2s non-blocking retry) used by the panel
// ProductionOpsStore so CLI clear-manual-failure and panel writers serialize on
// one inode without lost updates. Missing operations.json (ENOENT) is a no-op
// (never created). Corrupt/unsafe state or lock timeout returns an error.
func ClearOpsManualFailureAt(dirPath string, wantUID uint32) error {
	dir, err := OpenChainDirUID(dirPath, 0700, wantUID)
	if err != nil {
		return err
	}
	defer dir.Close()

	fd, err := syscall.Openat(int(dir.Fd()), "operations.lock", syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	lf := os.NewFile(uintptr(fd), "operations.lock")
	defer func() {
		_ = syscall.Flock(int(fd), syscall.LOCK_UN)
		_ = lf.Close()
	}()
	var lst syscall.Stat_t
	if syscall.Fstat(fd, &lst) != nil || lst.Mode&syscall.S_IFMT != syscall.S_IFREG || lst.Nlink != 1 || uint32(lst.Uid) != wantUID {
		return ErrUnsafeFS
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			return err
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("operations.lock timeout clearing manual failure")
		}
		time.Sleep(10 * time.Millisecond)
	}

	raw, rerr := ReadFileAtNoFollow(dir, "operations.json", 4<<20, wantUID, 0600)
	if rerr != nil {
		if errors.Is(rerr, syscall.ENOENT) {
			return nil
		}
		return rerr
	}
	var doc struct {
		Seq    uint64            `json:"seq"`
		Phases map[string]string `json:"phases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Phases == nil {
		return fmt.Errorf("operations.json corrupt: %w", err)
	}
	changed := false
	for k, v := range doc.Phases {
		if v == "failed_manual_required" {
			doc.Phases[k] = "aborted_recovered"
			changed = true
		}
	}
	if !changed {
		return nil
	}
	doc.Seq++
	out, merr := json.Marshal(doc)
	if merr != nil {
		return merr
	}
	if err := AtomicInstallAt(dir, "operations.json", out, 0600); err != nil {
		return err
	}
	return FsyncDir(dir)
}
