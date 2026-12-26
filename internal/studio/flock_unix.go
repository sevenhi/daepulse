//go:build unix

package studio

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// acquireLocalLock takes an advisory exclusive cross-process file lock with a bounded retry.
func acquireLocalLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("配置正被另一进程修改，请稍后重试")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
