// Command daepulse-first-install is the standalone static device-side atomic
// installer/rollback helper for MT6000 first installation. It has NO build tags
// (no daepulse_vm_harness), never imports internal/vmharness, never execs or
// depends on /usr/libexec/daepulse-upgrader, and performs all writes via pinned
// dirfd O_NOFOLLOW + fsync + renameat primitives from internal/upgrade.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

const (
	backupDirName = ".daepulse-first-install-backup"
	modeInspect   = "inspect"
	modeVerify    = "verify"
	modeInstall   = "install"
	modeRollback  = "rollback"
)

var ErrDryRunOnly = errors.New("write mode requires explicit --confirm-target equal to --target and --expected-sha256")

func shaHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func main() {
	mode := flag.String("mode", modeInspect, "inspect|verify|install|rollback")
	target := flag.String("target", "", "absolute path of target file (e.g. /usr/bin/daepulse)")
	src := flag.String("src", "", "absolute path of source payload (install only)")
	backupDir := flag.String("backup-dir", "", "protected backup directory (default <target-dir>/.daepulse-first-install-backup)")
	expectedSHA := flag.String("expected-sha256", "", "expected hex sha256 of new or backup payload")
	confirm := flag.String("confirm-target", "", "explicit confirmation: must equal target path for install/rollback")
	rootPrefix := flag.String("root", "", "test root prefix prepended to paths (used for non-destructive staging/tests)")
	flag.Parse()

	code, err := run(*mode, *target, *src, *backupDir, *expectedSHA, *confirm, *rootPrefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
	}
	os.Exit(code)
}

// run executes inspect/verify/install/rollback and returns (exitCode, error).
// Default inspect/verify are strictly read-only and never write any file.
func run(mode, target, src, backupDir, expectedSHA, confirm, rootPrefix string) (int, error) {
	if target == "" || !filepath.IsAbs(target) {
		return 64, errors.New("--target must be an absolute path")
	}
	target = filepath.Clean(target)
	if strings.Contains(target, "..") {
		return 64, errors.New("--target must not contain ..")
	}
	effectiveTarget := target
	if rootPrefix != "" {
		rootClean := filepath.Clean(rootPrefix)
		if rootClean == "/" || !filepath.IsAbs(rootClean) {
			return 64, errors.New("--root must be an absolute non-root directory")
		}
		effectiveTarget = filepath.Join(rootClean, target)
	}

	switch mode {
	case modeInspect, modeVerify:
		// Strictly read-only inspection (no state writes, no lock files).
		b, _, err := readFileAtPathRO(effectiveTarget, 64<<20)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) && mode == modeInspect {
				fmt.Printf("target=%s exists=false\n", target)
				return 0, nil
			}
			return 1, err
		}
		sum := shaHex(b)
		fmt.Printf("target=%s exists=true size=%d sha256=%s\n", target, len(b), sum)
		if mode == modeVerify && expectedSHA != "" && !strings.EqualFold(sum, expectedSHA) {
			return 1, errors.New("sha256 mismatch")
		}
		return 0, nil

	case modeInstall, modeRollback:
		if confirm != target {
			return 64, ErrDryRunOnly
		}
		if expectedSHA == "" || len(expectedSHA) != 64 {
			return 64, errors.New("--expected-sha256 (64 hex chars) is required for writes")
		}
	default:
		return 64, fmt.Errorf("unsupported --mode %q", mode)
	}

	parentDir := filepath.Dir(effectiveTarget)
	pdir, err := upgrade.OpenDirWalkNoFollow(parentDir, 0700, 0755)
	if err != nil {
		return 1, fmt.Errorf("open target dir safely: %w", err)
	}
	defer pdir.Close()

	if mode == modeInstall {
		if src == "" {
			return 64, errors.New("--src is required for install")
		}
		payload, _, err := readFileAtPathRO(src, 64<<20)
		if err != nil {
			return 1, fmt.Errorf("read src: %w", err)
		}
		sum := shaHex(payload)
		if !strings.EqualFold(sum, expectedSHA) {
			return 1, fmt.Errorf("src sha256 %s != expected %s", sum, expectedSHA)
		}
		bdir, err := upgrade.MkdirAtDir(pdir, backupDirName, 0700)
		if err != nil {
			return 1, fmt.Errorf("open backup dir: %w", err)
		}
		defer bdir.Close()

		oldBytes, _, oldErr := upgrade.ReadFileAtNoFollowAnyUID(pdir, filepath.Base(effectiveTarget), 64<<20)
		if oldErr == nil {
			oldSum := shaHex(oldBytes)
			bakName := "target-" + oldSum
			if err := upgrade.AtomicInstallAt(bdir, bakName, oldBytes, 0700); err != nil {
				return 1, fmt.Errorf("write backup: %w", err)
			}
			if err := upgrade.FsyncDir(bdir); err != nil {
				return 1, err
			}
			fmt.Printf("backup_sha256=%s\n", oldSum)
		} else if !errors.Is(oldErr, syscall.ENOENT) {
			return 1, fmt.Errorf("cannot back up existing target: %w", oldErr)
		}
		if err := upgrade.AtomicInstallAt(pdir, filepath.Base(effectiveTarget), payload, 0755); err != nil {
			return 1, fmt.Errorf("atomic install: %w", err)
		}
		fmt.Printf("installed=%s sha256=%s\n", target, sum)
		return 0, nil
	}

	// modeRollback: restore directly from local protected backup WITHOUT ever
	// calling, opening or depending on /usr/libexec/daepulse-upgrader.
	bdir, err := upgrade.OpenDirAt(pdir, backupDirName)
	if err != nil {
		return 1, fmt.Errorf("open backup dir: %w", err)
	}
	defer bdir.Close()
	bakName := "target-" + strings.ToLower(expectedSHA)
	backupBytes, _, err := upgrade.ReadFileAtNoFollowAnyUID(bdir, bakName, 64<<20)
	if err != nil {
		return 1, fmt.Errorf("read verified backup %s: %w", bakName, err)
	}
	if !strings.EqualFold(shaHex(backupBytes), expectedSHA) {
		return 1, errors.New("backup content sha256 mismatch")
	}
	if err := upgrade.AtomicInstallAt(pdir, filepath.Base(effectiveTarget), backupBytes, 0755); err != nil {
		return 1, fmt.Errorf("atomic restore: %w", err)
	}
	fmt.Printf("rolled_back=%s sha256=%s (upgrader binary not used)\n", target, expectedSHA)
	return 0, nil
}

func readFileAtPathRO(path string, max int64) ([]byte, uint32, error) {
	dir, err := upgrade.OpenDirWalkNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, 0, err
	}
	defer dir.Close()
	return upgrade.ReadFileAtNoFollowAnyUID(dir, filepath.Base(path), max)
}

var _ io.Reader = (*os.File)(nil)
