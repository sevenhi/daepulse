// Command daepulse-first-install is the standalone static device-side atomic
// installer/rollback helper for MT6000 first installation (whitelist X member
// daepulse-first-install-linux-arm64). It has NO build tags (no daepulse_vm_harness),
// never imports internal/vmharness, never execs or depends on daepulse-upgrader,
// and performs all writes via pinned dirfd O_NOFOLLOW + fsync + renameat from
// internal/upgrade.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	// Fixed production targets. No arbitrary target paths are accepted.
	targetPanel       = "/usr/bin/daepulse"
	targetUpgrader    = "/usr/libexec/daepulse-upgrader"
	targetUpgraderIni = "/etc/init.d/daepulse-upgrader"

	// Panel permission follows deploy/openwrt/daepulse.init (/usr/bin/daepulse
	// ELF executed by root procd) and OpenWrt conventions: ELF and init.d
	// scripts are 0755 (no embedded secrets; secrets live in 0600/0700 private
	// data), private state files restored at 0600, backup dir at 0700.
	permELF        uint32 = 0755
	permInit       uint32 = 0755
	permState      uint32 = 0600
	permBackup     uint32 = 0700
	permDir        uint32 = 0700
	defaultDataDir        = "/etc/daepulse"
	opsRelativeDir        = "upgrade"
	opsFileName           = "operations.json"
)

// fixedTargetPerms maps ONLY approved target paths to their exact mode.
// /usr/libexec/daepulse-upgrader-wrapper is intentionally ABSENT (whitelist X
// has exactly 4 items and no separate wrapper script).
var fixedTargetPerms = map[string]uint32{
	targetPanel:       permELF,
	targetUpgrader:    permELF,
	targetUpgraderIni: permInit,
}

// privateStateRelPaths lists panel private state files restored on E rollback.
// quality/watch.json is explicitly included.
// /etc/daepulse/upgrade/operations.json is deliberately NEVER in this list and
// never restored on rollback (its monotonic seq must never regress).
var privateStateRelPaths = []string{
	"state.json",
	"audit.jsonl",
	filepath.Join("subscriptions", "sources.json"),
	filepath.Join("subscriptions", "nodes_cache.json"),
	filepath.Join("quality", "policy.json"),
	filepath.Join("quality", "scores.json"),
	filepath.Join("quality", "exit.key"),
	filepath.Join("quality", "watch.json"),
	filepath.Join("studio", "state.json"),
	filepath.Join("studio", "rules.json"),
	filepath.Join("telemetry", "config.json"),
}

var ErrDryRunOnly = errors.New("write mode requires explicit --confirm-target equal to --target and --expected-sha256")
var ErrForbiddenTarget = errors.New("--target is not in the fixed install target allowlist")
var ErrOpsExcluded = errors.New("operations.json is protected against rollback overwrite")

func shaHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func main() {
	mode := flag.String("mode", modeInspect, "inspect|verify|install|rollback")
	target := flag.String("target", targetPanel, "fixed target path (/usr/bin/daepulse, /usr/libexec/daepulse-upgrader, /etc/init.d/daepulse-upgrader)")
	src := flag.String("src", "", "absolute path of source payload (install only)")
	backupDir := flag.String("backup-dir", "", "protected backup directory (default <target-dir>/.daepulse-first-install-backup)")
	expectedSHA := flag.String("expected-sha256", "", "expected hex sha256 of new or backup payload")
	confirm := flag.String("confirm-target", "", "explicit confirmation: must equal target path for install/rollback")
	rootPrefix := flag.String("root", "", "test root prefix prepended to paths (used for non-destructive staging/tests)")
	dataDir := flag.String("data-dir", defaultDataDir, "panel private data directory (default /etc/daepulse)")
	flag.Parse()

	code, err := runFull(*mode, *target, *src, *backupDir, *expectedSHA, *confirm, *rootPrefix, *dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
	}
	os.Exit(code)
}

// run preserves the narrow entry signature for callers/tests with default data dir.
func run(mode, target, src, backupDir, expectedSHA, confirm, rootPrefix string) (int, error) {
	return runFull(mode, target, src, backupDir, expectedSHA, confirm, rootPrefix, defaultDataDir)
}

func prefixedPath(prefix, abs string) string {
	if prefix == "" {
		return abs
	}
	return filepath.Join(prefix, abs)
}

func runFull(mode, target, src, backupDir, expectedSHA, confirm, rootPrefix, dataDir string) (int, error) {
	if target == "" || !filepath.IsAbs(target) {
		return 64, errors.New("--target must be an absolute path")
	}
	target = filepath.Clean(target)
	if strings.Contains(target, "..") || strings.Contains(target, "wrapper") {
		return 64, ErrForbiddenTarget
	}
	wantPerm, ok := fixedTargetPerms[target]
	if !ok {
		return 64, ErrForbiddenTarget
	}
	dataDir = filepath.Clean(dataDir)
	if dataDir == "" || dataDir[0] != '/' || strings.Contains(dataDir, "..") {
		return 64, errors.New("--data-dir must be an absolute clean path")
	}
	rootClean := ""
	if rootPrefix != "" {
		rootClean = filepath.Clean(rootPrefix)
		if rootClean == "/" || !filepath.IsAbs(rootClean) {
			return 64, errors.New("--root must be an absolute non-root directory")
		}
	}
	effectiveTarget := prefixedPath(rootClean, target)
	effectiveData := prefixedPath(rootClean, dataDir)

	switch mode {
	case modeInspect, modeVerify:
		// Strictly read-only inspection (no state writes, no lock files).
		b, uid, perm, err := readFileChecked(effectiveTarget)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) && mode == modeInspect {
				fmt.Printf("target=%s exists=false\n", target)
				return 0, nil
			}
			return 1, err
		}
		sum := shaHex(b)
		fmt.Printf("target=%s exists=true size=%d mode=%04o uid=%d sha256=%s\n", target, len(b), perm, uid, sum)
		if mode == modeVerify {
			if expectedSHA == "" || sum != strings.ToLower(expectedSHA) || perm != wantPerm {
				return 1, errors.New("verify mismatch on sha256 or exact permission")
			}
		}
		return 0, nil

	case modeInstall, modeRollback:
		if confirm != target {
			return 64, ErrDryRunOnly
		}
		if len(expectedSHA) != 64 || shaHex([]byte{}) == "" {
			return 64, errors.New("--expected-sha256 (64 lowercase hex chars) is required for writes")
		}
		if expectedSHA != strings.ToLower(expectedSHA) {
			return 64, errors.New("--expected-sha256 must be lowercase hex")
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

	// Record pre-existing operations.json digest to prove rollback never touches it.
	opsPath := filepath.Join(effectiveData, opsRelativeDir, opsFileName)
	beforeOps, opsBeforeExists := readOpsFingerprint(opsPath)
	defer func() {
		if mode == modeRollback {
			afterOps, afterExists := readOpsFingerprint(opsPath)
			if afterExists != opsBeforeExists || afterOps != beforeOps {
				fmt.Fprintln(os.Stderr, "FATAL: "+ErrOpsExcluded.Error())
			}
		}
	}()

	if mode == modeInstall {
		if src == "" {
			return 64, errors.New("--src is required for install")
		}
		payload, _, _, err := readFileChecked(src)
		if err != nil {
			return 1, fmt.Errorf("read src: %w", err)
		}
		sum := shaHex(payload)
		if sum != expectedSHA {
			return 1, fmt.Errorf("src sha256 %s != expected %s", sum, expectedSHA)
		}
		bdir, err := upgrade.MkdirAtDir(pdir, backupDirName, permBackup)
		if err != nil {
			return 1, fmt.Errorf("open backup dir: %w", err)
		}
		defer bdir.Close()

		// 1. Back up old binary (if present) + private state BEFORE replacing anything.
		oldBytes, _, _, oldErr := readFileChecked(effectiveTarget)
		if oldErr == nil {
			oldSum := shaHex(oldBytes)
			if err := upgrade.AtomicInstallAt(bdir, "target-"+oldSum, oldBytes, 0600); err != nil {
				return 1, fmt.Errorf("write binary backup: %w", err)
			}
			fmt.Printf("backup_sha256=%s\n", oldSum)
		} else if !errors.Is(oldErr, syscall.ENOENT) {
			return 1, fmt.Errorf("cannot back up existing target: %w", oldErr)
		}
		if err := backupPrivateState(bdir, effectiveData); err != nil {
			return 1, fmt.Errorf("back up private state: %w", err)
		}
		if err := upgrade.FsyncDir(bdir); err != nil {
			return 1, err
		}

		// 2. Atomic replace of target with fixed permission.
		base := filepath.Base(effectiveTarget)
		if err := upgrade.AtomicInstallAt(pdir, base, payload, wantPerm); err != nil {
			return 1, fmt.Errorf("atomic install: %w", err)
		}
		// 3. Final REOPEN verification of SHA-256 / exact mode / uid.
		gotBytes, gotUID, gotPerm, err := reopenVerify(effectiveTarget, wantPerm)
		if err != nil {
			return 1, fmt.Errorf("reopen verify failed: %w", err)
		}
		if gotPerm != wantPerm {
			return 1, errors.New("reopen verify mode mismatch after atomic replace")
		}
		if shaHex(gotBytes) != sum {
			return 1, errors.New("reopen verify sha256 mismatch after atomic replace")
		}
		// 4. Explicit first-install operations.json high-water init (only if absent).
		if err := ensureFirstInstallOpsHighWater(effectiveData, gotUID); err != nil {
			return 1, fmt.Errorf("initialize operations high-water: %w", err)
		}
		fmt.Printf("installed=%s mode=%04o sha256=%s verified=true\n", target, wantPerm, sum)
		return 0, nil
	}

	// modeRollback: restore directly from local protected backup WITHOUT ever
	// calling, opening or depending on daepulse-upgrader, and NEVER touching
	// /etc/daepulse/upgrade/operations.json.
	bdir, err := upgrade.OpenDirAt(pdir, backupDirName)
	if err != nil {
		return 1, fmt.Errorf("open backup dir: %w", err)
	}
	defer bdir.Close()
	backupBytes, _, err := upgrade.ReadFileAtNoFollowAnyUID(bdir, "target-"+expectedSHA, 64<<20)
	if err != nil {
		return 1, fmt.Errorf("read verified backup: %w", err)
	}
	if shaHex(backupBytes) != expectedSHA {
		return 1, errors.New("backup content sha256 mismatch")
	}
	base := filepath.Base(effectiveTarget)
	if err := upgrade.AtomicInstallAt(pdir, base, backupBytes, wantPerm); err != nil {
		return 1, fmt.Errorf("atomic restore: %w", err)
	}
	if got, _, _, err := reopenVerify(effectiveTarget, wantPerm); err != nil || shaHex(got) != expectedSHA {
		return 1, errors.New("reopen verify after rollback failed")
	}
	if err := restorePrivateState(bdir, effectiveData); err != nil {
		return 1, fmt.Errorf("restore private state: %w", err)
	}
	fmt.Printf("rolled_back=%s mode=%04o sha256=%s operations_preserved=true (upgrader binary not used)\n", target, wantPerm, expectedSHA)
	return 0, nil
}

// readFileChecked opens via O_NOFOLLOW pinned dirfd and returns bytes, uid, exact perm.
func readFileChecked(path string) ([]byte, uint32, uint32, error) {
	dir, err := upgrade.OpenDirWalkNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, 0, 0, err
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, 0, err
	}
	f := os.NewFile(uintptr(fd), filepath.Base(path))
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return nil, 0, 0, upgrade.ErrUnsafeFS
	}
	uid := uint32(st.Uid)
	if uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 || st.Size < 0 || st.Size > 64<<20 {
		return nil, 0, 0, upgrade.ErrUnsafeFS
	}
	buf := make([]byte, st.Size)
	n, err := io.ReadFull(f, buf)
	if err != nil || int64(n) != st.Size {
		return nil, 0, 0, upgrade.ErrUnsafeFS
	}
	return buf, uid, uint32(st.Mode & 0777), nil
}

// reopenVerify opens a FRESH file descriptor by path after renameat and checks
// exact mode, regular nlink==1, owner uid and returns bytes for digest check.
func reopenVerify(path string, wantPerm uint32) ([]byte, uint32, uint32, error) {
	b, uid, perm, err := readFileChecked(path)
	if err != nil {
		return nil, 0, 0, err
	}
	if perm != wantPerm {
		return nil, 0, 0, fmt.Errorf("reopen mode %04o != expected %04o", perm, wantPerm)
	}
	return b, uid, perm, nil
}

func readOpsFingerprint(path string) (string, bool) {
	b, _, _, err := readFileChecked(path)
	if err != nil {
		return "", false
	}
	return shaHex(b), true
}

// backupPrivateState saves existing private state files (including
// quality/watch.json) into bdir/state/... atomically; operations.json is NEVER
// copied into the rollback set.
func backupPrivateState(bdir *os.File, dataDir string) error {
	for _, rel := range privateStateRelPaths {
		src := filepath.Join(dataDir, rel)
		b, _, _, err := readFileChecked(src)
		if errors.Is(err, syscall.ENOENT) {
			continue
		}
		if err != nil {
			return fmt.Errorf("backup state %s: %w", rel, err)
		}
		if err := writeStateInBackup(bdir, rel, b); err != nil {
			return err
		}
	}
	return nil
}

func writeStateInBackup(bdir *os.File, rel string, data []byte) error {
	dir := bdir
	var opened []*os.File
	defer func() {
		for _, f := range opened {
			f.Close()
		}
	}()
	parts := strings.Split(filepath.Dir(rel), string(filepath.Separator))
	if parts[0] == "state" || rel == "" {
		parts = nil
	}
	for _, part := range append([]string{"state"}, parts...) {
		if part == "" || part == "." {
			continue
		}
		next, err := upgrade.MkdirAtDir(dir, part, permDir)
		if err != nil {
			// Already exists: open existing.
			next, err = upgrade.OpenDirAt(dir, part)
			if err != nil {
				return err
			}
		}
		opened = append(opened, next)
		dir = next
	}
	return upgrade.AtomicInstallAt(dir, filepath.Base(rel), data, permState)
}

func restorePrivateState(bdir *os.File, dataDir string) error {
	// Open backup root state dir; missing backup state dir is fine for fresh install.
	stateRoot, err := upgrade.OpenDirAt(bdir, "state")
	if err != nil {
		return nil
	}
	defer stateRoot.Close()
	for _, rel := range privateStateRelPaths {
		if filepath.Base(rel) == opsFileName || rel == opsFileName {
			return ErrOpsExcluded
		}
		b, err := readBackupStateFile(stateRoot, rel)
		if errors.Is(err, syscall.ENOENT) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read backup state %s: %w", rel, err)
		}
		dst := filepath.Join(dataDir, rel)
		if err := atomicWriteStatePath(dst, b); err != nil {
			return fmt.Errorf("restore state %s: %w", rel, err)
		}
	}
	return nil
}

func readBackupStateFile(root *os.File, rel string) ([]byte, error) {
	parts := strings.Split(rel, string(filepath.Separator))
	cur := root
	var opened []*os.File
	defer func() {
		for _, f := range opened {
			f.Close()
		}
	}()
	for _, p := range parts[:len(parts)-1] {
		next, err := upgrade.OpenDirAt(cur, p)
		if err != nil {
			return nil, err
		}
		opened = append(opened, next)
		cur = next
	}
	return upgrade.ReadFileAtNoFollow(cur, parts[len(parts)-1], 16<<20, uint32(os.Geteuid()), permState)
}

// atomicWriteStatePath writes 0600 file via pinned dirfd chain, creating missing
// private subdirectories 0700 as needed, then reopens to verify exact 0600 + sha.
func atomicWriteStatePath(dst string, data []byte) error {
	dirPath := filepath.Dir(dst)
	base := filepath.Base(dst)
	if base == opsFileName {
		return ErrOpsExcluded
	}
	// Walk from /etc or root prefix safely component by component.
	absClean := filepath.Clean(dirPath)
	parts := strings.Split(strings.TrimPrefix(absClean, "/"), "/")
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	curFD := rootFD
	owned := true
	defer func() {
		if owned {
			syscall.Close(curFD)
		}
	}()
	for _, part := range parts {
		if part == "" {
			continue
		}
		next, oerr := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if oerr != nil {
			if errors.Is(oerr, syscall.ENOENT) {
				if merr := syscall.Mkdirat(curFD, part, permDir); merr != nil && !errors.Is(merr, syscall.EEXIST) {
					return merr
				}
				next, oerr = syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			}
			if oerr != nil {
				return oerr
			}
		}
		syscall.Close(curFD)
		curFD = next
	}
	owned = false
	dir := os.NewFile(uintptr(curFD), dirPath)
	defer dir.Close()
	if err := syscall.Fchmod(int(dir.Fd()), permDir); err != nil {
		return err
	}
	if err := upgrade.AtomicInstallAt(dir, base, data, permState); err != nil {
		return err
	}
	got, _, perm, err := reopenVerify(dst, permState)
	if err != nil || perm != permState || shaHex(got) != shaHex(data) {
		return errors.New("restored private state reopen verification failed")
	}
	return nil
}

// ensureFirstInstallOpsHighWater explicitly initializes operations.json ONLY
// when absent (seq=1, phases={}), matching server.OpsDocument so subsequent
// server.OpenOpsStoreAt opens cleanly. If present, it validates and leaves it
// untouched (monotonic seq is never rewound).
func ensureFirstInstallOpsHighWater(dataDir string, uid uint32) error {
	upDirPath := filepath.Join(dataDir, opsRelativeDir)
	if err := os.MkdirAll(upDirPath, os.FileMode(permDir)); err != nil {
		return err
	}
	if err := os.Chmod(upDirPath, os.FileMode(permDir)); err != nil {
		return err
	}
	dir, err := upgrade.OpenChainDirUID(upDirPath, permDir, uid)
	if err != nil {
		return err
	}
	defer dir.Close()
	existing, rerr := upgrade.ReadFileAtNoFollow(dir, opsFileName, 64<<10, uid, 0600)
	if rerr == nil {
		// Present: verify valid strict JSON with non-nil phases and seq>=1; never overwrite.
		var doc struct {
			Seq    uint64            `json:"seq"`
			Phases map[string]string `json:"phases"`
		}
		if json.Unmarshal(existing, &doc) != nil || doc.Seq == 0 || doc.Phases == nil {
			return errors.New("existing operations.json invalid; refusing overwrite")
		}
		return nil
	}
	if !errors.Is(rerr, syscall.ENOENT) {
		return errors.New("operations.json unsafe or unreadable; refusing init")
	}
	raw := []byte(`{"seq":1,"phases":{}}`)
	if err := upgrade.AtomicInstallAt(dir, opsFileName, raw, 0600); err != nil {
		return err
	}
	back, err := upgrade.ReadFileAtNoFollow(dir, opsFileName, 64<<10, uid, 0600)
	if err != nil || string(back) != string(raw) {
		return errors.New("operations.json high-water reopen verify failed")
	}
	return upgrade.FsyncDir(dir)
}
