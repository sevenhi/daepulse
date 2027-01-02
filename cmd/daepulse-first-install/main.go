// Command daepulse-first-install is the standalone static device-side atomic
// installer/rollback helper for MT6000 first installation (whitelist X member
// daepulse-first-install-linux-arm64). It has NO build tags (no daepulse_vm_harness),
// never imports internal/vmharness, never execs or depends on daepulse-upgrader,
// and performs all writes via pinned dirfd O_NOFOLLOW + fsync + renameat from
// internal/upgrade.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

const (
	backupsRootName = "backups"
	modeInspect     = "inspect"
	modeVerify      = "verify"
	modeInstall     = "install"
	modeRollback    = "rollback"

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
	permReadOnly   uint32 = 0400
	permBackup     uint32 = 0700
	permDir        uint32 = 0700
	defaultDataDir        = "/etc/daepulse"
	opsRelativeDir        = "upgrade"
	opsFileName           = "operations.json"
	// maintLockName is the fixed shared maintenance flock inode (0600 inside
	// <dataDir>/upgrade 0700 root-only), serializing ALL install and rollback
	// runs across processes. Docs: docs/MT6000-FIRST-INSTALL.md.
	maintLockName      = ".first-install.lock"
	activeGenName      = "active-generation.json"
	pendingGenName     = "pending-generation.json"
	backupsRootDirName = "backups"
	// targetAbsentMark explicitly records "original target did not exist" in
	// original.json so fresh-add targets can be re-entered and removed on rollback.
	targetAbsentMark = "__absent__"
)

// fixedTargetPerms maps ONLY approved target paths to their exact mode.
// /usr/libexec/daepulse-upgrader-wrapper is intentionally ABSENT (whitelist X
// has exactly 4 items and no separate wrapper script).
var fixedTargetPerms = map[string]uint32{
	targetPanel:       permELF,
	targetUpgrader:    permELF,
	targetUpgraderIni: permInit,
}

// privateStateRelPaths lists exact panel private state files backed up/restored.
// Directory trees (quality/runs, telemetry/*) are collected via
// privateStateDirSpecs below. operations.json is NEVER included, and protected
// dae/rule files are excluded by isForbiddenDaeOrRuleRel in the whitelist.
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
	filepath.Join("telemetry", "config.json"),
	filepath.Join("telemetry", "snapshots.jsonl"),
}

// privateStateDirSpecs collects all regular non-symlink files directly inside
// state subdirectories (quality/runs/<id>.json and telemetry/* snapshots)
// without ever crossing symlinks. dae configs/rule snapshots under studio
// (rules.json, previous.dae, route-*, routing-*) are intentionally absent and
// are strictly forbidden from backup/restore.
var privateStateDirSpecs = []struct {
	dir    string
	prefix string
}{
	{filepath.Join("quality", "runs"), ""},
	{"telemetry", ""},
}

var (
	ErrDryRunOnly      = errors.New("write mode requires explicit --confirm-target equal to --target and --expected-sha256")
	ErrForbiddenTarget = errors.New("--target is not in the fixed install target allowlist")
	ErrOpsExcluded     = errors.New("operations.json is protected against rollback overwrite")
	ErrFingerprint     = errors.New("target/state fingerprint changed unexpectedly; refusing success")
	ErrBadInstallID    = errors.New("install_id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63} (no path traversal)")
)

var installIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func validInstallID(id string) bool {
	return installIDRE.MatchString(id) && !strings.Contains(id, "..")
}

// snapshotTreeFingerprints hashes current target + all existing private state
// files across both whitelisted layouts (keyed by relative path, with "target"
// for the installed ELF) so we can detect unexpected external mutation during
// install/rollback operations.
func snapshotTreeFingerprints(targetPath, dataDir string) (map[string]string, error) {
	out := map[string]string{}
	if b, _, _, err := readFileChecked(targetPath); err == nil {
		out["target"] = shaHex(b)
	}
	entries, err := scanPrivateStateEntries(dataDir)
	if err != nil {
		return nil, err
	}
	for rel, e := range entries {
		if b, err := readStateEntryChecked(e); err == nil {
			out[rel] = shaHex(b)
		}
	}
	return out, nil
}

func shaHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func main() {
	mode := flag.String("mode", modeInspect, "inspect|verify|install|rollback")
	target := flag.String("target", targetPanel, "fixed target path (/usr/bin/daepulse, /usr/libexec/daepulse-upgrader, /etc/init.d/daepulse-upgrader)")
	src := flag.String("src", "", "absolute path of source payload (install only)")
	backupDir := flag.String("backup-dir", "", "protected backup root directory (generation stored under <backup-root>/backups/<install_id>)")
	expectedSHA := flag.String("expected-sha256", "", "expected hex sha256 of new or backup payload")
	confirm := flag.String("confirm-target", "", "explicit confirmation: must equal target path for install/rollback")
	rootPrefix := flag.String("root", "", "test root prefix prepended to paths (used for non-destructive staging/tests)")
	dataDir := flag.String("data-dir", defaultDataDir, "panel private data directory (default /etc/daepulse)")
	installID := flag.String("install-id", "", "install generation ID ([A-Za-z0-9._-], <=64 chars) isolating backups per batch")
	flag.Parse()

	// Production CLI refuses non-standard --data-dir so callers cannot bypass
	// the fixed maintenance lock path by pointing --data-dir elsewhere. Tests
	// isolate via --root (<root>/etc/daepulse) while dataDir stays canonical.
	if filepath.Clean(*dataDir) != defaultDataDir {
		fmt.Fprintln(os.Stderr, "error: --data-dir must be fixed production path", defaultDataDir)
		os.Exit(64)
	}

	code, err := runFull(*mode, *target, *src, *backupDir, *expectedSHA, *confirm, *rootPrefix, *dataDir, *installID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
	}
	os.Exit(code)
}

// run preserves the narrow entry signature for callers/tests with default data
// dir and a default validated install generation ("default").
func run(mode, target, src, backupDir, expectedSHA, confirm, rootPrefix string) (int, error) {
	return runFull(mode, target, src, backupDir, expectedSHA, confirm, rootPrefix, defaultDataDir, "default")
}

func prefixedPath(prefix, abs string) string {
	if prefix == "" {
		return abs
	}
	return filepath.Join(prefix, abs)
}

func runFull(mode, target, src, backupDir, expectedSHA, confirm, rootPrefix, dataDir, installID string) (rc int, rerr error) {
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
		if mode == modeRollback && expectedSHA == targetAbsentMark {
			// Explicit absent-original rollback selector; cross-checked against
			// generation original.json before any filesystem mutation.
		} else if !isStrictHex64(expectedSHA) {
			return 64, errors.New("--expected-sha256 (64 lowercase hex chars, no whitespace) is required for writes")
		}
		if !validInstallID(installID) {
			return 64, ErrBadInstallID
		}
	default:
		return 64, fmt.Errorf("unsupported --mode %q", mode)
	}

	// Dual-layout conflict precheck is strictly read-only and runs BEFORE any
	// lock-file, backup-dir, marker, state or target write.
	var preScanEntries map[string]stateFileEntry
	if mode == modeInstall || mode == modeRollback {
		ents, serr := scanPrivateStateEntries(effectiveData)
		if serr != nil {
			return 1, serr
		}
		preScanEntries = ents
	}

	parentDir := filepath.Dir(effectiveTarget)
	base := filepath.Base(effectiveTarget)
	pdir, err := upgrade.OpenDirWalkNoFollow(parentDir, 0700, 0755)
	if err != nil {
		return 1, fmt.Errorf("open target dir safely: %w", err)
	}
	defer pdir.Close()

	// Validate install payload and aggregate capacity by shared st_dev BEFORE
	// any lock-file or backup-dir mutation (old artifact + new payload + state
	// backup + read-only policy copy + rollback reserve bytes/inodes).
	var installPayload []byte
	var installSum string
	if mode == modeInstall {
		if src == "" {
			return 64, errors.New("--src is required for install")
		}
		installPayload, _, _, err = readFileChecked(src)
		if err != nil {
			return 1, fmt.Errorf("read src: %w", err)
		}
		installSum = shaHex(installPayload)
		if installSum != expectedSHA {
			return 1, fmt.Errorf("src sha256 %s != expected %s", installSum, expectedSHA)
		}
		oldSize, oerr := targetExistingSize(pdir, base)
		if oerr != nil {
			return 1, fmt.Errorf("measure existing target before capacity preflight: %w", oerr)
		}
		if cerr := preflightCapacityDemands(installCapacityDemands(parentDir, effectiveData, int64(len(installPayload)), oldSize, preScanEntries)); cerr != nil {
			return 1, fmt.Errorf("filesystem capacity preflight: %w", cerr)
		}
	}

	// Acquire the shared maintenance flock BEFORE any backup dir creation, marker
	// verification, target replacement or unlink. Lock busy -> non-zero fail-closed.
	unlockMaint, err := acquireMaintenanceLock(rootClean, effectiveData, mode)
	if err != nil {
		return 1, fmt.Errorf("maintenance lock busy/unavailable: %w", err)
	}
	defer unlockMaint()

	// FIRST STEP after acquiring the maintenance lock for a new install: refuse
	// if pending-generation.json exists (or has a non-ENOENT read error) BEFORE
	// creating backups root, generation backup dir or writing any backup file.
	if mode == modeInstall {
		rootBR, roErr := upgrade.OpenDirAt(pdir, backupsRootName)
		if roErr == nil {
			pe, peErr := pendingGenerationExists(rootBR)
			_ = rootBR.Close()
			if peErr != nil {
				return 1, fmt.Errorf("install pending-generation pre-check failed (fail-closed): %w", peErr)
			}
			if pe {
				return 1, fmt.Errorf("%w: pending-generation.json already exists; refusing new install before creating backups", ErrFingerprint)
			}
		} else if !errors.Is(roErr, syscall.ENOENT) {
			return 1, fmt.Errorf("open backups root for pending pre-check failed: %w", roErr)
		}
	}

	// Record pre-existing operations.json digest to prove rollback never touches it.
	opsPath := filepath.Join(effectiveData, opsRelativeDir, opsFileName)
	beforeOps, opsBeforeExists, opsFerr := readOpsFingerprint(opsPath)
	if opsFerr != nil {
		return 1, fmt.Errorf("read initial operations.json fingerprint: %w", opsFerr)
	}
	defer func() {
		if mode == modeRollback {
			afterOps, afterExists, ferr := readOpsFingerprint(opsPath)
			if ferr != nil || afterExists != opsBeforeExists || afterOps != beforeOps {
				fmt.Fprintln(os.Stderr, "FATAL: "+ErrOpsExcluded.Error())
				rc = 1
				rerr = ErrOpsExcluded
			}
		}
	}()

	if mode == modeInstall {
		// Re-scan/re-measure under the maintenance lock before creating any
		// backup directory to keep the st_dev aggregate accurate.
		freshEntries, serr := scanPrivateStateEntries(effectiveData)
		if serr != nil {
			return 1, serr
		}
		oldSize, oerr := targetExistingSize(pdir, base)
		if oerr != nil {
			return 1, fmt.Errorf("measure existing target before capacity preflight: %w", oerr)
		}
		if cerr := preflightCapacityDemands(installCapacityDemands(parentDir, effectiveData, int64(len(installPayload)), oldSize, freshEntries)); cerr != nil {
			return 1, fmt.Errorf("filesystem capacity preflight: %w", cerr)
		}
	}

	// Generation-isolated backup root: <backup-root>/backups/<install_id>.
	// Rollback is strictly read-only on backup directories: never MkdirAtDir or
	// Fchmod/Chmod, never create missing backup dirs, and fail closed on any
	// non-ENOENT error.
	var rootBdir, bdir *os.File
	var act generationPointerDoc
	rollbackPendingSameID := false
	cleanupPendingReadOnly := false
	compensateOverActiveA := false
	if mode == modeRollback {
		rootBdir, err = upgrade.OpenDirAt(pdir, backupsRootName)
		if err != nil {
			return 1, fmt.Errorf("open existing backups root read-only: %w", err)
		}
		defer rootBdir.Close()
		bdir, err = upgrade.OpenDirAt(rootBdir, installID)
		if err != nil {
			return 1, fmt.Errorf("open existing generation backup dir %s read-only: %w", installID, err)
		}
		defer bdir.Close()
		// Verify generation.marker binds THIS install_id + payload sha strictly.
		marker, merr := upgrade.ReadFileAtNoFollow(bdir, "generation.marker", 4096, uint32(os.Geteuid()), permState)
		if merr != nil {
			return 1, fmt.Errorf("rollback generation.marker unreadable (fail-closed): %w", merr)
		}
		markerID, markerSHA, perr := parseGenerationMarker(marker)
		if perr != nil || markerID != installID {
			return 1, fmt.Errorf("generation.marker does not belong to install_id %s (cross-generation rollback refused)", installID)
		}
		// Read active-generation.json FIRST (before pending): the power-cut
		// window between durably writing active.state=="rolled_back" and unlinking
		// pending-generation.json MUST route directly to the read-only repeat
		// branch (cleaning same-generation pending) and NEVER restorePrivateState.
		actRead, aok, aerr := readActiveGeneration(rootBdir)
		act = actRead
		pendingPresent, perrP := pendingGenerationExists(rootBdir)
		if perrP != nil {
			return 1, fmt.Errorf("rollback pending-generation check failed (fail-closed): %w", perrP)
		}
		if pendingPresent {
			pid, psha, pperr := readPendingGeneration(rootBdir)
			if pperr != nil || pid != installID || psha != markerSHA {
				return 1, fmt.Errorf("%w: pending-generation.json belongs to a different/unknown generation (cross-generation install intent); refusing rollback", ErrFingerprint)
			}
		}
		if aerr != nil {
			return 1, fmt.Errorf("active-generation.json invalid/unreadable: %w", aerr)
		}
		// Deadlock-free cross-generation pending compensation: install A finished
		// (active=A, state=active), then install B wrote pending=B and powered off
		// before writing active=B (active still A, pending=B). Rollback of B MUST
		// be allowed when pending precisely matches B (same install_id + sha,
		// which is also cross-checked against B's original.json __installed_sha__
		// below) and active points at an older/different live generation A. Other
		// stale-install_id rollbacks (without matching pending) stay refused.
		pendingOverOtherActive := pendingPresent && aok && act.InstallID != installID
		if pendingOverOtherActive {
			compensateOverActiveA = true
		}
		if aok && !compensateOverActiveA {
			if act.InstallID != installID || act.PayloadSHA != markerSHA {
				return 1, fmt.Errorf("%w: target generation advanced to install_id=%s, refusing rollback of stale install_id=%s", ErrFingerprint, act.InstallID, installID)
			}
		}
		switch {
		case compensateOverActiveA:
			// Cross-generation pending=B over an active pointer for A (whether A
			// is state=active or state=rolled_back): always run B's E.1 reverse
			// compensation and leave active=A untouched, never the A read-only
			// repeat path which would skip restoring B's pre-B state and leave
			// target/backup state mismatched.
			rollbackPendingSameID = true
		case aok && act.State == stateRolledBack:
			// Already rolled back (either cleanly or power-cut before pending unlink):
			// read-only verification + removal of leftover same-gen pending.
			cleanupPendingReadOnly = pendingPresent
		case pendingPresent:
			// Active is NOT rolled_back and same-gen pending exists -> E.1 compensation.
			rollbackPendingSameID = true
		case aok:
			// Normal first rollback (no pending, active matches generation).
		default:
			return 1, fmt.Errorf("%w: active-generation.json missing; refusing rollback of unknown generation state", ErrFingerprint)
		}
	} else {
		rootBdir, err = upgrade.MkdirAtDir(pdir, backupsRootName, permBackup)
		if err != nil {
			return 1, fmt.Errorf("open backups root dir: %w", err)
		}
		defer rootBdir.Close()
		bdir, err = upgrade.MkdirAtDir(rootBdir, installID, permBackup)
		if err != nil {
			return 1, fmt.Errorf("open generation backup dir: %w", err)
		}
		defer bdir.Close()
	}

	if mode == modeInstall {
		payload := installPayload
		sum := installSum
		// Generation marker binds BOTH install_id and payload sha (canonical JSON).
		marker, _ := json.Marshal(generationMarkerDoc{InstallID: installID, PayloadSHA: sum})
		if existing, rerr := upgrade.ReadFileAtNoFollow(bdir, "generation.marker", 4096, uint32(os.Geteuid()), permState); rerr == nil {
			mID, mSHA, perr := parseGenerationMarker(existing)
			if perr != nil || mID != installID || mSHA != sum {
				return 1, fmt.Errorf("install_id %s already belongs to a different generation marker", installID)
			}
		} else if errors.Is(rerr, syscall.ENOENT) {
			if err := upgrade.AtomicInstallAt(bdir, "generation.marker", marker, permState); err != nil {
				return 1, fmt.Errorf("write generation marker: %w", err)
			}
		}

		// 1. Back up old binary (if present) + private state BEFORE replacing anything.
		// REENTRANT GENERATION PROTECTION: if original.json already exists in this
		// install_id generation, NEVER overwrite the backed-up 0.3.1 original with
		// an already-upgraded binary. Only verify existing backups read-only.
		origManifestRaw, origExists, omErr := readOriginalManifest(bdir)
		if omErr != nil {
			return 1, fmt.Errorf("read original backup manifest: %w", omErr)
		}
		origManifest := map[string]string{}
		var policyReuseBefore policySnapshot
		policyReuseCheck := false
		if origExists {
			origManifest = origManifestRaw
			backupSHA, ok := origManifest["__target__"]
			if !ok {
				return 1, fmt.Errorf("%w: generation manifest missing __target__", ErrFingerprint)
			}
			// Verify archived state + cross-manifest consistency BEFORE trusting reuse.
			if err := verifyBackupArchiveIntegrity(bdir); err != nil {
				return 1, err
			}
			if err := crossCheckOriginalManifest(bdir, origManifest); err != nil {
				return 1, err
			}
			if backupSHA != targetAbsentMark {
				bak, _, err := upgrade.ReadFileAtNoFollowAnyUID(bdir, "target-"+backupSHA, 64<<20)
				if err != nil || shaHex(bak) != backupSHA {
					return 1, fmt.Errorf("%w: existing original binary backup missing/tampered; refusing overwrite", ErrFingerprint)
				}
			}
			fmt.Printf("backup_reused=true original_sha256=%s\n", backupSHA)
			pbs, pberr := capturePolicySnapshot(effectiveData)
			if pberr != nil {
				return 1, fmt.Errorf("capture policy before reentry install: %w", pberr)
			}
			policyReuseBefore = pbs
			policyReuseCheck = true
		} else {
			originalSnap := map[string]string{}
			originalSnap["__installed_sha__"] = sum
			oldBytes, _, _, oldErr := readFileChecked(effectiveTarget)
			if oldErr == nil {
				oldSum := shaHex(oldBytes)
				if err := upgrade.AtomicInstallAt(bdir, "target-"+oldSum, oldBytes, 0600); err != nil {
					return 1, fmt.Errorf("write binary backup: %w", err)
				}
				originalSnap["__target__"] = oldSum
				fmt.Printf("backup_sha256=%s\n", oldSum)
			} else if errors.Is(oldErr, syscall.ENOENT) {
				originalSnap["__target__"] = targetAbsentMark
				fmt.Println("original_target=absent")
			} else {
				return 1, fmt.Errorf("cannot back up existing target: %w", oldErr)
			}
			stateManifest, err := backupPrivateState(bdir, effectiveData)
			if err != nil {
				return 1, fmt.Errorf("back up private state: %w", err)
			}
			for k, v := range stateManifest {
				originalSnap[k] = v
			}
			layoutSHA, lerr := readStateLayoutDigest(bdir)
			if lerr != nil {
				return 1, fmt.Errorf("read state layout metadata digest: %w", lerr)
			}
			originalSnap[stateLayoutSHAKey] = layoutSHA
			rawOm, _ := json.Marshal(originalSnap)
			if err := upgrade.AtomicInstallAt(bdir, "original.json", rawOm, permState); err != nil {
				return 1, err
			}
			if err := upgrade.FsyncDir(bdir); err != nil {
				return 1, err
			}
		}

		// 2. Persist pending-generation intent (install_id + payload sha) and fsync
		// the backups root BEFORE replacing the target binary. NEVER overwrite an
		// existing pending-generation.json: an existing pending file proves an
		// earlier interrupted install that MUST be compensated via rollback
		// (E.1) before any fresh install attempt.
		if pexists, perr := pendingGenerationExists(rootBdir); perr != nil {
			return 1, fmt.Errorf("install pending-generation check failed: %w", perr)
		} else if pexists {
			return 1, fmt.Errorf("%w: pending-generation.json already exists (unfinished install intent); refusing overwrite — run rollback for its install_id to compensate", ErrFingerprint)
		}
		pendRaw, _ := json.Marshal(generationMarkerDoc{InstallID: installID, PayloadSHA: sum})
		if err := upgrade.AtomicInstallAt(rootBdir, pendingGenName, pendRaw, permState); err != nil {
			return 1, fmt.Errorf("write pending generation intent: %w", err)
		}
		if err := upgrade.FsyncDir(rootBdir); err != nil {
			return 1, err
		}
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
			return 1, fmt.Errorf("%w: installed target sha256 mismatch", ErrFingerprint)
		}
		// Persist installed payload sha into original.json (also covers older
		// original.json manifests created before __installed_sha__ existed).
		if curOm, okOm, omErr := readOriginalManifest(bdir); omErr == nil && okOm {
			if curOm["__installed_sha__"] != sum {
				curOm["__installed_sha__"] = sum
				if rawOm2, merr := json.Marshal(curOm); merr == nil {
					if werr := upgrade.AtomicInstallAt(bdir, "original.json", rawOm2, permState); werr != nil {
						return 1, werr
					}
					_ = upgrade.FsyncDir(bdir)
				}
			}
		}
		// Verify private state fingerprints still match what we backed up (no
		// unexpected concurrent mutation between snapshot and completion).
		if err := verifyBackedUpStateFingerprints(bdir, effectiveData); err != nil {
			return 1, err
		}
		// quality/policy.json boundary: read-only evidence + before/after
		// comparison only; install never overwrites or restores it.
		if policyReuseCheck {
			after, aerr := capturePolicySnapshot(effectiveData)
			if aerr != nil {
				return 1, aerr
			}
			if !policySnapshotsEqual(policyReuseBefore, after) {
				return 1, fmt.Errorf("%w: before=%s after=%s", ErrPolicyMutated, policyReuseBefore.SHA256, after.SHA256)
			}
			fmt.Printf("policy_preserved=true present=%t", after.Present)
			if after.Present {
				fmt.Printf(" layout=%s sha256=%s", after.Layout, after.SHA256)
			}
			fmt.Println()
		} else {
			if err := finalizePolicyEvidenceAfterInstall(bdir, effectiveData); err != nil {
				return 1, err
			}
			if pol, ok, perr := readPolicyEvidence(bdir); perr == nil && ok && pol.After != nil {
				fmt.Printf("policy_preserved=true present=%t", pol.After.Present)
				if pol.After.Present {
					fmt.Printf(" layout=%s sha256=%s", pol.After.Layout, pol.After.SHA256)
				}
				fmt.Println()
			}
		}
		// 4. Explicit first-install operations.json high-water init (only if absent).
		if err := ensureFirstInstallOpsHighWater(effectiveData, gotUID); err != nil {
			return 1, fmt.Errorf("initialize operations high-water: %w", err)
		}
		// Record active generation pointer so rollback of ANY older install_id
		// (even with the SAME payload sha) is rejected while under maintenance lock.
		actRaw, _ := json.Marshal(generationPointerDoc{InstallID: installID, PayloadSHA: sum, State: stateActive})
		if err := upgrade.AtomicInstallAt(rootBdir, activeGenName, actRaw, permState); err != nil {
			return 1, fmt.Errorf("write active generation pointer: %w", err)
		}
		_ = upgrade.FsyncDir(rootBdir)
		// Install completed: clear pending-generation intent (only AFTER active
		// pointer is durably updated) and fsync directory again.
		if err := upgrade.UnlinkAtDir(rootBdir, pendingGenName); err != nil && !errors.Is(err, syscall.ENOENT) {
			return 1, fmt.Errorf("clear pending generation intent: %w", err)
		}
		_ = upgrade.FsyncDir(rootBdir)
		fmt.Printf("installed=%s install_id=%s mode=%04o sha256=%s verified=true\n", target, installID, wantPerm, sum)
		return 0, nil
	}

	// modeRollback: restore from THIS install_id generation backup ONLY, WITHOUT
	// ever calling daepulse-upgrader and NEVER touching operations.json.
	// PHASE 1 (strictly read-only): validate ALL manifests, archived state shas and
	// original binary archive integrity BEFORE touching any live file.
	origManifest, origOK, omErr := readOriginalManifest(bdir)
	if omErr != nil || !origOK {
		return 1, fmt.Errorf("%w: read original.json before rollback: %v", ErrFingerprint, omErr)
	}
	if err := crossCheckOriginalManifest(bdir, origManifest); err != nil {
		return 1, err
	}
	if err := verifyBackupArchiveIntegrity(bdir); err != nil {
		return 1, err
	}
	origTarget, ok := origManifest["__target__"]
	if !ok {
		return 1, fmt.Errorf("%w: missing __target__ in original manifest", ErrFingerprint)
	}
	markerBForRollback, rerr := upgrade.ReadFileAtNoFollow(bdir, "generation.marker", 4096, uint32(os.Geteuid()), permState)
	mIDrb, markerSHA, perrMarker := parseGenerationMarker(markerBForRollback)
	if rerr != nil || perrMarker != nil || mIDrb != installID || (!rollbackPendingSameID && markerSHA != act.PayloadSHA) {
		return 1, fmt.Errorf("%w: rollback generation.marker cross-check failed", ErrFingerprint)
	}
	// Cross-check __installed_sha__ (MANDATORY strict 64 lowercase hex for ALL
	// rollback and E.1 compensation targets) against generation.marker payload sha.
	installedSHA := origManifest["__installed_sha__"]
	if !isStrictHex64(installedSHA) {
		return 1, fmt.Errorf("%w: original.json missing/invalid __installed_sha__ (strict 64 lowercase hex required)", ErrFingerprint)
	}
	if installedSHA != markerSHA {
		return 1, fmt.Errorf("%w: generation.marker payload sha disagrees with __installed_sha__ (cross-generation mismatch)", ErrFingerprint)
	}

	// Cross-generation B-over-active-A compensation safety checks (PHASE 1, strictly
	// before touching any live target or private state):
	// When A is still state=active, A's installed binary IS on disk and is the base
	// B must have backed up. Refuse if B's recorded pre-B original sha (__target__)
	// disagrees with A's __installed_sha__, or if B claims __absent__ for a target
	// that A has installed (deleting it would delete A's live installed binary).
	if compensateOverActiveA && act.State == stateActive {
		aBdir, aOpenErr := upgrade.OpenDirAt(rootBdir, act.InstallID)
		if aOpenErr != nil {
			return 1, fmt.Errorf("%w: cannot open active generation A backup dir to verify B original: %v", ErrFingerprint, aOpenErr)
		}
		aOrig, aOrigOK, aOmErr := readOriginalManifest(aBdir)
		_ = aBdir.Close()
		if aOmErr != nil || !aOrigOK {
			return 1, fmt.Errorf("%w: read active A original.json failed (refusing B compensation): %v", ErrFingerprint, aOmErr)
		}
		aInstalled := aOrig["__installed_sha__"]
		if !isStrictHex64(aInstalled) {
			return 1, fmt.Errorf("%w: active A original.json lacks valid __installed_sha__", ErrFingerprint)
		}
		if origTarget == targetAbsentMark {
			return 1, fmt.Errorf("%w: refusing to delete __absent__ original target recorded by B: target belongs to installed active generation A (%s)", ErrFingerprint, aInstalled)
		}
		if origTarget != aInstalled {
			return 1, fmt.Errorf("%w: B original target sha (%s) != active A installed payload sha (%s); refusing cross-generation compensation (unrecorded intermediate generation or tampered backup)", ErrFingerprint, origTarget, aInstalled)
		}
		// Cross-check A's active-generation.json payload_sha256 pointer equals
		// A's original.json __installed_sha__: mismatch means generation pointer
		// and A backup manifest are torn/divergent -> refuse compensation.
		if !isStrictHex64(act.PayloadSHA) || act.PayloadSHA != aInstalled {
			return 1, fmt.Errorf("%w: active-generation.json payload_sha256 (%s) != active A original.json __installed_sha__ (%s); refusing torn-generation B compensation", ErrFingerprint, act.PayloadSHA, aInstalled)
		}
	}

	// When A is already rolled_back (active=A rolled_back, target restored to
	// A's original orig0), B's recorded pre-B __target__ sha MUST equal that
	// real rolled-back original: verify A's original.json origTarget == current
	// on-disk target sha == B's origTarget (three-way binding, before mutation).
	if compensateOverActiveA && act.State == stateRolledBack {
		aBdir, aOpenErr := upgrade.OpenDirAt(rootBdir, act.InstallID)
		if aOpenErr != nil {
			return 1, fmt.Errorf("%w: cannot open rolled_back A backup dir to verify B original: %v", ErrFingerprint, aOpenErr)
		}
		aOrig, aOrigOK, aOmErr := readOriginalManifest(aBdir)
		_ = aBdir.Close()
		if aOmErr != nil || !aOrigOK {
			return 1, fmt.Errorf("%w: read rolled_back A original.json failed (refusing B compensation): %v", ErrFingerprint, aOmErr)
		}
		aOrigTarget := aOrig["__target__"]
		if aOrigTarget == targetAbsentMark || !isStrictHex64(aOrigTarget) {
			return 1, fmt.Errorf("%w: rolled_back A original.json has invalid/__absent__ __target__ (%s); refusing non-original B compensation", ErrFingerprint, aOrigTarget)
		}
		curOnDisk, _, _, sErr := targetSHAOpenatNoFollow(pdir, base)
		if sErr != nil || curOnDisk != aOrigTarget {
			return 1, fmt.Errorf("%w: current on-disk target sha (%s, err=%v) != rolled_back A original orig0 sha (%s); scene not clean orig0, refusing B compensation", ErrFingerprint, curOnDisk, sErr, aOrigTarget)
		}
		if origTarget == targetAbsentMark || origTarget != aOrigTarget {
			return 1, fmt.Errorf("%w: B recorded pre-B original sha (%s) != rolled_back A original orig0 sha (%s); refusing blind restore over altered scene", ErrFingerprint, origTarget, aOrigTarget)
		}
	}

	// REPEAT ROLLBACK (explicit rolled_back pointer): ONLY read-only original
	// verification, NEVER restorePrivateState (so private state files newly
	// created by 0.3.1 after the first rollback — e.g. new quality/runs files —
	// are NEVER overwritten or deleted by a repeat rollback), NEVER rewrite
	// the already-restored original target.
	if !rollbackPendingSameID && act.State == stateRolledBack {
		// Read-only archive integrity + manifest cross-check still enforced so
		// a tampered backup never silently reports success on repeat rollback.
		if err := crossCheckOriginalManifest(bdir, origManifest); err != nil {
			return 1, err
		}
		if err := verifyBackupArchiveIntegrity(bdir); err != nil {
			return 1, err
		}
		if origTarget != targetAbsentMark {
			bb, _, berr := upgrade.ReadFileAtNoFollowAnyUID(bdir, "target-"+origTarget, 64<<20)
			if berr != nil || shaHex(bb) != origTarget {
				return 1, fmt.Errorf("%w: rolled-back generation binary backup missing/tampered", ErrFingerprint)
			}
		}
		if expectedSHA != origTarget && origTarget != targetAbsentMark {
			return 1, fmt.Errorf("%w: expected sha %s != generation original %s", ErrFingerprint, expectedSHA, origTarget)
		}
		curSHA, _, _, serr := targetSHAOpenatNoFollow(pdir, base)
		if origTarget == targetAbsentMark {
			// Target file reappearing on disk after rolled_back __absent__ must
			// return non-zero (never silently report verified_original=true).
			if serr == nil {
				return 1, fmt.Errorf("%w: rolled-back original-absent target REAPPEARED on disk (cur=%s); refusing success", ErrFingerprint, curSHA)
			}
			if !errors.Is(serr, syscall.ENOENT) {
				return 1, fmt.Errorf("%w: rolled-back original-absent target re-verification failed: %v", ErrFingerprint, serr)
			}
		} else if serr != nil || curSHA != origTarget {
			return 1, fmt.Errorf("%w: rolled-back target no longer matches original sha (cur=%s err=%v)", ErrFingerprint, curSHA, serr)
		}
		afterOps, afterOpsExists, opsAfterErr := readOpsFingerprint(opsPath)
		if opsAfterErr != nil || afterOpsExists != opsBeforeExists || afterOps != beforeOps {
			return 1, fmt.Errorf("%w: operations.json fingerprint mismatch during read-only repeat rollback", ErrOpsExcluded)
		}
		// Clean leftover same-generation pending from the rolled_back->unlink
		// power-cut window (only after read-only verification passed).
		if cleanupPendingReadOnly {
			if err := upgrade.UnlinkAtDir(rootBdir, pendingGenName); err != nil && !errors.Is(err, syscall.ENOENT) {
				return 1, fmt.Errorf("clear leftover pending-generation intent in read-only repeat rollback: %w", err)
			}
			if err := upgrade.FsyncDir(rootBdir); err != nil {
				return 1, err
			}
		}
		fmt.Printf("rolled_back_repeat=readonly install_id=%s verified_original=true private_state_untouched=true\n", installID)
		return 0, nil
	}

	// FIRST ROLLBACK or E.1 SAME-install_id PENDING COMPENSATION:
	// Compensate in reverse order of the interrupted install steps. Each step
	// is fail-closed and idempotent (already-original state is skipped).
	rollbackPolicyBefore, pberr := capturePolicySnapshot(effectiveData)
	if pberr != nil {
		return 1, fmt.Errorf("capture policy before rollback: %w", pberr)
	}
	stateManifest := map[string]string{}
	for rel, sum := range origManifest {
		if !strings.HasPrefix(rel, "__") {
			stateManifest[rel] = sum
		}
	}
	stateLayouts, lerr := readStateLayoutMetadata(bdir, stateManifest)
	if lerr != nil {
		return 1, lerr
	}
	legacyRestoreBytes, legacyRestoreInodes, dataRestoreBytes, dataRestoreInodes, uerr := stateArchiveCapacityUsageByLayout(bdir, stateManifest, stateLayouts)
	if uerr != nil {
		return 1, fmt.Errorf("measure rollback state capacity: %w", uerr)
	}
	var targetBackupSize int64
	if origTarget != targetAbsentMark {
		backupBytes, _, berr := upgrade.ReadFileAtNoFollowAnyUID(bdir, "target-"+origTarget, 64<<20)
		if berr != nil {
			return 1, fmt.Errorf("measure rollback target backup: %w", berr)
		}
		targetBackupSize = int64(len(backupBytes))
	}
	if cerr := preflightCapacityDemands(rollbackCapacityDemandsForLayouts(parentDir, effectiveData, targetBackupSize, legacyRestoreBytes, legacyRestoreInodes, dataRestoreBytes, dataRestoreInodes)); cerr != nil {
		return 1, fmt.Errorf("rollback filesystem capacity preflight: %w", cerr)
	}
	// Read-only dual-layout migration preflight BEFORE any live write (including
	// target restore): restoring a backup entry into a layout that differs from
	// an existing same-name live entry must fail closed with zero mutations.
	if err := preflightRestoreStateLayout(bdir, effectiveData); err != nil {
		return 1, err
	}
	if origTarget == targetAbsentMark {
		// Original target never existed: remove ONLY after verifying current
		// sha == __installed_sha__ (64 lowercase hex AND cross-checked with
		// generation.marker); missing/non-hex64/mismatch refuses deletion.
		if expectedSHA != targetAbsentMark {
			return 1, fmt.Errorf("%w: generation recorded absent original target; expected-sha256 must be %s", ErrFingerprint, targetAbsentMark)
		}
		wantInstalled := origManifest["__installed_sha__"]
		if !isStrictHex64(wantInstalled) || wantInstalled != markerSHA {
			return 1, fmt.Errorf("%w: original.json missing/invalid __installed_sha__ for absent-original removal", ErrFingerprint)
		}
		curSHA, _, _, serr := targetSHAOpenatNoFollow(pdir, base)
		if errors.Is(serr, syscall.ENOENT) {
			// Already removed by interrupted compensation: idempotent skip.
		} else if serr != nil || curSHA != wantInstalled {
			return 1, fmt.Errorf("%w: current target sha=%s (err=%v) != installed %s; refusing removal", ErrFingerprint, curSHA, serr, wantInstalled)
		} else if err := removeTargetNoFollow(pdir, base, effectiveTarget, wantInstalled); err != nil {
			return 1, err
		}
	} else {
		if expectedSHA != origTarget {
			return 1, fmt.Errorf("%w: expected sha %s != generation original %s", ErrFingerprint, expectedSHA, origTarget)
		}
		backupBytes, _, err := upgrade.ReadFileAtNoFollowAnyUID(bdir, "target-"+origTarget, 64<<20)
		if err != nil || shaHex(backupBytes) != origTarget {
			return 1, fmt.Errorf("%w: backup content sha256 mismatch/missing", ErrFingerprint)
		}
		curSHA, _, _, serr := targetSHAOpenatNoFollow(pdir, base)
		if serr != nil {
			return 1, fmt.Errorf("%w: current target unreadable before rollback restore: %v", ErrFingerprint, serr)
		}
		if curSHA == origTarget {
			// Already original: idempotent skip (do not rewrite target).
		} else if curSHA != installedSHA {
			return 1, fmt.Errorf("%w: in-place target sha=%s matches neither installed %s nor original %s (externally modified); refusing overwrite", ErrFingerprint, curSHA, installedSHA, origTarget)
		} else {
			if err := upgrade.AtomicInstallAt(pdir, base, backupBytes, wantPerm); err != nil {
				return 1, fmt.Errorf("atomic restore: %w", err)
			}
			if got, _, _, err := reopenVerify(effectiveTarget, wantPerm); err != nil || shaHex(got) != expectedSHA {
				return 1, fmt.Errorf("%w: reopen verify after rollback failed", ErrFingerprint)
			}
		}
	}
	if err := restorePrivateState(bdir, effectiveData); err != nil {
		return 1, fmt.Errorf("restore private state: %w", err)
	}
	if err := verifyBackedUpStateFingerprints(bdir, effectiveData); err != nil {
		return 1, err
	}
	rollbackPolicyAfter, paerr := capturePolicySnapshot(effectiveData)
	if paerr != nil {
		return 1, fmt.Errorf("capture policy after rollback: %w", paerr)
	}
	if !policySnapshotsEqual(rollbackPolicyBefore, rollbackPolicyAfter) {
		return 1, fmt.Errorf("%w: before=%s after=%s", ErrPolicyMutated, rollbackPolicyBefore.SHA256, rollbackPolicyAfter.SHA256)
	}
	fmt.Printf("policy_preserved=true present=%t", rollbackPolicyAfter.Present)
	if rollbackPolicyAfter.Present {
		fmt.Printf(" layout=%s sha256=%s", rollbackPolicyAfter.Layout, rollbackPolicyAfter.SHA256)
	}
	fmt.Println()
	afterOps, afterOpsExists, opsAfterErr := readOpsFingerprint(opsPath)
	if opsAfterErr != nil {
		return 1, fmt.Errorf("post-rollback operations.json fingerprint read failed: %w", opsAfterErr)
	}
	if afterOpsExists != opsBeforeExists || afterOps != beforeOps {
		return 1, fmt.Errorf("%w: operations.json changed during rollback", ErrOpsExcluded)
	}
	// Persist explicit rolled_back state in active-generation.json BEFORE
	// removing pending-generation.json (if compensating), both fsynced — EXCEPT
	// when compensating an interrupted install B over still-active generation A:
	// in that case active=A MUST remain untouched (never clobbered with B), and
	// only B's leftover pending-generation.json is removed so subsequent installs
	// (or operations on A) are no longer blocked by pending=B.
	if compensateOverActiveA {
		if err := upgrade.UnlinkAtDir(rootBdir, pendingGenName); err != nil && !errors.Is(err, syscall.ENOENT) {
			return 1, fmt.Errorf("clear interrupted pending B after E.1 compensation over active A: %w", err)
		}
		if err := upgrade.FsyncDir(rootBdir); err != nil {
			return 1, err
		}
		if err := upgrade.FsyncDir(bdir); err != nil {
			return 1, err
		}
		fmt.Printf("compensated_pending_over_active=true install_id=%s preserved_active_install_id=%s sha256=%s operations_preserved=true\n", installID, act.InstallID, origTarget)
		return 0, nil
	}
	actRaw, _ := json.Marshal(generationPointerDoc{InstallID: installID, PayloadSHA: markerSHA, State: stateRolledBack})
	if err := upgrade.AtomicInstallAt(rootBdir, activeGenName, actRaw, permState); err != nil {
		return 1, fmt.Errorf("write rolled-back active generation pointer: %w", err)
	}
	if err := upgrade.FsyncDir(rootBdir); err != nil {
		return 1, err
	}
	if err := upgrade.UnlinkAtDir(rootBdir, pendingGenName); err != nil && !errors.Is(err, syscall.ENOENT) {
		return 1, fmt.Errorf("clear compensated pending generation intent: %w", err)
	}
	if err := upgrade.FsyncDir(rootBdir); err != nil {
		return 1, err
	}
	if err := upgrade.FsyncDir(bdir); err != nil {
		return 1, err
	}
	fmt.Printf("rolled_back=%s install_id=%s mode=%04o sha256=%s operations_preserved=true (upgrader binary not used)\n", target, installID, wantPerm, origTarget)
	return 0, nil
}

// readFileChecked opens via O_NOFOLLOW pinned dirfd and returns bytes, uid, exact perm.
func readFileChecked(path string) ([]byte, uint32, uint32, error) {
	dir, err := upgrade.OpenDirWalkNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, 0, 0, err
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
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

// readOpsFingerprint returns (shaHex, exists, err): ONLY ENOENT yields
// exists=false with err=nil; any I/O/permission/symlink/permission-mode error is
// fail-closed non-nil error (never silently treated as absent).
type generationMarkerDoc struct {
	InstallID  string `json:"install_id"`
	PayloadSHA string `json:"payload_sha256"`
}

const (
	stateActive     = "active"
	stateRolledBack = "rolled_back"
)

// generationPointerDoc is the on-disk schema of active-generation.json.
// generation.marker and pending-generation.json keep the strict 2-key schema.
type generationPointerDoc struct {
	InstallID  string `json:"install_id"`
	PayloadSHA string `json:"payload_sha256"`
	State      string `json:"state,omitempty"`
}

// parseGenerationPointer parses active-generation.json strictly: 2 or 3 exact
// keys, strict hex64 sha, valid install_id, state in {"", "active", "rolled_back"}
// (empty state is legacy active pointer, canonicalized to "active"), zero
// surrounding whitespace (raw bytes MUST equal canonical JSON bytes).
func parseGenerationPointer(raw []byte) (generationPointerDoc, error) {
	var d generationPointerDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, errors.New("active-generation.json decode failed")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return d, errors.New("active-generation.json trailing data")
	}
	if !validInstallID(d.InstallID) || !isStrictHex64(d.PayloadSHA) {
		return d, errors.New("active-generation.json invalid install_id or payload_sha256")
	}
	if d.State != "" && d.State != stateActive && d.State != stateRolledBack {
		return d, errors.New("active-generation.json invalid state")
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || (len(m) != 2 && len(m) != 3) {
		return d, errors.New("active-generation.json invalid key count")
	}
	if len(m) == 3 && m["state"] == nil {
		return d, errors.New("active-generation.json missing state value")
	}
	canonState := d.State
	if canonState == "" {
		canonState = stateActive
	}
	canon, _ := json.Marshal(generationPointerDoc{InstallID: d.InstallID, PayloadSHA: d.PayloadSHA, State: canonState})
	if !bytes.Equal(raw, canon) {
		return d, errors.New("active-generation.json is not canonical JSON or has surrounding whitespace")
	}
	d.State = canonState
	return d, nil
}

// parseGenerationMarker strictly parses canonical {"install_id":...,"payload_sha256":...}
// rejecting unknown/duplicate/null fields and trailing data, and re-marshals to
// verify exact canonical byte encoding (no extra whitespace / formatting tricks).
func parseGenerationMarker(raw []byte) (string, string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d generationMarkerDoc
	if err := dec.Decode(&d); err != nil {
		return "", "", err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", "", errors.New("generation.marker trailing data")
	}
	if !validInstallID(d.InstallID) || !isStrictHex64(d.PayloadSHA) {
		return "", "", errors.New("generation.marker invalid install_id or payload_sha256 (strict 64 lowercase hex)")
	}
	if _, ok := func() (map[string]string, bool) {
		m := map[string]string{}
		if json.Unmarshal(raw, &m) != nil || len(m) != 2 {
			return nil, false
		}
		return m, true
	}(); !ok {
		return "", "", errors.New("generation.marker must have exact 2 keys")
	}
	canon, _ := json.Marshal(d)
	// Whitespace policy (code + docs/MT6000-FIRST-INSTALL.md): STRICTLY forbid
	// any surrounding whitespace (no trailing LF, spaces or tabs); bytes must
	// equal the canonical encoding byte-for-byte.
	if !bytes.Equal(raw, canon) {
		return "", "", errors.New("generation.marker is not canonical JSON or has surrounding whitespace")
	}
	return d.InstallID, d.PayloadSHA, nil
}

func fstatatNoFollowLocal(dirfd int, name string, st *syscall.Stat_t) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	const atSymlinkNoFollow = 0x100
	// arm64 SYS_NEWFSTATAT=79; amd64 SYS_NEWFSTATAT=262 (matches system_linux.go).
	trap := uintptr(262)
	if runtime.GOARCH == "arm64" {
		trap = 79
	}
	_, _, errno := syscall.RawSyscall6(trap, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(st)), atSymlinkNoFollow, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func isStrictHex64(s string) bool {
	if len(s) != 64 || strings.TrimSpace(s) != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func pendingGenerationExists(rootBdir *os.File) (bool, error) {
	raw, err := upgrade.ReadFileAtNoFollow(rootBdir, pendingGenName, 4096, uint32(os.Geteuid()), permState)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		return false, err
	}
	// Even an unparseable pending file proves an interrupted generation attempt
	// existed: return exists=true (rollback refuses on any leftover pending file).
	_, _, _ = raw, parseGenerationMarker, pExistsMarker(raw)
	return true, nil
}

func pExistsMarker(raw []byte) bool {
	_, _, err := parseGenerationMarker(raw)
	return err == nil
}

func readPendingGeneration(rootBdir *os.File) (string, string, error) {
	raw, err := upgrade.ReadFileAtNoFollow(rootBdir, pendingGenName, 4096, uint32(os.Geteuid()), permState)
	if err != nil {
		return "", "", err
	}
	return parseGenerationMarker(raw)
}

func readActiveGeneration(rootBdir *os.File) (generationPointerDoc, bool, error) {
	var d generationPointerDoc
	raw, err := upgrade.ReadFileAtNoFollow(rootBdir, activeGenName, 4096, uint32(os.Geteuid()), permState)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return d, false, nil
		}
		return d, false, fmt.Errorf("read active-generation pointer: %w", err)
	}
	// Accept legacy 2-key active pointer (no state) by upgrading to state=active.
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) == nil && len(m) == 2 {
		if id, sum, perr := parseGenerationMarker(raw); perr == nil {
			d = generationPointerDoc{InstallID: id, PayloadSHA: sum, State: stateActive}
			return d, true, nil
		}
	}
	pd, perr := parseGenerationPointer(raw)
	if perr != nil {
		return d, false, fmt.Errorf("active-generation.json invalid: %w", perr)
	}
	return pd, true, nil
}

// acquireMaintenanceLock obtains LOCK_EX|LOCK_NB on the FIXED lock path
// prefixedPath(rootClean, "/etc/daepulse/upgrade/.first-install.lock").
// Because the lock path depends ONLY on rootClean (never on effectiveData /
// caller-supplied dataDir), swapping --data-dir cannot bypass serialization.
// Rollback never creates dirs/lock files and opens the lock read-only via the
// confined openat2 lock helper (O_NONBLOCK/O_NOFOLLOW, never O_CREAT) with
// strict inode verification (regular, nlink==1, dev+ino matches fstatat
// AT_SYMLINK_NOFOLLOW, uid==0 or test euid, mode&07777==0600). Install opens via
// O_CREAT|O_EXCL 0600 (EEXIST -> non-creating Mode=0 reopen) and applies the
// same identity checks plus bounded non-blocking flock/reopen verification.
func acquireMaintenanceLock(rootClean, effectiveData, mode string) (func(), error) {
	_ = effectiveData
	lockDirPath := prefixedPath(rootClean, "/etc/daepulse") + "/" + opsRelativeDir
	wantUID := uint32(os.Geteuid())
	if mode == modeRollback {
		st, err := os.Lstat(lockDirPath)
		if err != nil || !st.IsDir() {
			return nil, errors.New("rollback fixed lock dir missing (no maintenance lock possible)")
		}
	} else {
		if err := mkdirChainNoFollow(lockDirPath, permDir); err != nil {
			return nil, err
		}
	}
	dir, err := upgrade.OpenChainDirUID(lockDirPath, permDir, wantUID)
	if err != nil {
		return nil, err
	}
	var lf *os.File
	if mode == modeRollback {
		lf, err = upgrade.OpenConfinedLockAt(dir, maintLockName, false, false)
	} else {
		lf, err = upgrade.OpenConfinedLockAt(dir, maintLockName, true, true)
	}
	if err != nil {
		_ = dir.Close()
		return nil, fmt.Errorf("open maintenance lock inode (rollback never creates): %w", err)
	}
	lfd := int(lf.Fd())
	// Verify inode attributes and fstat vs fstatat(AT_SYMLINK_NOFOLLOW) identity.
	var fst, lst syscall.Stat_t
	if err := syscall.Fstat(lfd, &fst); err != nil {
		_ = lf.Close()
		_ = dir.Close()
		return nil, err
	}
	if err := fstatatNoFollowLocal(int(dir.Fd()), maintLockName, &lst); err != nil ||
		fst.Dev != lst.Dev || fst.Ino != lst.Ino ||
		fst.Mode&syscall.S_IFMT != syscall.S_IFREG || fst.Nlink != 1 ||
		fst.Uid != wantUID || fst.Mode&07777 != 0600 {
		_ = lf.Close()
		_ = dir.Close()
		return nil, errors.New("maintenance lock inode attribute/identity check failed")
	}
	if err := syscall.Flock(lfd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lf.Close()
		_ = dir.Close()
		return nil, fmt.Errorf("maintenance flock held by another process: %w", err)
	}
	if err := upgrade.VerifyReopenedIdentityAt(dir, maintLockName, lf, wantUID, 0600); err != nil {
		_ = syscall.Flock(lfd, syscall.LOCK_UN)
		_ = lf.Close()
		_ = dir.Close()
		return nil, errors.New("maintenance lock inode changed after flock")
	}
	_ = dir.Close()
	return func() {
		_ = syscall.Flock(lfd, syscall.LOCK_UN)
		_ = lf.Close()
	}, nil
}

func readOpsFingerprint(path string) (string, bool, error) {
	b, _, _, err := readFileChecked(path)
	if err == nil {
		return shaHex(b), true, nil
	}
	if errors.Is(err, syscall.ENOENT) {
		return "", false, nil
	}
	return "", false, err
}

func readOriginalManifest(bdir *os.File) (map[string]string, bool, error) {
	raw, err := upgrade.ReadFileAtNoFollow(bdir, "original.json", 16<<20, uint32(os.Geteuid()), permState)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		return nil, false, err
	}
	m := map[string]string{}
	if json.Unmarshal(raw, &m) != nil {
		return nil, false, ErrFingerprint
	}
	return m, true, nil
}

// crossCheckOriginalManifest cross-checks original.json against state-manifest.json
// and ensures __target__ is either a valid sha or the explicit absent marker.
func crossCheckOriginalManifest(bdir *os.File, orig map[string]string) error {
	smRaw, err := upgrade.ReadFileAtNoFollow(bdir, "state-manifest.json", 16<<20, uint32(os.Geteuid()), permState)
	if err != nil {
		return fmt.Errorf("%w: read state-manifest.json: %v", ErrFingerprint, err)
	}
	sm := map[string]string{}
	if json.Unmarshal(smRaw, &sm) != nil {
		return ErrFingerprint
	}
	targetSHA, hasTarget := orig["__target__"]
	if !hasTarget || (targetSHA != targetAbsentMark && !isStrictHex64(targetSHA)) {
		return fmt.Errorf("%w: invalid __target__ value in original.json", ErrFingerprint)
	}
	for k, v := range sm {
		if !isStrictHex64(v) || isReservedStateRel(k) {
			return fmt.Errorf("%w: state-manifest.json reserved key or bad sha %s", ErrFingerprint, k)
		}
		if !isWhitelistedStateRel(k) {
			return fmt.Errorf("%w: state-manifest.json key %s", ErrStatePathOutOfBounds, k)
		}
		if orig[k] != v {
			return fmt.Errorf("%w: original.json and state-manifest.json disagree for %s", ErrFingerprint, k)
		}
	}
	for k := range orig {
		if strings.HasPrefix(k, "__") {
			continue
		}
		if isReservedStateRel(k) {
			return fmt.Errorf("%w: reserved state key %s in original.json", ErrFingerprint, k)
		}
		if !isWhitelistedStateRel(k) {
			return fmt.Errorf("%w: original.json key %s", ErrStatePathOutOfBounds, k)
		}
		if _, ok := sm[k]; !ok {
			return fmt.Errorf("%w: state-manifest.json missing key %s recorded in original.json", ErrFingerprint, k)
		}
	}
	if _, err := readStateLayoutMetadata(bdir, sm); err != nil {
		return err
	}
	rawLayout, lerr := upgrade.ReadFileAtNoFollow(bdir, stateLayoutFile, 16<<20, uint32(os.Geteuid()), permState)
	if lerr == nil {
		want, has := orig[stateLayoutSHAKey]
		if !has || !isStrictHex64(want) {
			return fmt.Errorf("%w: state-layout.json exists without valid original.json %s binding", ErrFingerprint, stateLayoutSHAKey)
		}
		if shaHex(rawLayout) != want {
			return fmt.Errorf("%w: state-layout.json digest mismatch with original.json %s", ErrFingerprint, stateLayoutSHAKey)
		}
	} else if errors.Is(lerr, syscall.ENOENT) {
		if _, has := orig[stateLayoutSHAKey]; has {
			return fmt.Errorf("%w: state-layout.json missing but original.json binds %s", ErrFingerprint, stateLayoutSHAKey)
		}
	} else {
		return fmt.Errorf("read state-layout.json during manifest cross-check: %w", lerr)
	}
	return nil
}

// removeTargetNoFollow unlinks an originally-absent target safely via pinned
// dirfd after verifying the current node is a regular non-symlink file.
// targetSHAOpenatNoFollow opens target under pdir with O_NOFOLLOW and streams
// its SHA-256 from the opened FD, returning (sha, dev, ino, err).
func targetSHAOpenatNoFollow(pdir *os.File, base string) (string, uint64, uint64, error) {
	fd, err := syscall.Openat(int(pdir.Fd()), base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", 0, 0, err
	}
	f := os.NewFile(uintptr(fd), base)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return "", 0, 0, ErrUnsafeTarget
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if err != nil || n > 64<<20 || n != st.Size {
		return "", 0, 0, ErrUnsafeTarget
	}
	return hex.EncodeToString(h.Sum(nil)), uint64(st.Dev), uint64(st.Ino), nil
}

// removeTargetNoFollow unlinks an originally-absent target ONLY if its current
// content sha256 matches wantSHA. It re-opens and re-hashes the pinned FD inside
// PHASE 2 right before unlinkat (verifying identical inode + sha) to close TOCTOU.
func removeTargetNoFollow(pdir *os.File, base, fullPath, wantSHA string) error {
	sha, dev, ino, err := targetSHAOpenatNoFollow(pdir, base)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			// Already removed (idempotent rollback re-entry): still fsync dir.
			return upgrade.FsyncDir(pdir)
		}
		return err
	}
	if sha != wantSHA {
		return fmt.Errorf("%w: target current sha %s != generation installed %s; refusing unlink (modified or newer generation)", ErrFingerprint, sha, wantSHA)
	}
	// PHASE 2 pre-unlink re-verification on fresh pinned FD + inode identity check.
	sha2, dev2, ino2, err2 := targetSHAOpenatNoFollow(pdir, base)
	if err2 != nil || sha2 != wantSHA || dev2 != dev || ino2 != ino {
		return fmt.Errorf("%w: target changed between precheck and unlink; aborting removal", ErrFingerprint)
	}
	if err := syscall.Unlinkat(int(pdir.Fd()), base); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	if err := upgrade.FsyncDir(pdir); err != nil {
		return err
	}
	if _, err := os.Lstat(fullPath); !errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("target still present after unlink: %s", fullPath)
	}
	return nil
}

var ErrUnsafeTarget = errors.New("unsafe target node")

// isReservedStateRel hard-rejects protected state/lock/credential names,
// absolute paths, traversal ("..") and symlink-ambiguous components from any
// state archive manifest or restore path. Reserved names are rejected anywhere
// in the path tree (not just at root): operations.json, .first-install.lock,
// enablement.json.
func isReservedStateRel(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") || strings.ContainsRune(rel, 0) {
		return true
	}
	clean := filepath.Clean(rel)
	if clean == "." || clean != rel {
		return true
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." {
			return true
		}
		if part == opsFileName || strings.Contains(part, opsFileName) ||
			part == maintLockName || part == "enablement.json" {
			return true
		}
	}
	return false
}

// verifyBackupArchiveIntegrity verifies that every file recorded in
// state-manifest.json still exists inside the backup archive with exact sha256.
func verifyBackupArchiveIntegrity(bdir *os.File) error {
	stateRoot, err := upgrade.OpenDirAt(bdir, "state")
	if err != nil {
		return fmt.Errorf("%w: open backup state root: %v", ErrFingerprint, err)
	}
	defer stateRoot.Close()
	raw, err := upgrade.ReadFileAtNoFollow(bdir, "state-manifest.json", 16<<20, uint32(os.Geteuid()), permState)
	if err != nil {
		return err
	}
	manifest := map[string]string{}
	if json.Unmarshal(raw, &manifest) != nil {
		return ErrFingerprint
	}
	if _, err := readStateLayoutMetadata(bdir, manifest); err != nil {
		return err
	}
	if len(manifest) > stateMaxTotalFiles {
		return fmt.Errorf("%w: state archive file count %d exceeds limit %d", ErrStateLimitExceeded, len(manifest), stateMaxTotalFiles)
	}
	var totalBytes uint64
	for rel, sum := range manifest {
		if isReservedStateRel(rel) {
			return fmt.Errorf("%w: reserved path %s in state archive manifest", ErrOpsExcluded, rel)
		}
		if !isWhitelistedStateRel(rel) {
			return fmt.Errorf("%w: path %s in state archive manifest", ErrStatePathOutOfBounds, rel)
		}
		if !isStrictHex64(sum) {
			return fmt.Errorf("%w: non-canonical sha for %s", ErrFingerprint, rel)
		}
		b, err := readBackupStateFile(stateRoot, rel)
		if err != nil || shaHex(b) != sum {
			return fmt.Errorf("%w: archived state backup %s tampered", ErrFingerprint, rel)
		}
		totalBytes = saturatingAdd(totalBytes, uint64(len(b)))
		if totalBytes > stateMaxTotalBytes {
			return fmt.Errorf("%w: archived state total bytes exceeds limit %d", ErrStateLimitExceeded, stateMaxTotalBytes)
		}
	}
	// Also verify no UNRECORDED files sit inside the backup state/ archive.
	actual, err := collectArchiveStateFiles(stateRoot, "")
	if err != nil {
		return err
	}
	if len(actual) > stateMaxTotalFiles {
		return fmt.Errorf("%w: archived state file count %d exceeds limit %d", ErrStateLimitExceeded, len(actual), stateMaxTotalFiles)
	}
	if len(actual) != len(manifest) {
		return fmt.Errorf("%w: archived state file count %d != manifest count %d", ErrFingerprint, len(actual), len(manifest))
	}
	for _, rel := range actual {
		if _, ok := manifest[rel]; !ok {
			return fmt.Errorf("%w: unrecorded file %s in state archive", ErrFingerprint, rel)
		}
	}
	if err := verifyReadOnlyPolicyBackup(bdir); err != nil {
		return err
	}
	return nil
}

func collectArchiveStateFiles(dir *os.File, prefix string) ([]string, error) {
	ents, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ent := range ents {
		rel := ent.Name()
		if prefix != "" {
			rel = filepath.Join(prefix, rel)
		}
		if ent.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink in state archive", ErrFingerprint)
		}
		if ent.IsDir() {
			sub, err := upgrade.OpenDirAt(dir, ent.Name())
			if err != nil {
				return nil, err
			}
			children, serr := collectArchiveStateFiles(sub, rel)
			_ = sub.Close()
			if serr != nil {
				return nil, serr
			}
			out = append(out, children...)
		} else {
			out = append(out, rel)
		}
	}
	return out, nil
}

// backupPrivateState saves existing private state files into bdir/state/...
// and returns the relative-path -> sha256 manifest map.
func backupPrivateState(bdir *os.File, dataDir string) (map[string]string, error) {
	entries, err := scanPrivateStateEntries(dataDir)
	if err != nil {
		return nil, err
	}
	// Capture read-only policy evidence from the scanned entry (never archive
	// or modify quality/policy.json).
	var policyBefore policySnapshot
	var policyBytes []byte
	policyFound := false
	if pe, ok := entries[policyRel]; ok {
		pb, perr := readStateEntryChecked(pe)
		if perr != nil {
			return nil, fmt.Errorf("read policy evidence %s: %w", policyRel, perr)
		}
		policyBefore = policySnapshotFromEntry(pe, pb)
		policyBytes = pb
		policyFound = true
	} else {
		policyBefore = policySnapshot{Present: false, Rel: policyRel}
	}
	manifest := map[string]string{}
	layouts := map[string]string{}
	for _, rel := range sortedStateRels(entries) {
		if isPolicyStateRel(rel) {
			// quality/policy.json is read-only evidence only; never archive it.
			continue
		}
		if isReservedStateRel(rel) {
			// Protected runtime files (operations.json, enablement.json,
			// .first-install.lock) are NEVER archived into state backups.
			continue
		}
		e := entries[rel]
		b, rerr := readStateEntryChecked(e)
		if rerr != nil {
			return nil, fmt.Errorf("backup state %s: %w", rel, rerr)
		}
		if err := writeStateInBackup(bdir, rel, b); err != nil {
			return nil, err
		}
		manifest[rel] = shaHex(b)
		layouts[rel] = e.Layout
	}
	// Rescan after reading/writing to detect any concurrent live state changes.
	afterEntries, err := scanPrivateStateEntries(dataDir)
	if err != nil {
		return nil, err
	}
	if err := verifyStateScanUnchanged(entries, afterEntries); err != nil {
		return nil, err
	}
	// Also verify policy content itself did not change between evidence read and
	// the post-scan snapshot.
	if policyFound {
		afterPolicy, ok := afterEntries[policyRel]
		if !ok {
			return nil, fmt.Errorf("%w: policy disappeared during backup", ErrStateScanChanged)
		}
		afterBytes, rerr := readStateEntryChecked(afterPolicy)
		if rerr != nil {
			return nil, rerr
		}
		if !policySnapshotsEqual(policyBefore, policySnapshotFromEntry(afterPolicy, afterBytes)) {
			return nil, fmt.Errorf("%w: policy changed during backup", ErrStateScanChanged)
		}
	} else if _, ok := afterEntries[policyRel]; ok {
		return nil, fmt.Errorf("%w: policy appeared during backup", ErrStateScanChanged)
	}
	// Always materialize bdir/state (0700) even when zero private state files
	// were present, so archive verification/reuse/rollback see a consistent dir.
	stateDir, derr := upgrade.MkdirAtDir(bdir, "state", permDir)
	if derr != nil {
		return nil, derr
	}
	_ = stateDir.Close()
	layoutRaw, _ := json.Marshal(layouts)
	if err := upgrade.AtomicInstallAt(bdir, stateLayoutFile, layoutRaw, permState); err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(manifest)
	if err := upgrade.AtomicInstallAt(bdir, "state-manifest.json", raw, permState); err != nil {
		return nil, err
	}
	evidence := policyEvidence{
		Schema: 1, Rel: policyRel, Boundary: "/etc/daepulse/data/quality/policy.json", Before: policyBefore,
	}
	if policyFound {
		if err := writeReadOnlyPolicyBackup(bdir, policyBytes); err != nil {
			return nil, err
		}
		evidence.BackupFile = policyBackupFile
		evidence.BackupSHA256 = policyBefore.SHA256
		evidence.BackupMode = permReadOnly
	}
	if err := writePolicyEvidence(bdir, evidence); err != nil {
		return nil, err
	}
	return manifest, nil
}

// verifyBackedUpStateFingerprints compares on-disk private state fingerprints
// against the recorded original backup manifest (fail-closed on non-ENOENT I/O
// errors — never treats permission/IO error as missing).
func verifyBackedUpStateFingerprints(bdir *os.File, dataDir string) error {
	want, ok, err := readOriginalManifest(bdir)
	if err != nil || !ok {
		return fmt.Errorf("read original backup manifest failed: %v", err)
	}
	stateManifest := map[string]string{}
	for rel, sum := range want {
		if rel == "__target__" || strings.HasPrefix(rel, "__") {
			continue
		}
		stateManifest[rel] = sum
	}
	layouts, err := readStateLayoutMetadata(bdir, stateManifest)
	if err != nil {
		return err
	}
	for rel, sum := range stateManifest {
		if isPolicyStateRel(rel) {
			// Policy is evidence-only and never restored/overwritten; old
			// backups may contain a policy archive entry that maps to legacy.
			continue
		}
		dst, perr := stateLivePath(dataDir, layouts[rel], rel)
		if perr != nil {
			return perr
		}
		b, _, _, err := readFileChecked(dst)
		if err != nil || shaHex(b) != sum {
			return fmt.Errorf("%w: state file %s fingerprint mismatch (err=%v)", ErrFingerprint, rel, err)
		}
	}
	return nil
}

func writeStateInBackup(bdir *os.File, rel string, data []byte) error {
	if isReservedStateRel(rel) {
		return ErrOpsExcluded
	}
	if isPolicyStateRel(rel) {
		return ErrPolicyProtected
	}
	if !isWhitelistedStateRel(rel) {
		return fmt.Errorf("%w: %s", ErrStatePathOutOfBounds, rel)
	}
	dirPath := filepath.Join("state", filepath.Dir(rel))
	parts := splitCleanParts(dirPath)
	// Recursion per component closes child handle explicitly on every return
	// path (no deferred slice closes, no loop-carried open FDs).
	return withSubdirChain(bdir, parts, permDir, func(leaf *os.File) error {
		return upgrade.AtomicInstallAt(leaf, filepath.Base(rel), data, permState)
	})
}

func splitCleanParts(rel string) []string {
	var out []string
	for _, p := range strings.Split(filepath.Clean(rel), string(filepath.Separator)) {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

// withSubdirChain opens (creating 0700 if missing) each component relative to
// root dirfd, invoking fn on the leaf dir and closing each opened child FD
// before unwinding. Maximum parts are bounded by state-relative path depth.
func withSubdirChain(root *os.File, parts []string, perm uint32, fn func(*os.File) error) error {
	if len(parts) == 0 {
		return fn(root)
	}
	next, err := upgrade.MkdirAtDir(root, parts[0], perm)
	if err != nil {
		return err
	}
	defer next.Close()
	return withSubdirChain(next, parts[1:], perm, fn)
}

func readSubdirFileChain(root *os.File, parts []string, maxBytes int64, perm uint32) ([]byte, error) {
	if len(parts) == 1 {
		return upgrade.ReadFileAtNoFollow(root, parts[0], maxBytes, uint32(os.Geteuid()), perm)
	}
	next, err := upgrade.OpenDirAt(root, parts[0])
	if err != nil {
		return nil, err
	}
	defer next.Close()
	return readSubdirFileChain(next, parts[1:], maxBytes, perm)
}

// preflightRestoreStateLayout validates (read-only) that restoring the backup's
// recorded state layouts cannot collide with same-name live state in the
// opposite layout. It performs no writes and is called before target/state
// mutation on rollback and E.1 compensation.
func preflightRestoreStateLayout(bdir *os.File, dataDir string) error {
	raw, err := upgrade.ReadFileAtNoFollow(bdir, "state-manifest.json", 16<<20, uint32(os.Geteuid()), permState)
	if err != nil {
		return fmt.Errorf("read state-manifest.json before restore preflight: %w", err)
	}
	manifest := map[string]string{}
	if json.Unmarshal(raw, &manifest) != nil {
		return ErrFingerprint
	}
	layouts, err := readStateLayoutMetadata(bdir, manifest)
	if err != nil {
		return err
	}
	liveEntries, err := scanPrivateStateEntries(dataDir)
	if err != nil {
		return err
	}
	for rel := range manifest {
		if strings.HasPrefix(rel, "__") || isPolicyStateRel(rel) {
			continue
		}
		if !isWhitelistedStateRel(rel) {
			return fmt.Errorf("%w: %s", ErrStatePathOutOfBounds, rel)
		}
		layout := layouts[rel]
		if live, exists := liveEntries[rel]; exists && live.Layout != layout {
			return fmt.Errorf("%w: restoring %s to %s layout conflicts with live %s layout", ErrStateLayoutConflict, rel, layout, live.Layout)
		}
	}
	return nil
}

func restorePrivateState(bdir *os.File, dataDir string) error {
	// Open backup root state dir; missing backup state dir is fine for fresh install.
	stateRoot, err := upgrade.OpenDirAt(bdir, "state")
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	defer stateRoot.Close()
	raw, err := upgrade.ReadFileAtNoFollow(bdir, "state-manifest.json", 16<<20, uint32(os.Geteuid()), permState)
	if err != nil {
		return fmt.Errorf("read state-manifest.json: %w", err)
	}
	manifest := map[string]string{}
	if json.Unmarshal(raw, &manifest) != nil {
		return ErrFingerprint
	}
	layouts, err := readStateLayoutMetadata(bdir, manifest)
	if err != nil {
		return err
	}
	type restoreItem struct {
		rel    string
		layout string
		dst    string
		b      []byte
	}
	if len(manifest) > stateMaxTotalFiles {
		return fmt.Errorf("%w: state manifest file count %d exceeds limit %d", ErrStateLimitExceeded, len(manifest), stateMaxTotalFiles)
	}
	// Read-only dual-layout precheck BEFORE any live state or target write:
	// restoring into a layout that already has the same relative path in the
	// opposite layout would create a conflicting dual-layout state.
	liveEntries, lerr := scanPrivateStateEntries(dataDir)
	if lerr != nil {
		return lerr
	}
	var items []restoreItem
	totalBytes := uint64(0)
	// Prevalidate every manifest entry and read/verify the archive before any
	// live state mutation. Policy entries (present only in legacy 0.4.0
	// backups) are intentionally skipped and never overwritten/deleted.
	for rel, sum := range manifest {
		if isReservedStateRel(rel) {
			return ErrOpsExcluded
		}
		if !isWhitelistedStateRel(rel) {
			return fmt.Errorf("%w: %s", ErrStatePathOutOfBounds, rel)
		}
		if !isStrictHex64(sum) {
			return ErrFingerprint
		}
		if isPolicyStateRel(rel) {
			continue
		}
		b, rerr := readBackupStateFile(stateRoot, rel)
		if rerr != nil {
			return fmt.Errorf("read backup state %s: %w", rel, rerr)
		}
		if shaHex(b) != sum {
			return fmt.Errorf("%w: backup manifest sha mismatch for %s", ErrFingerprint, rel)
		}
		totalBytes = saturatingAdd(totalBytes, uint64(len(b)))
		if totalBytes > stateMaxTotalBytes {
			return fmt.Errorf("%w: restore state total bytes exceeds limit %d", ErrStateLimitExceeded, stateMaxTotalBytes)
		}
		layout := layouts[rel]
		if live, exists := liveEntries[rel]; exists && live.Layout != layout {
			return fmt.Errorf("%w: restoring %s to %s layout conflicts with live %s layout", ErrStateLayoutConflict, rel, layout, live.Layout)
		}
		dst, perr := stateLivePath(dataDir, layout, rel)
		if perr != nil {
			return perr
		}
		items = append(items, restoreItem{rel: rel, layout: layout, dst: dst, b: b})
	}
	policyBefore, err := capturePolicySnapshot(dataDir)
	if err != nil {
		return fmt.Errorf("capture policy before state restore: %w", err)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].rel < items[j].rel })
	for _, it := range items {
		if err := atomicWriteStatePath(it.dst, it.b); err != nil {
			return fmt.Errorf("restore state %s: %w", it.rel, err)
		}
	}
	policyAfter, err := capturePolicySnapshot(dataDir)
	if err != nil {
		return fmt.Errorf("capture policy after state restore: %w", err)
	}
	if !policySnapshotsEqual(policyBefore, policyAfter) {
		return fmt.Errorf("%w: policy changed during state restore", ErrPolicyMutated)
	}
	return nil
}

func readBackupStateFile(root *os.File, rel string) ([]byte, error) {
	if isReservedStateRel(rel) {
		return nil, ErrOpsExcluded
	}
	parts := splitCleanParts(rel)
	if len(parts) == 0 {
		return nil, ErrUnsafePath
	}
	return readSubdirFileChain(root, parts, stateMaxFileBytes, permState)
}

// atomicWriteStatePath writes 0600 file via pinned dirfd chain, creating missing
// private subdirectories 0700 as needed, then reopens to verify exact 0600 + sha.
func atomicWriteStatePath(dst string, data []byte) error {
	if len(data) > stateMaxFileBytes {
		return fmt.Errorf("%w: state data size=%d exceeds per-file limit %d", ErrStateLimitExceeded, len(data), stateMaxFileBytes)
	}
	dirPath := filepath.Dir(dst)
	base := filepath.Base(dst)
	if base == opsFileName || base == maintLockName || base == "enablement.json" {
		return ErrOpsExcluded
	}
	cleanSlash := filepath.ToSlash(filepath.Clean(dst))
	if cleanSlash == "/"+policyRel || strings.HasSuffix(cleanSlash, "/"+policyRel) {
		return ErrPolicyProtected
	}
	// Walk from /etc or root prefix safely component by component.
	absClean := filepath.Clean(dirPath)
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	root := os.NewFile(uintptr(rootFD), "/")
	defer root.Close()
	dir, err := mkdirChainRel(root, splitCleanParts(absClean), permDir, true)
	if err != nil {
		return err
	}
	defer dir.Close()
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
// when absent (seq=1, phases={}) using O_EXCL create inside a shared flock on
// operations.lock (same lock inode as server.operations_prod.go). If it already
// exists (including a concurrent writer's higher seq), it validates and leaves
// it untouched (monotonic seq is NEVER reset to a lower value).
func ensureFirstInstallOpsHighWater(dataDir string, uid uint32) error {
	upDirPath := filepath.Join(dataDir, opsRelativeDir)
	if err := mkdirChainNoFollow(upDirPath, permDir); err != nil {
		return err
	}
	dir, err := upgrade.OpenChainDirUID(upDirPath, permDir, uid)
	if err != nil {
		return err
	}
	defer dir.Close()

	lf, err := upgrade.OpenConfinedLockAt(dir, "operations.lock", true, true)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := upgrade.ValidateConfinedLockFile(lf, uid, 0600); err != nil {
		return err
	}
	lfd := int(lf.Fd())
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Flock(lfd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			return err
		}
		if !time.Now().Before(deadline) {
			return errors.New("operations.lock timeout initializing first-install high-water")
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer syscall.Flock(lfd, syscall.LOCK_UN)
	if err := upgrade.VerifyReopenedIdentityAt(dir, "operations.lock", lf, uid, 0600); err != nil {
		return err
	}

	existing, rerr := upgrade.ReadFileAtNoFollow(dir, opsFileName, 64<<10, uid, 0600)
	if rerr == nil {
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
	// O_WRONLY|O_CREAT|O_EXCL: if another process created it since our read,
	// never overwrite — re-read and validate the winner's high-water instead.
	fd, err := syscall.Openat(int(dir.Fd()), opsFileName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if errors.Is(err, syscall.EEXIST) {
		back, rerr2 := upgrade.ReadFileAtNoFollow(dir, opsFileName, 64<<10, uid, 0600)
		var doc struct {
			Seq uint64 `json:"seq"`
		}
		if rerr2 != nil || json.Unmarshal(back, &doc) != nil || doc.Seq == 0 {
			return ErrFingerprint
		}
		return nil
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), opsFileName)
	_, werr := f.Write(raw)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		return ErrFingerprint
	}
	back, err := upgrade.ReadFileAtNoFollow(dir, opsFileName, 64<<10, uid, 0600)
	if err != nil || string(back) != string(raw) {
		return errors.New("operations.json high-water reopen verify failed")
	}
	return upgrade.FsyncDir(dir)
}

// mkdirChainNoFollow walks/creates directory components via mkdirat on pinned
// dirfds and applies permissions with fchmod on the opened FD (never os.Chmod
// by path, which would follow symlinks).
func mkdirChainNoFollow(path string, perm uint32) error {
	absClean := filepath.Clean(path)
	if absClean == "/" || absClean == "." {
		return ErrUnsafePath
	}
	rootFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	root := os.NewFile(uintptr(rootFD), "/")
	defer root.Close()
	leaf, err := mkdirChainRel(root, splitCleanParts(absClean), perm, true)
	if leaf != nil {
		_ = leaf.Close()
	}
	return err
}

// mkdirChainRel walks/creates components relative to parent dirfd without
// symlink following. Intermediate components are opened and closed immediately
// at each recursion level; only the leaf is chmodded via Fchmod on its open FD
// (returned open so caller can also write atomically via dirfd before closing).
func mkdirChainRel(parent *os.File, parts []string, perm uint32, leafOnlyChmod bool) (*os.File, error) {
	if len(parts) == 0 {
		return nil, ErrUnsafePath
	}
	next, oerr := openMkdirChild(parent, parts[0], perm)
	if oerr != nil {
		return nil, oerr
	}
	isLeaf := len(parts) == 1
	if isLeaf || !leafOnlyChmod {
		if err := syscall.Fchmod(int(next.Fd()), perm); err != nil {
			next.Close()
			return nil, err
		}
	}
	if isLeaf {
		return next, nil
	}
	leaf, err := mkdirChainRel(next, parts[1:], perm, leafOnlyChmod)
	next.Close() // explicit close of parent before returning; leaf stays open
	return leaf, err
}

func openMkdirChild(parent *os.File, name string, perm uint32) (*os.File, error) {
	created := false
	fd, oerr := syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(oerr, syscall.ENOENT) {
		if merr := syscall.Mkdirat(int(parent.Fd()), name, perm); merr != nil && !errors.Is(merr, syscall.EEXIST) {
			return nil, merr
		}
		created = true
		fd, oerr = syscall.Openat(int(parent.Fd()), name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	}
	if oerr != nil {
		return nil, oerr
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		syscall.Close(fd)
		return nil, ErrUnsafePath
	}
	// Newly created intermediate dirs also need fchmod (umask may strip bits).
	if created {
		if err := syscall.Fchmod(fd, perm); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	return os.NewFile(uintptr(fd), name), nil
}

var ErrUnsafePath = errors.New("unsafe non-directory or symlink path component")
