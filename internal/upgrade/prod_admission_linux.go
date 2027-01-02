//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// Test-overridable indirections defaulting to the real production behavior.
var (
	prodFetchTarget     = FetchProductionTarget
	prodNewAdmissionEnv = func(paths ProductionPaths) environment { return newProdRecoverEnv(paths) }
)

// ProdAdmitRequest carries the already-authenticated panel admission request.
type ProdAdmitRequest struct {
	Job, Action, Target, Session string
	// Fields below are optional test seams; production server supplies the
	// authenticated origin check result and its enablement checker.
	Origin          string
	Authenticated   bool
	OriginOK        bool
	Parts           map[string][]byte // nil = online; non-nil = offline upload
	OnArmed         func()            // non-blocking writerGateMiddleware close
	CheckEnablement func() error
	// ReserveJournal persists the operations.json preparing reservation inside
	// the exclusive vault lock AFTER the in-lock D6 recheck and BEFORE any vault
	// state/material write. Returns (false,nil) when busy and (false,err) on I/O.
	ReserveJournal func() (bool, error)
}

type prodAdmissionHook struct {
	paths       ProductionPaths
	floor       ProductionReleaseMaterials
	current     ProductionReleaseMaterials
	target      ProductionReleaseMaterials
	targetRawA  []byte
	targetSigA  []byte
	backupSHA   string
	req         ProdAdmitRequest
	armedCb     func()
	checkD6     func() error
	reserve     func() (bool, error)
	nowFn       func() time.Time
	err         error
	d6Fail      bool
	reserveFail bool
}

func (h *prodAdmissionHook) grace() time.Duration { return time.Second }

func (h *prodAdmissionHook) checkEnablement() error {
	if h.checkD6 != nil {
		return h.checkD6()
	}
	cred := h.paths.Enablement
	if cred == "" {
		cred = ProductionEnablementPath
	}
	upg := h.paths.Upgrader
	if upg == "" {
		upg = EnablementTargetUpgraderPath
	}
	initS := h.paths.InitScript
	if initS == "" {
		initS = EnablementTargetInitPath
	}
	_, err := CheckLocalEnablement(cred, upg, initS, 0, 0)
	return err
}

// preLock runs under the exclusive vault lock BEFORE ticket consumption or
// any write. It only re-reads D6 and re-verifies signed material bytes on disk.
func (h *prodAdmissionHook) preLock(v *vault) int {
	h.err = nil
	h.d6Fail = false
	if err := h.checkEnablement(); err != nil {
		h.err = err
		h.d6Fail = true
		return 503
	}
	floor, err := resolveFloorMaterials(h.paths)
	if err != nil {
		h.err = err
		return 409
	}
	h.floor = floor
	cur, err := resolveCurrentMaterials(v, h.paths, floor)
	if err != nil {
		h.err = err
		return 409
	}
	h.current = cur
	if b, _, rerr := v.read("panel", 0555); rerr == nil {
		if !bytesEqualConst(b, h.current.PanelBytes) || digest(b) != h.current.PanelSHA {
			h.err = errors.New("vault panel differs from signed current release material")
			return 409
		}
	} else if !errors.Is(rerr, syscall.ENOENT) {
		h.err = rerr
		return 409
	}
	// In-lock D6 check passed and all read-only preconditions succeeded. Only
	// NOW may the operations.json reservation (the first persistent write) run.
	if h.reserve != nil {
		ok, rerr := h.reserve()
		h.reserve = nil
		if rerr != nil {
			h.err = rerr
			h.reserveFail = true
			return 503
		}
		if !ok {
			h.err = errors.New("upgrade operation already in progress or replayed")
			return 409
		}
	}
	return 0
}

// ensureVaultReady runs only after the one-time ticket binding was validated,
// right before any state/material write. It lands the offline-re-verifiable
// 0.4.0 floor material and initializes the vault panel copy from verified
// P-signed release bytes when absent.
func (h *prodAdmissionHook) ensureVaultReady(v *vault) int {
	if err := PersistRollbackFloor(v, h.floor); err != nil {
		h.err = err
		return 409
	}
	if _, err := VerifyPersistedRollbackFloor(v); err != nil {
		h.err = err
		return 409
	}
	// Persist per-version verified material sets (M/S/A/A.sig + original
	// artifacts) so rollback to any previously verified >=0.4.0 version uses that
	// version's own R credential, never the floor's credential.
	if err := PersistVersionMaterials(v, h.floor, h.floor.Files[RecoveryAuthName], h.floor.Files[RecoveryAuthSignatureName]); err != nil {
		h.err = err
		return 500
	}
	if h.current.Version != "" {
		if len(h.current.Files[RecoveryAuthName]) == 0 || len(h.current.Files[RecoveryAuthSignatureName]) == 0 {
			h.err = errors.New("current release material missing recovery authorization")
			return 409
		}
		if err := PersistVersionMaterials(v, h.current, h.current.Files[RecoveryAuthName], h.current.Files[RecoveryAuthSignatureName]); err != nil {
			h.err = err
			return 500
		}
	}
	if b, _, rerr := v.read("panel", 0555); errors.Is(rerr, syscall.ENOENT) {
		if _, cerr := v.create("panel", h.current.PanelBytes, 0555); cerr != nil {
			h.err = cerr
			return 500
		}
		if !bytesEqualConst(b, h.current.PanelBytes) {
			// unreachable guard; re-read below
		}
	} else if rerr != nil {
		h.err = rerr
		return 409
	}
	panel, _, rerr := v.read("panel", 0555)
	if rerr != nil || !bytesEqualConst(panel, h.current.PanelBytes) || digest(panel) != h.current.PanelSHA {
		h.err = errors.New("vault panel initialization verification failed")
		return 500
	}
	return 0
}

func bytesEqualConst(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func (h *prodAdmissionHook) spaceOK(old, next int) bool {
	if old <= 0 || next <= 0 {
		return false
	}
	vaultDir := h.paths.VaultDir
	if vaultDir == "" {
		vaultDir = ProductionVaultDir
	}
	panelDir := filepath.Dir(h.paths.PanelBin)
	if panelDir == "" || panelDir == "." {
		panelDir = "/usr/bin"
	}
	type agg struct {
		availBytes  uint64
		availInodes uint64
		needBytes   uint64
		needInodes  uint64
		block       uint64
	}
	perDev := map[uint64]*agg{}
	add := func(path string, needBytes, needInodes uint64) bool {
		cap, err := filesystemCapacityPath(path)
		if err != nil {
			return false
		}
		a := perDev[cap.dev]
		if a == nil {
			a = &agg{availBytes: cap.availBytes, availInodes: cap.availInodes, block: cap.block}
			perDev[cap.dev] = a
		} else {
			if cap.availBytes < a.availBytes {
				a.availBytes = cap.availBytes
			}
			if cap.availInodes < a.availInodes {
				a.availInodes = cap.availInodes
			}
		}
		a.needBytes = satAddU64(a.needBytes, needBytes)
		a.needInodes = satAddU64(a.needInodes, needInodes)
		return true
	}
	targetBytes := uint64(old)*2 + uint64(next) + (4 << 20)
	vaultBytes := uint64(old)*2 + uint64(next) + (8 << 20)
	if !add(vaultDir, vaultBytes, 64) || !add(panelDir, targetBytes+(2<<20), 64) {
		return false
	}
	for _, a := range perDev {
		need := a.needBytes
		if a.block > 0 && need%a.block != 0 {
			if need > ^uint64(0)-(a.block-need%a.block) {
				return false
			}
			need += a.block - need%a.block
		}
		if a.availBytes < need || a.availInodes < a.needInodes {
			return false
		}
	}
	return true
}

func satAddU64(a, b uint64) uint64 {
	if b > ^uint64(0)-a {
		return ^uint64(0)
	}
	return a + b
}

type fsCap struct {
	dev         uint64
	block       uint64
	availBytes  uint64
	availInodes uint64
}

func filesystemCapacityPath(path string) (fsCap, error) {
	p := filepath.Clean(path)
	for {
		fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err == nil {
			defer syscall.Close(fd)
			var st syscall.Stat_t
			var fs syscall.Statfs_t
			if syscall.Fstat(fd, &st) != nil || syscall.Fstatfs(fd, &fs) != nil {
				return fsCap{}, denied
			}
			if fs.Files == 0 && fs.Ffree > 0 {
				return fsCap{}, denied
			}
			bs := uint64(fs.Bsize)
			if bs == 0 {
				bs = uint64(fs.Frsize)
			}
			return fsCap{dev: uint64(st.Dev), block: bs, availBytes: fs.Bavail * bs, availInodes: fs.Ffree}, nil
		}
		if !errors.Is(err, syscall.ENOENT) {
			return fsCap{}, err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return fsCap{}, err
		}
		p = parent
	}
}

func (h *prodAdmissionHook) afterPrepared(v *vault, s *record) error {
	if !identifier.MatchString(s.Job) || !identifier.MatchString(s.Nonce) {
		return denied
	}
	inst := workerInstanceName(s.Job, s.Nonce)
	// Reject short-name collision across full job/nonce identities. The marker
	// is O_EXCL and durable; a colliding pair can never reuse this instance name.
	marker := []byte(s.Job + " " + s.Nonce + "\n")
	if _, err := v.create("instance-"+inst, marker, 0600); err != nil {
		return fmt.Errorf("procd instance short-name collision or replay: %w", err)
	}
	jobLine := []byte(s.Job + " " + s.Nonce + "\n")
	if len(jobLine) != 66 {
		return denied
	}
	// Persist exact task file format expected by packaging init: "<32hex> <32hex>\n".
	if err := v.replaceJobFile(jobLine); err != nil {
		return err
	}
	got, _, err := v.read("job", 0600)
	if err != nil || string(got) != string(jobLine) {
		return denied
	}
	rawA, rawASig := h.targetRawA, h.targetSigA
	if len(rawA) == 0 || len(rawASig) == 0 {
		rawA = h.floor.Files[RecoveryAuthName]
		rawASig = h.floor.Files[RecoveryAuthSignatureName]
	}
	if len(h.target.Files) > 0 {
		if err := PersistAdmissionMaterialSet(v, s.Job, h.target, rawA, rawASig); err != nil {
			return err
		}
		if len(h.target.Files[ReleaseManifestName]) > 0 && len(h.target.Files[ReleaseManifestSignatureName]) > 0 && len(h.target.PanelBytes) > 0 {
			if err := PersistVersionMaterials(v, h.target, rawA, rawASig); err != nil {
				return err
			}
		}
	} else if len(h.target.PanelProofRaw()) > 0 {
		if err := PersistAdmissionMaterialSet(v, s.Job, h.target, rawA, rawASig); err != nil {
			return err
		}
	}
	return nil
}

func (m ProductionReleaseMaterials) PanelProofRaw() []byte { return m.PanelProof.Raw }

func (h *prodAdmissionHook) onArmed(_ *vault, _ *record) {
	if h.armedCb != nil {
		h.armedCb()
	}
}

func (h *prodAdmissionHook) afterFlush(v *vault, s *record) error {
	grace := h.grace()
	now := time.Now()
	if h.nowFn != nil {
		now = h.nowFn()
	}
	s.StopAfter = now.Add(grace)
	// Same state-machine clock domain as the executor's StopAfter wait.
	return v.save(*s)
}

func (h *prodAdmissionHook) unknownStartup(_ *vault, s *record) bool {
	// ACK timeout/disconnect/forged ACK is UNKNOWN: keep the persisted prepared
	// job intact (no re-dispatch, no lock deletion, no blind rollback).
	if s.Phase != prepared {
		return false
	}
	return true
}

func workerInstanceName(job, nonce string) string {
	return "upgrader-" + job[:12] + "-" + nonce[:12]
}

func resolveFloorMaterials(paths ProductionPaths) (ProductionReleaseMaterials, error) {
	var firstErr error
	for _, dir := range []string{paths.floorMaterialDir(), paths.materialDir()} {
		m, err := VerifyProductionMaterialDir(dir, rollbackFloorVersion)
		if err == nil {
			return m, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("signed 0.4.0 rollback floor material missing")
	}
	return ProductionReleaseMaterials{}, fmt.Errorf("signed 0.4.0 rollback floor unavailable: %w", firstErr)
}

func resolveCurrentMaterials(v *vault, paths ProductionPaths, floor ProductionReleaseMaterials) (ProductionReleaseMaterials, error) {
	var observed []byte
	if paths.PanelBin != "" {
		if b, rerr := readManagedPanelBinary(paths.PanelBin); rerr == nil {
			observed = b
		} else if !errors.Is(rerr, syscall.ENOENT) {
			return ProductionReleaseMaterials{}, fmt.Errorf("managed panel read failed: %w", rerr)
		}
	}
	if v != nil {
		if b, _, rerr := v.read("panel", 0555); rerr == nil {
			if observed != nil && !bytes.Equal(observed, b) {
				return ProductionReleaseMaterials{}, errors.New("installed panel differs from vault panel")
			}
			observed = b
		} else if !errors.Is(rerr, syscall.ENOENT) {
			return ProductionReleaseMaterials{}, rerr
		}
		if len(observed) > 0 {
			mats, ferr := findPersistedVersionMaterialsForPanel(v, observed)
			if ferr == nil {
				return mats, nil
			}
			if !errors.Is(ferr, errNoPersistedVersionPanel) {
				return ProductionReleaseMaterials{}, ferr
			}
		}
	}
	m, err := VerifyProductionMaterialDir(paths.materialDir(), "")
	if err == nil {
		if len(observed) > 0 && !bytes.Equal(observed, m.PanelBytes) {
			return ProductionReleaseMaterials{}, errors.New("installed panel differs from staged current release material")
		}
		return m, nil
	}
	if floor.Version == rollbackFloorVersion && len(floor.PanelBytes) > 0 {
		if len(observed) > 0 && !bytes.Equal(observed, floor.PanelBytes) {
			return ProductionReleaseMaterials{}, errors.New("installed panel differs from signed rollback floor material")
		}
		return floor, nil
	}
	return ProductionReleaseMaterials{}, fmt.Errorf("signed current release material unavailable: %w", err)
}

// resolveCurrentMaterialsFromVault resolves the current version material from
// the versioned material store persisted in the vault, falling back to the
// staged material directory only when no matching persisted version exists.
func (c *ProdMachineController) resolveCurrentMaterialsFromVault(floor ProductionReleaseMaterials) (ProductionReleaseMaterials, error) {
	if _, lerr := os.Lstat(c.paths.VaultDir); errors.Is(lerr, syscall.ENOENT) {
		return resolveCurrentMaterials(nil, c.paths, floor)
	}
	v, lf, err := c.openVaultLocked(syscall.LOCK_SH)
	if err != nil {
		return ProductionReleaseMaterials{}, err
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		v.close()
	}()
	return resolveCurrentMaterials(v, c.paths, floor)
}

func verifyOfflineTarget(parts map[string][]byte, targetSHA, current string) (ProductionReleaseMaterials, []byte, []byte, error) {
	var out ProductionReleaseMaterials
	rawM := parts["manifest"]
	sigM := parts["signature"]
	binary := parts["binary"]
	if len(rawM) == 0 || len(sigM) == 0 || len(binary) == 0 || len(rawM) > manifestLimit || len(sigM) > signatureLimit || len(binary) > binaryLimit {
		return out, nil, nil, errors.New("invalid offline bundle payload")
	}
	var hint struct {
		Tag     string `json:"tag"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if json.Unmarshal(rawM, &hint) != nil || hint.Tag != "v"+hint.Version || !hex40.MatchString(hint.Commit) {
		return out, nil, nil, errors.New("invalid target manifest identity")
	}
	id, err := recheck(prodReleaseKeys(), Bundle{Manifest: rawM, Signature: sigM, Binary: binary}, hint.Tag, current, "linux", runtime.GOARCH)
	if err != nil {
		return out, nil, nil, err
	}
	if id.SHA256 != targetSHA || digest(binary) != targetSHA {
		return out, nil, nil, errors.New("target digest mismatch")
	}
	out.Version = hint.Version
	out.Tag = hint.Tag
	out.Commit = hint.Commit
	out.PanelSHA = targetSHA
	out.PanelBytes = append([]byte(nil), binary...)
	out.Files = map[string][]byte{
		ReleaseManifestName:          append([]byte(nil), rawM...),
		ReleaseManifestSignatureName: append([]byte(nil), sigM...),
	}
	out.PanelProof = proof{Raw: append([]byte(nil), rawM...), Sig: append([]byte(nil), sigM...), Version: hint.Version, SHA: targetSHA, Commit: hint.Commit}
	rawA := parts["recovery_auth"]
	rawASig := parts["recovery_auth_sig"]
	// Production target admission always requires the R-signed recovery
	// authorization bound to this target manifest, not just the floor's copy.
	if len(rawA) == 0 || len(rawASig) == 0 {
		return ProductionReleaseMaterials{}, nil, nil, errors.New("missing target recovery authorization")
	}
	if _, _, err := verifyTargetRecoveryCredential(rawM, sigM, rawA, rawASig, current); err != nil {
		return ProductionReleaseMaterials{}, nil, nil, err
	}
	return out, rawA, rawASig, nil
}

func (c *ProdMachineController) loadRollbackVersionMaterial(v *vault, version string) (ProductionReleaseMaterials, []byte, []byte, error) {
	return c.loadRollbackVersionMaterialWithKeys(v, version, prodReleaseKeys(), prodRecoveryAnchorKeys())
}

func (c *ProdMachineController) loadRollbackVersionMaterialWithKeys(v *vault, version string, keys, recKeys []ed25519.PublicKey) (ProductionReleaseMaterials, []byte, []byte, error) {
	if !atOrAboveFloor(version) || !managed(version) {
		return ProductionReleaseMaterials{}, nil, nil, fmt.Errorf("%w: rollback target %s below signed 0.4.0 floor", denied, version)
	}
	mats, rawA, rawASig, err := loadPersistedVersionMaterialsWithKeys(v, version, keys, recKeys)
	if err == nil {
		return mats, rawA, rawASig, nil
	}
	// Legacy floor fallback ONLY when the floor's version material namespace is
	// truly absent (not corrupt/partial): use the separately verified floor.
	if version == rollbackFloorVersion {
		prefix := versionMaterialPrefix(version)
		if _, _, rerr := v.read(prefix+ReleaseManifestName, materialPerm); errors.Is(rerr, syscall.ENOENT) {
			floor, ferr := VerifyPersistedRollbackFloor(v)
			if ferr != nil {
				return ProductionReleaseMaterials{}, nil, nil, ferr
			}
			rawA := floor.Files[RecoveryAuthName]
			rawASig := floor.Files[RecoveryAuthSignatureName]
			if len(rawA) == 0 || len(rawASig) == 0 {
				return ProductionReleaseMaterials{}, nil, nil, denied
			}
			return floor, rawA, rawASig, nil
		}
	}
	return ProductionReleaseMaterials{}, nil, nil, err
}

func (c *ProdMachineController) readRollbackBinding(target, job string) (proof, []byte, ProductionReleaseMaterials, []byte, []byte, error) {
	if !identifier.MatchString(target) {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, denied
	}
	v, lf, err := c.openVaultLocked(syscall.LOCK_SH)
	if err != nil {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, err
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		v.close()
	}()
	raw, _, err := v.read("backup-"+target+".json", 0600)
	if err != nil {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, err
	}
	var md metadata
	if json.Unmarshal(raw, &md) != nil || md.Job != target || md.Original.Ino == 0 {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, denied
	}
	if _, _, err := verify(prodReleaseKeys(), md.Old.Raw, md.Old.Sig, "v"+md.Old.Version, "0.0.0", runtime.GOARCH); err != nil {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, err
	}
	data, id, err := v.read("backup-"+target, 0555)
	if err != nil || id != md.Copy || digest(data) != md.Old.SHA {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, denied
	}
	if _, err := md.Old.check(prodReleaseKeys(), data, "0.0.0", runtime.GOARCH); err != nil {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, denied
	}
	if !atOrAboveFloor(md.Old.Version) {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, errors.New("rollback target below 0.4.0 floor")
	}
	mats, rawA, rawASig, rerr := c.loadRollbackVersionMaterial(v, md.Old.Version)
	if rerr != nil {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, rerr
	}
	if mats.Version != md.Old.Version || mats.PanelSHA != md.Old.SHA || mats.Commit != md.Old.Commit ||
		!bytes.Equal(mats.Files[ReleaseManifestName], md.Old.Raw) ||
		!bytes.Equal(mats.Files[ReleaseManifestSignatureName], md.Old.Sig) ||
		!bytes.Equal(mats.PanelBytes, data) {
		return proof{}, nil, ProductionReleaseMaterials{}, nil, nil, fmt.Errorf("%w: rollback target material does not match backup", denied)
	}
	mats.PanelBytes = append([]byte(nil), data...)
	mats.PanelProof = md.Old
	return md.Old, data, mats, rawA, rawASig, nil
}

// AdmitProduction wires the full production admission chain: local D6,
// signed 0.4.0 floor, P-signed target + R-signed recovery proof, UpgradeGate
// ticket, locked state machine transitions and production procd launch.
func (c *ProdMachineController) AdmitProduction(ctx context.Context, w http.ResponseWriter, req ProdAdmitRequest) ProdAdmitResult {
	fail := func(status int, code string) ProdAdmitResult {
		return ProdAdmitResult{Status: status, ErrorCode: code}
	}
	if !req.Authenticated {
		return fail(403, "ERR_CONFIRMATION")
	}
	if !req.OriginOK {
		return fail(403, "ERR_ORIGIN")
	}
	if err := CheckProductionAnchorSeparation(); err != nil {
		return fail(503, "ERR_TRUST_ANCHOR_UNCONFIGURED")
	}
	h := &prodAdmissionHook{paths: c.paths, req: req, armedCb: req.OnArmed, checkD6: req.CheckEnablement, reserve: req.ReserveJournal}
	if err := h.checkEnablement(); err != nil {
		return fail(503, "ERR_LOCAL_ENABLEMENT_REQUIRED")
	}
	if req.Origin == "" {
		return fail(403, "ERR_ORIGIN")
	}
	floor, err := resolveFloorMaterials(c.paths)
	if err != nil {
		return fail(409, "ERR_BUSY")
	}
	cur, err := c.resolveCurrentMaterialsFromVault(floor)
	if err != nil {
		return fail(409, "ERR_BUSY")
	}
	h.floor, h.current = floor, cur
	if !identifier.MatchString(req.Job) || (req.Action != "upgrade" && req.Action != "rollback") || !hex64.MatchString(req.Session) {
		return fail(400, "ERR_OPERATION_ID")
	}
	var target proof
	var binary []byte
	var targetMats ProductionReleaseMaterials
	var rawA, rawASig []byte
	switch req.Action {
	case "upgrade":
		if req.Parts == nil {
			t, ferr := prodFetchTarget(ctx, cur.Version)
			if ferr != nil {
				return fail(409, "ERR_BUSY")
			}
			rawM := t.Bundle.Manifest
			sigM := t.Bundle.Signature
			var hint struct {
				Tag     string `json:"tag"`
				Version string `json:"version"`
				Commit  string `json:"commit"`
			}
			if json.Unmarshal(rawM, &hint) != nil || hint.Tag != "v"+hint.Version || !hex40.MatchString(hint.Commit) {
				return fail(409, "ERR_BUSY")
			}
			target = proof{Raw: rawM, Sig: sigM, Version: hint.Version, SHA: digest(t.Bundle.Binary), Commit: hint.Commit}
			binary = t.Bundle.Binary
			rawA, rawASig = t.RecoveryAuth, t.RecoverySig
			targetMats = ProductionReleaseMaterials{Version: hint.Version, Tag: hint.Tag, Commit: hint.Commit,
				PanelSHA: target.SHA, PanelBytes: binary, PanelProof: target,
				Files: map[string][]byte{ReleaseManifestName: rawM, ReleaseManifestSignatureName: sigM}}
			if target.SHA != req.Target {
				return fail(400, "ERR_DIGEST")
			}
		} else {
			var an, as []byte
			targetMats, an, as, err = verifyOfflineTarget(req.Parts, req.Target, cur.Version)
			if err != nil {
				return fail(400, "ERR_BUNDLE")
			}
			target = targetMats.PanelProof
			binary = targetMats.PanelBytes
			rawA, rawASig = an, as
		}
		if !newer(target.Version, cur.Version) {
			return fail(400, "ERR_DIGEST")
		}
	case "rollback":
		var old proof
		var backupBytes []byte
		var mats ProductionReleaseMaterials
		var rA, rASig []byte
		var rerr error
		old, backupBytes, mats, rA, rASig, rerr = c.readRollbackBinding(req.Target, req.Job)
		if rerr != nil {
			return fail(400, "ERR_TARGET")
		}
		if !atOrAboveFloor(old.Version) || !newer(cur.Version, old.Version) {
			return fail(400, "ERR_TARGET")
		}
		rawA, rawASig = rA, rASig
		target = old
		targetMats = mats
		targetMats.PanelBytes = append([]byte(nil), backupBytes...)
		targetMats.PanelSHA = old.SHA
		targetMats.PanelProof = old
		if targetMats.Files == nil {
			targetMats.Files = map[string][]byte{}
		}
		targetMats.Files[ReleaseManifestName] = old.Raw
		targetMats.Files[ReleaseManifestSignatureName] = old.Sig
	default:
		return fail(400, "ERR_TARGET")
	}
	h.target, h.targetRawA, h.targetSigA = targetMats, rawA, rawASig

	// Open the existing vault without creating anything, then let machine.admit
	// acquire its own exclusive lock/state machine.
	v, err := c.openRWVaultExisting()
	if err != nil {
		return fail(409, "ERR_BUSY")
	}
	defer v.close()
	m := c.newMachine(v, prodNewAdmissionEnv(c.paths))
	h.nowFn = m.env.now
	m.dispatch = func(loc locator, a ack) error {
		if loc.Path != c.paths.VaultDir || loc.Job != a.Job {
			return denied
		}
		return nil
	}
	m.prod = h
	obs := m.env.observe()
	if !obs.Panel.valid() || !obs.Base.valid() || !obs.DaeHealthy || obs.SHA != cur.PanelSHA {
		return fail(409, "ERR_BUSY")
	}
	var bindTarget, backupSHA string
	if req.Action == "rollback" {
		bindTarget = req.Target
		backupSHA = target.SHA
	} else {
		bindTarget = target.SHA
	}
	binding := binding{Session: req.Session, Action: req.Action, Target: bindTarget, Current: cur.Version, Job: req.Job, BackupSHA: backupSHA}
	token := m.gate.issue(binding, m.env.now())
	// req.OriginOK already validated truthfully by the authenticated panel
	// handler; pass through the validated actual Origin value into
	// machine.admit so the protocol enforces Origin for production as well.
	request := request{
		Bind: binding, Token: token, Origin: req.Origin, Authenticated: req.Authenticated,
		Current: cur.PanelProof, Target: target, Binary: binary,
		Parent: obs.Panel, Base: obs.Base,
	}
	status := m.admit(ctx, request, w)
	if status == 202 {
		return ProdAdmitResult{Status: 202, Committed: true}
	}
	if status == 502 {
		return ProdAdmitResult{Status: 502, ErrorCode: "ERR_OPERATION_UNKNOWN", Committed: true}
	}
	res := ProdAdmitResult{Status: status}
	switch status {
	case 503:
		if h.d6Fail {
			// D6 drifted after the pre-flight check and before ticket
			// consumption/writes: report the local enablement gate and do not
			// leave a preparing job behind.
			res.ErrorCode = "ERR_LOCAL_ENABLEMENT_REQUIRED"
			res.LeavePreparing = false
		} else if h.reserveFail {
			// Journal reserve failed before any admission write; nothing was
			// reserved so the server must not mark the operation manual.
			res.ErrorCode = "ERR_OPERATION_UNKNOWN"
			res.LeavePreparing = false
		} else {
			// ACK timeout/disconnect/forged ACK/unknown startup: job stays
			// persisted in prepared; never re-dispatch, drop locks or blindly roll back.
			res.ErrorCode = "ERR_OPERATION_UNKNOWN"
			res.LeavePreparing = true
		}
	case 507:
		res.ErrorCode = "ERR_INSUFFICIENT_SPACE"
	case 400:
		res.ErrorCode = "ERR_BUNDLE"
	case 403:
		res.ErrorCode = "ERR_CONFIRMATION"
	case 423:
		res.Status = 409
		res.ErrorCode = "ERR_MANUAL_REQUIRED"
	default:
		res.Status = 409
		res.ErrorCode = "ERR_BUSY"
	}
	return res
}

var _ = os.Geteuid
var _ = strings.TrimSpace

// replaceJobFile atomically updates the single job file under the exclusive
// vault lock, preserving no stale previous identity.
func (v *vault) replaceJobFile(line []byte) error {
	if old, id, err := v.read("job", 0600); err == nil {
		if string(old) == string(line) {
			return nil
		}
		if err := v.remove("job", id, 0600); err != nil {
			return err
		}
	} else if !errors.Is(err, syscall.ENOENT) {
		return err
	}
	_, err := v.create("job", line, 0600)
	return err
}
