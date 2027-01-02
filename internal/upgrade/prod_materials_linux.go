//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

const (
	rollbackFloorVersion = "0.4.0"
	floorFilePrefix      = "floor-"
	materialPerm         = 0400
	materialMetaPerm     = 0600
)

// ProductionReleaseMaterials is a cryptographically verified signed release
// material set (the final 13 published assets + deterministic receipt.json).
// The bytes are retained verbatim: never re-encoded before verification.
type ProductionReleaseMaterials struct {
	Version       string
	Tag           string
	Commit        string
	ManifestSHA   string
	RecoverySHA   string
	PanelSHA      string
	PanelBytes    []byte
	UpgraderBytes []byte
	InitBytes     []byte
	Files         map[string][]byte
	Verified      VerifiedRelease13
	PanelProof    proof
}

func productionMaterialFileNames() []string {
	out := append([]string(nil), FinalReleaseAssetNames()...)
	out = append(out, FirstInstallReceiptName)
	return out
}

func readStrictMaterialFile(dir string, name string, max int64) ([]byte, error) {
	if !safeName.MatchString(name) || filepath.Base(name) != name {
		return nil, denied
	}
	fd, err := syscall.Open(filepath.Join(dir, name), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 ||
		uint32(st.Uid) != uint32(os.Geteuid()) || st.Size < 0 || st.Size > max {
		return nil, fmt.Errorf("%w: material file %s unsafe", denied, name)
	}
	b := make([]byte, st.Size)
	if _, err := f.Read(b); err != nil {
		return nil, err
	}
	var extra [1]byte
	if n, _ := f.Read(extra[:]); n != 0 {
		return nil, fmt.Errorf("%w: material file %s changed while reading", denied, name)
	}
	return b, nil
}

// VerifyProductionMaterialDir strictly opens and verifies the complete signed
// 13-asset release material plus receipt.json in dir. It checks P-signed M/S,
// R-signed recovery-auth.json/.sig, F/S, receipt, cross-consistency and exact
// asset hashes. When expectVersion is non-empty the manifest version must match.
func VerifyProductionMaterialDir(dir, expectVersion string) (ProductionReleaseMaterials, error) {
	var out ProductionReleaseMaterials
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return out, errors.New("material directory must be a clean absolute path")
	}
	dfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	dirFile := os.NewFile(uintptr(dfd), dir)
	defer dirFile.Close()
	var dst syscall.Stat_t
	if syscall.Fstat(dfd, &dst) != nil || dst.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
		uint32(dst.Uid) != uint32(os.Geteuid()) || dst.Mode&0022 != 0 {
		return out, fmt.Errorf("%w: material directory ownership/mode unsafe", denied)
	}
	entries, err := dirFile.Readdirnames(-1)
	if err != nil {
		return out, err
	}
	want := productionMaterialFileNames()
	wantSet := map[string]bool{}
	for _, n := range want {
		wantSet[n] = true
	}
	for _, n := range entries {
		if !wantSet[n] {
			return out, fmt.Errorf("%w: unexpected material entry %q", denied, n)
		}
	}
	files := make(map[string][]byte, len(want))
	for _, n := range want {
		limit := int64(binaryLimit)
		if n == ReleaseManifestName || stringsHasJSON(n) {
			limit = int64(1 << 20)
		}
		b, rerr := readStrictMaterialFile(dir, n, limit)
		if rerr != nil {
			return out, rerr
		}
		files[n] = b
	}
	return verifyProductionMaterials(files, expectVersion)
}

func stringsHasJSON(n string) bool {
	return n == RecoveryAuthName || n == FirstInstallManifestName ||
		n == ReleaseManifestSignatureName || n == RecoveryAuthSignatureName ||
		n == FirstInstallSignatureName || n == FirstInstallReceiptName
}

func verifyProductionMaterials(files map[string][]byte, expectVersion string) (ProductionReleaseMaterials, error) {
	var out ProductionReleaseMaterials
	if len(files) != len(productionMaterialFileNames()) {
		return out, errors.New("material set incomplete")
	}
	for _, n := range productionMaterialFileNames() {
		if files[n] == nil {
			return out, fmt.Errorf("material set missing %s", n)
		}
	}
	rawM := files[ReleaseManifestName]
	var hint struct {
		Tag     string `json:"tag"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if json.Unmarshal(rawM, &hint) != nil || hint.Tag != "v"+hint.Version || hint.Version == "" ||
		!hex40.MatchString(hint.Commit) || !managed(hint.Version) {
		return out, errors.New("invalid material release identity")
	}
	if expectVersion != "" && hint.Version != expectVersion {
		return out, fmt.Errorf("material version %s != expected %s", hint.Version, expectVersion)
	}
	files13 := make(map[string][]byte, len(FinalReleaseAssetNames()))
	for _, n := range FinalReleaseAssetNames() {
		files13[n] = files[n]
	}
	v, err := VerifyRelease13WithKeys(productionKeys(), productionRecoveryKeys(), files13, hint.Tag, hint.Commit)
	if err != nil {
		return out, err
	}
	build := build8From(files13)
	wantReceipt, err := BuildReleaseReceipt(build, hint.Tag, hint.Commit)
	if err != nil {
		return out, err
	}
	if !bytes.Equal(files[FirstInstallReceiptName], wantReceipt) {
		return out, errors.New("material receipt mismatch")
	}
	arch := runtime.GOARCH
	panelName := "daepulse-linux-" + arch
	panel := files[panelName]
	if panel == nil {
		return out, errors.New("material panel architecture missing")
	}
	var panelAsset *Asset
	for i := range v.Manifest.Assets {
		if v.Manifest.Assets[i].Name == panelName {
			panelAsset = &v.Manifest.Assets[i]
			break
		}
	}
	if panelAsset == nil || panelAsset.SHA != digest(panel) || panelAsset.Size != int64(len(panel)) {
		return out, errors.New("material panel asset mismatch")
	}
	upgrader := files["daepulse-upgrader-linux-arm64"]
	initScript := files["daepulse-upgrader.init"]
	if len(upgrader) == 0 || len(initScript) == 0 {
		return out, errors.New("material helper artifacts missing")
	}
	out = ProductionReleaseMaterials{
		Version:       hint.Version,
		Tag:           hint.Tag,
		Commit:        hint.Commit,
		ManifestSHA:   digest(rawM),
		RecoverySHA:   digest(files[RecoveryAuthName]),
		PanelSHA:      digest(panel),
		PanelBytes:    append([]byte(nil), panel...),
		UpgraderBytes: append([]byte(nil), upgrader...),
		InitBytes:     append([]byte(nil), initScript...),
		Files:         files,
		Verified:      v,
		PanelProof: proof{
			Raw:     append([]byte(nil), rawM...),
			Sig:     append([]byte(nil), files[ReleaseManifestSignatureName]...),
			Version: hint.Version,
			SHA:     digest(panel),
			Commit:  hint.Commit,
		},
	}
	return out, nil
}

// verifyTargetRecoveryCredential verifies an R-signed recovery credential A
// against the P-signed target manifest M (raw bytes unchanged).
func verifyTargetRecoveryCredential(rawM, rawSig, rawA, rawASig []byte, current string) (Manifest, RecoveryCredential, error) {
	return verifyTargetRecoveryCredentialWithKeys(productionKeys(), productionRecoveryKeys(), rawM, rawSig, rawA, rawASig, current)
}

func verifyTargetRecoveryCredentialWithKeys(keys, recKeys []ed25519.PublicKey, rawM, rawSig, rawA, rawASig []byte, current string) (Manifest, RecoveryCredential, error) {
	var hint struct {
		Tag     string `json:"tag"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if json.Unmarshal(rawM, &hint) != nil || hint.Tag != "v"+hint.Version || !hex40.MatchString(hint.Commit) {
		return Manifest{}, RecoveryCredential{}, errors.New("invalid target manifest identity")
	}
	m, _, err := verify(keys, rawM, rawSig, hint.Tag, current, runtime.GOARCH)
	if err != nil {
		return Manifest{}, RecoveryCredential{}, err
	}
	a, err := verifyRecoveryWithKeys(keys, recKeys, rawA, rawASig)
	if err != nil {
		return Manifest{}, RecoveryCredential{}, err
	}
	if _, err := CheckRecoveryAuthConsistency(m, rawM, rawA); err != nil {
		return Manifest{}, RecoveryCredential{}, err
	}
	return m, a, nil
}

func (m ProductionReleaseMaterials) vaultFileNames() []string {
	names := make([]string, 0, len(productionMaterialFileNames()))
	for _, n := range productionMaterialFileNames() {
		names = append(names, floorFilePrefix+n)
	}
	return names
}

func writeOrVerifyVaultMaterial(v *vault, name string, data []byte) error {
	got, _, err := v.read(name, materialPerm)
	if err == nil {
		if !bytes.Equal(got, data) {
			return fmt.Errorf("%w: persisted material %s differs from verified source", denied, name)
		}
		return nil
	}
	if !errors.Is(err, syscall.ENOENT) {
		return err
	}
	if _, err := v.create(name, data, materialPerm); err != nil {
		return err
	}
	got, _, err = v.read(name, materialPerm)
	if err != nil || !bytes.Equal(got, data) {
		return fmt.Errorf("%w: persisted material %s read-back mismatch", denied, name)
	}
	return nil
}

// PersistRollbackFloor writes (or verifies byte-identical) independent vault
// copies of the complete verified signed material set plus explicit original
// artifact copies. No hardlinks are created: each file is a fresh O_EXCL
// vault inode with nlink==1.
func PersistRollbackFloor(v *vault, mats ProductionReleaseMaterials) error {
	if mats.Version != rollbackFloorVersion {
		return fmt.Errorf("%w: rollback floor must be signed %s, got %s", denied, rollbackFloorVersion, mats.Version)
	}
	for _, n := range productionMaterialFileNames() {
		data := mats.Files[n]
		if data == nil {
			return fmt.Errorf("%w: missing floor material %s", denied, n)
		}
		if err := writeOrVerifyVaultMaterial(v, floorFilePrefix+n, data); err != nil {
			return err
		}
	}
	originals := []struct {
		name string
		data []byte
	}{
		{"original-panel", mats.PanelBytes},
		{"original-upgrader", mats.UpgraderBytes},
		{"original-init", mats.InitBytes},
	}
	for _, o := range originals {
		if len(o.data) == 0 {
			return fmt.Errorf("%w: empty original artifact %s", denied, o.name)
		}
		if err := writeOrVerifyVaultMaterial(v, o.name, o.data); err != nil {
			return err
		}
	}
	meta, _ := json.Marshal(struct {
		Version     string `json:"version"`
		Tag         string `json:"tag"`
		Commit      string `json:"commit"`
		ManifestSHA string `json:"manifest_sha256"`
		RecoverySHA string `json:"recovery_auth_sha256"`
	}{mats.Version, mats.Tag, mats.Commit, mats.ManifestSHA, mats.RecoverySHA})
	got, _, err := v.read("floor-meta.json", materialMetaPerm)
	if err == nil {
		if !bytes.Equal(got, meta) {
			return fmt.Errorf("%w: persisted floor metadata mismatch", denied)
		}
	} else if errors.Is(err, syscall.ENOENT) {
		if _, err := v.create("floor-meta.json", meta, materialMetaPerm); err != nil {
			return err
		}
	} else {
		return err
	}
	_, err = VerifyPersistedRollbackFloor(v)
	return err
}

// VerifyPersistedRollbackFloor re-verifies the persisted floor offline from
// vault bytes: it never trusts local self-reported digests or floor-meta.json.
// The exact 13 signed assets + receipt must pass P/R verification again and be
// byte-identical to the explicit original-panel/upgrader/init copies.
func VerifyPersistedRollbackFloor(v *vault) (ProductionReleaseMaterials, error) {
	files := make(map[string][]byte, len(productionMaterialFileNames()))
	for _, n := range productionMaterialFileNames() {
		b, _, err := v.read(floorFilePrefix+n, materialPerm)
		if err != nil {
			return ProductionReleaseMaterials{}, fmt.Errorf("persisted rollback floor missing/unsafe %s: %w", n, err)
		}
		files[n] = b
	}
	mats, err := verifyProductionMaterials(files, rollbackFloorVersion)
	if err != nil {
		return ProductionReleaseMaterials{}, fmt.Errorf("persisted rollback floor verification failed: %w", err)
	}
	for _, o := range []struct {
		name string
		data []byte
	}{
		{"original-panel", mats.PanelBytes},
		{"original-upgrader", mats.UpgraderBytes},
		{"original-init", mats.InitBytes},
	} {
		b, _, err := v.read(o.name, materialPerm)
		if err != nil || !bytes.Equal(b, o.data) {
			return ProductionReleaseMaterials{}, fmt.Errorf("%w: original artifact %s mismatch", denied, o.name)
		}
	}
	// metadata is informational only; verify it exists and matches if present
	if b, _, err := v.read("floor-meta.json", materialMetaPerm); err != nil {
		return ProductionReleaseMaterials{}, fmt.Errorf("persisted floor metadata missing/unsafe: %w", err)
	} else {
		var meta struct {
			Version     string `json:"version"`
			Tag         string `json:"tag"`
			Commit      string `json:"commit"`
			ManifestSHA string `json:"manifest_sha256"`
			RecoverySHA string `json:"recovery_auth_sha256"`
		}
		if json.Unmarshal(b, &meta) != nil || meta.Version != mats.Version || meta.Tag != mats.Tag ||
			meta.Commit != mats.Commit || meta.ManifestSHA != mats.ManifestSHA || meta.RecoverySHA != mats.RecoverySHA {
			return ProductionReleaseMaterials{}, fmt.Errorf("%w: floor metadata mismatch", denied)
		}
	}
	return mats, nil
}

// PersistAdmissionMaterialSet stores the independent target/floor signed
// materials for this job (M/S P-signed, recovery-auth/.sig R-signed, panel
// original). Every write is O_EXCL via vault.create (no hardlinks, nlink==1).
func PersistAdmissionMaterialSet(v *vault, job string, target ProductionReleaseMaterials, rawA, rawASig []byte) error {
	if !identifier.MatchString(job) {
		return denied
	}
	prefix := "admit-" + job + "-"
	writes := []struct {
		name string
		data []byte
		perm uint32
	}{
		{"release-manifest.json", target.Files[ReleaseManifestName], materialPerm},
		{"release-manifest.json.sig", target.Files[ReleaseManifestSignatureName], materialPerm},
		{"panel", target.PanelBytes, materialPerm},
		{"recovery-auth.json", rawA, materialPerm},
		{"recovery-auth.json.sig", rawASig, materialPerm},
	}
	for _, w := range writes {
		if len(w.data) == 0 {
			continue
		}
		if _, err := v.create(prefix+w.name, w.data, w.perm); err != nil {
			return err
		}
	}
	return nil
}

// verifyPersistedAdmissionMaterial re-verifies persisted target M/S (P) and
// optional recovery-auth A/A.sig (R) for job without relying on local hashes.
func verifyPersistedAdmissionMaterial(v *vault, job string, current string) (proof, []byte, error) {
	if !identifier.MatchString(job) {
		return proof{}, nil, denied
	}
	prefix := "admit-" + job + "-"
	rawM, _, err := v.read(prefix+"release-manifest.json", materialPerm)
	if err != nil {
		return proof{}, nil, err
	}
	sigM, _, err := v.read(prefix+"release-manifest.json.sig", materialPerm)
	if err != nil {
		return proof{}, nil, err
	}
	var hint struct {
		Tag     string `json:"tag"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if json.Unmarshal(rawM, &hint) != nil || hint.Tag != "v"+hint.Version || !hex40.MatchString(hint.Commit) {
		return proof{}, nil, denied
	}
	m, _, err := verify(productionKeys(), rawM, sigM, hint.Tag, current, runtime.GOARCH)
	if err != nil {
		return proof{}, nil, err
	}
	rawA, _, aerr := v.read(prefix+"recovery-auth.json", materialPerm)
	rawASig, _, serr := v.read(prefix+"recovery-auth.json.sig", materialPerm)
	if aerr == nil || serr == nil {
		if aerr != nil || serr != nil {
			return proof{}, nil, denied
		}
		if _, _, err := verifyTargetRecoveryCredential(rawM, sigM, rawA, rawASig, current); err != nil {
			return proof{}, nil, err
		}
	}
	panel, _, err := v.read(prefix+"panel", materialPerm)
	if err != nil {
		return proof{}, nil, err
	}
	arch := runtime.GOARCH
	var asset Asset
	found := false
	for _, a := range m.Assets {
		if a.Arch == arch {
			asset = a
			found = true
		}
	}
	if !found || asset.SHA != digest(panel) || asset.Size != int64(len(panel)) {
		return proof{}, nil, denied
	}
	return proof{Raw: rawM, Sig: sigM, Version: hint.Version, SHA: digest(panel), Commit: hint.Commit}, panel, nil
}
