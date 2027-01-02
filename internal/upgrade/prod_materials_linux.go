//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

const (
	rollbackFloorVersion = "0.4.0"
	floorFilePrefix      = "floor-"
	materialPerm         = 0400
	materialMetaPerm     = 0600
)

// Trust-anchor indirection: defaults to the embedded production P/R keys and
// is overridable only by package-internal tests that use generated fixtures.
var (
	prodReleaseKeys        = productionKeys
	prodRecoveryAnchorKeys = productionRecoveryKeys
	prodMaterialAfterOpen  func()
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

// readStrictMaterialFile reads name strictly relative to the ALREADY-VERIFIED
// material directory fd using openat + O_NOFOLLOW (never reopening by path
// string, which could be substituted after dirfd verification). The opened
// file must remain on the same device and pass strict regular/single-link/uid
// checks before hashing/verification.
func readStrictMaterialFile(dfd int, dirDev uint64, name string, max int64) ([]byte, error) {
	if !safeName.MatchString(name) || filepath.Base(name) != name {
		return nil, denied
	}
	fd, err := syscall.Openat(dfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 ||
		uint32(st.Uid) != uint32(os.Geteuid()) || uint64(st.Dev) != dirDev || st.Size < 0 || st.Size > max {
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
	if prodMaterialAfterOpen != nil {
		prodMaterialAfterOpen()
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
		b, rerr := readStrictMaterialFile(dfd, uint64(dst.Dev), n, limit)
		if rerr != nil {
			return out, rerr
		}
		files[n] = b
	}
	// Re-verify the path still names the same opened directory inode (reject
	// directory substitution after the verified dirfd was opened).
	if li, lerr := os.Lstat(dir); lerr != nil {
		return out, fmt.Errorf("%w: material directory vanished/substituted", denied)
	} else if lst, ok := li.Sys().(*syscall.Stat_t); !ok || lst.Dev != dst.Dev || lst.Ino != dst.Ino || !li.IsDir() {
		return out, fmt.Errorf("%w: material directory substituted during verification", denied)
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
	v, err := VerifyRelease13WithKeys(prodReleaseKeys(), prodRecoveryAnchorKeys(), files13, hint.Tag, hint.Commit)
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
	return verifyTargetRecoveryCredentialWithKeys(prodReleaseKeys(), prodRecoveryAnchorKeys(), rawM, rawSig, rawA, rawASig, current)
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
	m, _, err := verify(prodReleaseKeys(), rawM, sigM, hint.Tag, current, runtime.GOARCH)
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

const versionMaterialMetaName = "meta.json"

func atOrAboveFloor(version string) bool {
	if version == rollbackFloorVersion {
		return true
	}
	if strings.HasPrefix(version, rollbackFloorVersion+"+") {
		return managed(version)
	}
	return newer(version, rollbackFloorVersion)
}

func versionMaterialPrefix(version string) string {
	return "version-" + digest([]byte("daepulse-version-material-v1\n"+version)) + "-"
}

// verifyVersionMaterialSetWithKeys cryptographically re-verifies per-version
// M/S (P-signed) + A/A.sig (R-signed) and the original panel bytes against M.
func verifyVersionMaterialSetWithKeys(keys, recKeys []ed25519.PublicKey, rawM, rawS, rawA, rawASig, panel []byte, expectVersion string) (ProductionReleaseMaterials, error) {
	var out ProductionReleaseMaterials
	if len(rawM) == 0 || len(rawS) == 0 || len(rawA) == 0 || len(rawASig) == 0 || len(panel) == 0 {
		return out, errors.New("version material set incomplete")
	}
	var hint struct {
		Tag     string `json:"tag"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if json.Unmarshal(rawM, &hint) != nil || hint.Tag != "v"+hint.Version || hint.Version == "" || !hex40.MatchString(hint.Commit) || !atOrAboveFloor(hint.Version) || !managed(hint.Version) {
		return out, errors.New("invalid version material identity")
	}
	if expectVersion != "" && hint.Version != expectVersion {
		return out, fmt.Errorf("version material %s != expected %s", hint.Version, expectVersion)
	}
	m, asset, err := verify(keys, rawM, rawS, hint.Tag, "0.0.0", runtime.GOARCH)
	if err != nil {
		return out, err
	}
	if _, err := verifyRecoveryWithKeys(keys, recKeys, rawA, rawASig); err != nil {
		return out, err
	}
	if _, err := CheckRecoveryAuthConsistency(m, rawM, rawA); err != nil {
		return out, err
	}
	if len(panel) == 0 || asset.Name == "" || asset.Size != int64(len(panel)) || asset.SHA != digest(panel) {
		return out, errors.New("version material panel mismatch")
	}
	files := map[string][]byte{
		ReleaseManifestName:          append([]byte(nil), rawM...),
		ReleaseManifestSignatureName: append([]byte(nil), rawS...),
		RecoveryAuthName:             append([]byte(nil), rawA...),
		RecoveryAuthSignatureName:    append([]byte(nil), rawASig...),
	}
	out = ProductionReleaseMaterials{
		Version:     hint.Version,
		Tag:         hint.Tag,
		Commit:      hint.Commit,
		ManifestSHA: digest(rawM),
		RecoverySHA: digest(rawA),
		PanelSHA:    digest(panel),
		PanelBytes:  append([]byte(nil), panel...),
		Files:       files,
		PanelProof: proof{
			Raw: append([]byte(nil), rawM...), Sig: append([]byte(nil), rawS...),
			Version: hint.Version, SHA: digest(panel), Commit: hint.Commit,
		},
	}
	return out, nil
}

type versionMaterialMeta struct {
	Version     string `json:"version"`
	Tag         string `json:"tag"`
	Commit      string `json:"commit"`
	ManifestSHA string `json:"manifest_sha256"`
	RecoverySHA string `json:"recovery_auth_sha256"`
	PanelSHA    string `json:"panel_sha256"`
	UpgraderSHA string `json:"upgrader_sha256,omitempty"`
	InitSHA     string `json:"init_sha256,omitempty"`
}

func versionMaterialMetaBytes(meta versionMaterialMeta) []byte {
	raw, _ := json.Marshal(meta)
	return raw
}

func versionOptionalArtifactOK(mats ProductionReleaseMaterials, name string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(mats.Verified.FirstInstall.Files) == 0 {
		return nil
	}
	for _, f := range mats.Verified.FirstInstall.Files {
		if f.Name == name {
			if f.Size != int64(len(data)) || f.SHA256 != digest(data) {
				return fmt.Errorf("%w: original artifact %s mismatch", denied, name)
			}
			return nil
		}
	}
	return fmt.Errorf("%w: original artifact %s absent from first-install manifest", denied, name)
}

// PersistVersionMaterials persists byte-identical per-version M/S/A/A.sig plus
// original panel/upgrader/init artifacts verified under the production P/R
// trust anchors and >= 0.4.0 floor. Existing persisted bytes must match exactly.
func PersistVersionMaterials(v *vault, mats ProductionReleaseMaterials, rawA, rawASig []byte) error {
	return persistVersionMaterialsWithKeys(v, mats, rawA, rawASig, prodReleaseKeys(), prodRecoveryAnchorKeys())
}

func persistVersionMaterialsWithKeys(v *vault, mats ProductionReleaseMaterials, rawA, rawASig []byte, keys, recKeys []ed25519.PublicKey) error {
	rawM := mats.Files[ReleaseManifestName]
	rawS := mats.Files[ReleaseManifestSignatureName]
	panel := mats.PanelBytes
	verified, err := verifyVersionMaterialSetWithKeys(keys, recKeys, rawM, rawS, rawA, rawASig, panel, "")
	if err != nil {
		return err
	}
	if mats.Version != "" && mats.Version != verified.Version {
		return fmt.Errorf("%w: version material identity mismatch", denied)
	}
	if err := versionOptionalArtifactOK(mats, "daepulse-upgrader-linux-arm64", mats.UpgraderBytes); err != nil {
		return err
	}
	if err := versionOptionalArtifactOK(mats, "daepulse-upgrader.init", mats.InitBytes); err != nil {
		return err
	}
	prefix := versionMaterialPrefix(verified.Version)
	writes := []struct {
		name string
		data []byte
	}{
		{prefix + ReleaseManifestName, rawM},
		{prefix + ReleaseManifestSignatureName, rawS},
		{prefix + RecoveryAuthName, rawA},
		{prefix + RecoveryAuthSignatureName, rawASig},
		{prefix + "panel", panel},
	}
	if len(mats.UpgraderBytes) > 0 {
		writes = append(writes, struct {
			name string
			data []byte
		}{prefix + "upgrader", mats.UpgraderBytes})
	}
	if len(mats.InitBytes) > 0 {
		writes = append(writes, struct {
			name string
			data []byte
		}{prefix + "init", mats.InitBytes})
	}
	for _, w := range writes {
		if err := writeOrVerifyVaultMaterial(v, w.name, w.data); err != nil {
			return err
		}
	}
	meta := versionMaterialMeta{
		Version: verified.Version, Tag: verified.Tag, Commit: verified.Commit,
		ManifestSHA: verified.ManifestSHA, RecoverySHA: verified.RecoverySHA, PanelSHA: verified.PanelSHA,
	}
	if len(mats.UpgraderBytes) > 0 {
		meta.UpgraderSHA = digest(mats.UpgraderBytes)
	}
	if len(mats.InitBytes) > 0 {
		meta.InitSHA = digest(mats.InitBytes)
	}
	metaName := prefix + versionMaterialMetaName
	prevRaw, _, rerr := v.read(metaName, materialPerm)
	metaExisted := rerr == nil
	if metaExisted {
		var prev versionMaterialMeta
		if json.Unmarshal(prevRaw, &prev) != nil {
			return fmt.Errorf("%w: persisted version material metadata corrupt", denied)
		}
		if prev.Version != meta.Version || prev.Tag != meta.Tag || prev.Commit != meta.Commit ||
			prev.ManifestSHA != meta.ManifestSHA || prev.RecoverySHA != meta.RecoverySHA || prev.PanelSHA != meta.PanelSHA {
			return fmt.Errorf("%w: persisted version material metadata mismatch", denied)
		}
		if meta.UpgraderSHA == "" {
			meta.UpgraderSHA = prev.UpgraderSHA
		} else if prev.UpgraderSHA != "" && prev.UpgraderSHA != meta.UpgraderSHA {
			return fmt.Errorf("%w: persisted upgrader artifact mismatch", denied)
		}
		if meta.InitSHA == "" {
			meta.InitSHA = prev.InitSHA
		} else if prev.InitSHA != "" && prev.InitSHA != meta.InitSHA {
			return fmt.Errorf("%w: persisted init artifact mismatch", denied)
		}
	} else if !errors.Is(rerr, syscall.ENOENT) {
		return rerr
	}
	metaRaw := versionMaterialMetaBytes(meta)
	if metaExisted {
		if bytes.Equal(prevRaw, metaRaw) {
			return nil
		}
		// Optional original artifacts may be added by a later full-material
		// verification of the same version. Base metadata has already been
		// checked unchanged above; replace atomically and read back.
		if err := AtomicInstallAt(v.dir, metaName, metaRaw, materialPerm); err != nil {
			return err
		}
		got, _, err := v.read(metaName, materialPerm)
		if err != nil || !bytes.Equal(got, metaRaw) {
			return fmt.Errorf("%w: persisted version material metadata read-back mismatch", denied)
		}
		return nil
	}
	if err := writeOrVerifyVaultMaterial(v, metaName, metaRaw); err != nil {
		return err
	}
	return nil
}

// LoadPersistedVersionMaterials loads and re-verifies the persisted per-version
// material set under the production P/R trust anchors.
func LoadPersistedVersionMaterials(v *vault, version string) (ProductionReleaseMaterials, []byte, []byte, error) {
	return loadPersistedVersionMaterialsWithKeys(v, version, prodReleaseKeys(), prodRecoveryAnchorKeys())
}

func loadPersistedVersionMaterialsWithKeys(v *vault, version string, keys, recKeys []ed25519.PublicKey) (ProductionReleaseMaterials, []byte, []byte, error) {
	if !atOrAboveFloor(version) || !managed(version) {
		return ProductionReleaseMaterials{}, nil, nil, fmt.Errorf("%w: version %s below signed 0.4.0 floor", denied, version)
	}
	prefix := versionMaterialPrefix(version)
	read := func(suffix string) ([]byte, error) {
		b, _, err := v.read(prefix+suffix, materialPerm)
		if err != nil {
			return nil, err
		}
		return b, nil
	}
	rawM, err := read(ReleaseManifestName)
	if err != nil {
		return ProductionReleaseMaterials{}, nil, nil, err
	}
	rawS, err := read(ReleaseManifestSignatureName)
	if err != nil {
		return ProductionReleaseMaterials{}, nil, nil, err
	}
	rawA, err := read(RecoveryAuthName)
	if err != nil {
		return ProductionReleaseMaterials{}, nil, nil, err
	}
	rawASig, err := read(RecoveryAuthSignatureName)
	if err != nil {
		return ProductionReleaseMaterials{}, nil, nil, err
	}
	panel, err := read("panel")
	if err != nil {
		return ProductionReleaseMaterials{}, nil, nil, err
	}
	mats, err := verifyVersionMaterialSetWithKeys(keys, recKeys, rawM, rawS, rawA, rawASig, panel, version)
	if err != nil {
		return ProductionReleaseMaterials{}, nil, nil, err
	}
	gotMeta, err := read(versionMaterialMetaName)
	if err != nil {
		return ProductionReleaseMaterials{}, nil, nil, err
	}
	var meta versionMaterialMeta
	if json.Unmarshal(gotMeta, &meta) != nil || meta.Version != mats.Version || meta.Tag != mats.Tag ||
		meta.Commit != mats.Commit || meta.ManifestSHA != mats.ManifestSHA ||
		meta.RecoverySHA != mats.RecoverySHA || meta.PanelSHA != mats.PanelSHA {
		return ProductionReleaseMaterials{}, nil, nil, fmt.Errorf("%w: version material metadata mismatch", denied)
	}
	if upg, uerr := read("upgrader"); uerr == nil {
		if meta.UpgraderSHA == "" || digest(upg) != meta.UpgraderSHA {
			return ProductionReleaseMaterials{}, nil, nil, fmt.Errorf("%w: persisted upgrader artifact mismatch", denied)
		}
		mats.UpgraderBytes = upg
	} else if !errors.Is(uerr, syscall.ENOENT) {
		return ProductionReleaseMaterials{}, nil, nil, uerr
	} else if meta.UpgraderSHA != "" {
		return ProductionReleaseMaterials{}, nil, nil, fmt.Errorf("%w: persisted upgrader artifact missing", denied)
	}
	if initB, ierr := read("init"); ierr == nil {
		if meta.InitSHA == "" || digest(initB) != meta.InitSHA {
			return ProductionReleaseMaterials{}, nil, nil, fmt.Errorf("%w: persisted init artifact mismatch", denied)
		}
		mats.InitBytes = initB
	} else if !errors.Is(ierr, syscall.ENOENT) {
		return ProductionReleaseMaterials{}, nil, nil, ierr
	} else if meta.InitSHA != "" {
		return ProductionReleaseMaterials{}, nil, nil, fmt.Errorf("%w: persisted init artifact missing", denied)
	}
	return mats, rawA, rawASig, nil
}

var errNoPersistedVersionPanel = errors.New("no persisted version material matches panel")

// findPersistedVersionMaterialsForPanel scans the vault's versioned material
// store and returns the cryptographically re-verified material set whose
// original panel bytes exactly match panel. Corrupt or partial matching stores
// fail closed rather than silently falling back to a stale staged directory.
func findPersistedVersionMaterialsForPanel(v *vault, panel []byte) (ProductionReleaseMaterials, error) {
	if len(panel) == 0 {
		return ProductionReleaseMaterials{}, errNoPersistedVersionPanel
	}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/self/fd/%d", v.fd()))
	if err != nil {
		return ProductionReleaseMaterials{}, fmt.Errorf("version material directory read failed: %w", err)
	}
	const prefix = "version-"
	allowedSuffix := map[string]bool{
		ReleaseManifestName:          true,
		ReleaseManifestSignatureName: true,
		RecoveryAuthName:             true,
		RecoveryAuthSignatureName:    true,
		"panel":                      true,
		"upgrader":                   true,
		"init":                       true,
	}
	seen := map[string]bool{}
	metaSeen := map[string]bool{}
	var versions []string
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		rest := strings.TrimPrefix(name, prefix)
		if len(rest) < 66 || rest[64] != '-' || !hex64.MatchString(rest[:64]) {
			return ProductionReleaseMaterials{}, fmt.Errorf("%w: unexpected persisted version material residue %q", denied, name)
		}
		hash, suffix := rest[:64], rest[65:]
		seen[hash] = true
		if suffix == versionMaterialMetaName {
			raw, _, rerr := v.read(name, materialPerm)
			if rerr != nil {
				return ProductionReleaseMaterials{}, fmt.Errorf("version material metadata read failed: %w", rerr)
			}
			var meta versionMaterialMeta
			if json.Unmarshal(raw, &meta) != nil || meta.Version == "" || versionMaterialPrefix(meta.Version) != prefix+hash+"-" {
				return ProductionReleaseMaterials{}, fmt.Errorf("%w: persisted version material metadata mismatch", denied)
			}
			metaSeen[hash] = true
			versions = append(versions, meta.Version)
			continue
		}
		if !allowedSuffix[suffix] {
			return ProductionReleaseMaterials{}, fmt.Errorf("%w: unexpected persisted version material residue %q", denied, name)
		}
	}
	for hash := range seen {
		if !metaSeen[hash] {
			return ProductionReleaseMaterials{}, fmt.Errorf("%w: persisted version material residue without metadata for %s", denied, prefix+hash+"-")
		}
	}
	var found *ProductionReleaseMaterials
	for _, version := range versions {
		mats, _, _, lerr := loadPersistedVersionMaterialsWithKeys(v, version, prodReleaseKeys(), prodRecoveryAnchorKeys())
		if lerr != nil {
			return ProductionReleaseMaterials{}, lerr
		}
		if !bytes.Equal(mats.PanelBytes, panel) {
			continue
		}
		if found != nil {
			return ProductionReleaseMaterials{}, errors.New("ambiguous persisted version material for panel")
		}
		cp := mats
		found = &cp
	}
	if found == nil {
		return ProductionReleaseMaterials{}, errNoPersistedVersionPanel
	}
	return *found, nil
}

func readManagedPanelBinary(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || uint32(st.Uid) != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("%w: managed panel unsafe", denied)
	}
	b, err := io.ReadAll(io.LimitReader(f, binaryLimit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > binaryLimit || len(b) == 0 {
		return nil, fmt.Errorf("%w: managed panel size invalid", denied)
	}
	return b, nil
}
