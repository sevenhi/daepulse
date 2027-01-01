package main

import (
	"bytes"
	"crypto/ed25519"
	"debug/buildinfo"
	"debug/elf"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

const artifactLimit13 = 300 << 20

var (
	names13       = upgrade.FinalReleaseAssetNames()
	buildNames13  = upgrade.BuildArtifactAssetNames()
	returnNames13 = upgrade.OfflineReturnAssetNames()
	xNames13      = upgrade.FirstInstallAssetNames()
)

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func allowedBuild13() map[string]int64 {
	m := allowed(false)
	m["daepulse-upgrader-linux-arm64"] = limit
	m["daepulse-first-install-linux-arm64"] = limit
	m["daepulse-upgrader.init"] = 1 << 20
	m["mt6000-first-install"] = 1 << 20
	return m
}

func allowedReturn13() map[string]int64 {
	return map[string]int64{
		upgrade.ReleaseManifestSignatureName: 64,
		upgrade.FirstInstallManifestName:     64 << 10,
		upgrade.FirstInstallSignatureName:    64,
		upgrade.RecoveryAuthName:             64 << 10,
		upgrade.RecoveryAuthSignatureName:    64,
	}
}

func allowed13() map[string]int64 {
	m := allowedBuild13()
	for k, v := range allowedReturn13() {
		m[k] = v
	}
	return m
}

func loadBuild13(dir string) files { return loadWith(dir, allowedBuild13()) }
func loadReturn13(dir string) files {
	return loadWith(dir, allowedReturn13())
}
func load13(dir string) files { return loadWith(dir, allowed13()) }

func inventoryStrict(r release, a map[string]int64) map[string]assetInfo {
	m := inventoryWith(r, a)
	for _, x := range m {
		check(strings.HasPrefix(x.Digest, "sha256:") && isHex64(strings.TrimPrefix(x.Digest, "sha256:")), "asset metadata")
	}
	return m
}
func inventoryBuild13(r release) map[string]assetInfo { return inventoryStrict(r, allowedBuild13()) }
func inventory13(r release) map[string]assetInfo      { return inventoryStrict(r, allowed13()) }

func unpack13(raw []byte, expected string) files {
	return unpackWith(raw, expected, allowedBuild13())
}

func validateScriptBlobs(f files, commit string) {
	for _, item := range []struct{ asset, path string }{
		{"daepulse-upgrader.init", "packaging/openwrt/daepulse-upgrader.init"},
		{"mt6000-first-install", "ops/mt6000-first-install"},
	} {
		b := f[item.asset]
		check(b != nil, "missing script")
		check(bytes.Equal(b, []byte(git("cat-file", "blob", commit+":"+item.path))), "script blob mismatch")
	}
}

func checkHelperELF(assetName string, b []byte, commit string) {
	e := must(elf.NewFile(bytes.NewReader(b)))
	defer e.Close()
	check(e.Class == elf.ELFCLASS64 && e.Data == elf.ELFDATA2LSB && e.Type == elf.ET_EXEC && e.Machine == elf.EM_AARCH64, "helper ELF")
	for _, p := range e.Progs {
		check(p.Type != elf.PT_INTERP && p.Type != elf.PT_DYNAMIC, "helper ELF")
	}
	info := must(buildinfo.Read(bytes.NewReader(b)))
	settings := map[string]string{}
	for _, s := range info.Settings {
		_, dup := settings[s.Key]
		check(!dup, "helper provenance")
		settings[s.Key] = s.Value
	}
	wantPkg := map[string]string{
		"daepulse-upgrader-linux-arm64":      "github.com/sevenhi/daepulse/cmd/daepulse-upgrader",
		"daepulse-first-install-linux-arm64": "github.com/sevenhi/daepulse/cmd/daepulse-first-install",
	}[assetName]
	check(info.Main.Path == "github.com/sevenhi/daepulse" && info.Path == wantPkg &&
		info.GoVersion == "go1.24.13" &&
		settings["GOOS"] == "linux" && settings["GOARCH"] == "arm64" &&
		settings["vcs.revision"] == commit && settings["vcs.modified"] == "false", "helper provenance")
}

func verifyArtifactBundle13(dir, tag, commit, bundlePath, bundleDigest string) {
	f := unpack13(file(bundlePath, artifactLimit13), bundleDigest)
	validateBuild13(f, tag, commit)
	done(os.Mkdir(dir, 0700))
	for k, b := range f {
		write(filepath.Join(dir, k), b)
	}
}

func validateMaterial13(f files, tag, commit string) {
	validate(f, tag, commit)
	validateScriptBlobs(f, commit)
	for _, n := range []string{"daepulse-upgrader-linux-arm64", "daepulse-first-install-linux-arm64"} {
		checkHelperELF(n, f[n], commit)
	}
}

// validateMaterial13Offline performs all release/material content checks
// without Git or a repo checkout: signed manifest/journal consistency and
// checksums, both panel ELFs static/arch/buildinfo/web embed validation, and
// both static arm64 helper ELF provenance checks. Script git-blob identity is
// impossible offline; the signed F.files[5] SHA/size/path/mode/scope binding is
// enforced by upgrade.VerifyRelease13*.
func validateMaterial13Offline(f files, tag, commit string) {
	validateMaterialFields(f, tag, commit)
	for _, n := range []string{"daepulse-upgrader-linux-arm64", "daepulse-first-install-linux-arm64"} {
		checkHelperELF(n, f[n], commit)
	}
}

// validateBuild13 validates the exact 8-file build artifact set (B + X).
func validateBuild13(f files, tag, commit string) {
	check(len(f) == len(buildNames13), "file count")
	for _, n := range buildNames13 {
		check(f[n] != nil, "unexpected file")
	}
	validateMaterial13(f, tag, commit)
}

// verifyRelease13Production runs full production trust-anchor verification of
// the exact 13-file mt6000-material set plus legacy ELF/embedded checks, script
// git-blob integrity and static helper ELF provenance checks.
func verifyRelease13Production(f files, tag, commit string) {
	_, err := upgrade.VerifyRelease13(f, tag, commit)
	done(err)
	validateMaterial13(f, tag, commit)
}

// verifyRelease13WithKeysOffline verifies the exact 13-file mt6000-material set
// with explicit trust anchors and performs only repo-free content validation.
func verifyRelease13WithKeysOffline(prod, rec []ed25519.PublicKey, f files, tag, commit string) {
	_, err := upgrade.VerifyRelease13WithKeys(prod, rec, f, tag, commit)
	done(err)
	validateMaterial13Offline(f, tag, commit)
}

// verifyRelease13Offline verifies the exact 13-file mt6000-material set using
// the embedded production anchors without invoking git or reading .git.
func verifyRelease13Offline(f files, tag, commit string) {
	_, err := upgrade.VerifyRelease13(f, tag, commit)
	done(err)
	validateMaterial13Offline(f, tag, commit)
}

func build8From(f files) files {
	out := files{}
	for _, n := range buildNames13 {
		b := f[n]
		check(b != nil, "missing build asset")
		out[n] = b
	}
	return out
}

// fPayloadsFrom returns the exact five F.files payloads (panel arm64 + X).
func fPayloadsFrom(f files) map[string][]byte {
	out := map[string][]byte{}
	for _, n := range upgrade.FirstInstallFileNames() {
		b := f[n]
		check(b != nil, "missing F payload")
		out[n] = b
	}
	return out
}

func fetchArtifact13(tag, commit string) files {
	env := os.Getenv
	run, attempt, id, digest := env("BUILD_RUN_ID"), env("BUILD_RUN_ATTEMPT"), env("ARTIFACT_ID"), env("BUNDLE_SHA256")
	var a struct {
		ID           int64
		Name, Digest string
		Expired      bool
		Run          struct {
			ID   int64
			Head string `json:"head_sha"`
		} `json:"workflow_run"`
	}
	path := fmt.Sprintf("/actions/artifacts/%d", number(id))
	get(path, &a)
	artifactIdentity(run, attempt, id, digest, a.ID, a.Run.ID, a.Name, a.Digest)
	check(!a.Expired && a.Run.Head == commit, "artifact run")
	verifyBuildRun(a.Run.ID, tag, commit)
	return unpack13(gh(artifactLimit13, "api", api+path+"/zip"), digest)
}

// prepare13 uploads the exact 8 unsigned build files once into an empty Draft,
// re-pulls all 8 by asset_id to recompute SHA-256/size, then writes the
// deterministic internal receipt.json outside the 8-file release directory.
func prepare13(dir, receiptOut, tag, commit string, validateBuild func(files, string, string)) string {
	absDir := must(filepath.Abs(dir))
	absReceipt := must(filepath.Abs(receiptOut))
	check(filepath.Dir(absReceipt) != absDir, "receipt must be outside release set")
	check(!slices.Contains(names13, filepath.Base(absReceipt)), "receipt name conflicts with release asset")
	f := fetchArtifact13(tag, commit)
	validateBuild(f, tag, commit)
	done(os.Mkdir(dir, 0700))
	for k, b := range f {
		write(filepath.Join(dir, k), b)
	}
	snapshot(tag, commit, 0)
	guard(tag, commit)
	var r release
	done(json.Unmarshal(gh(1<<20, "api", api+"/releases", "-f", "tag_name="+tag, "-f", "target_commitish="+commit, "-F", "draft=true"), &r))
	check(r.ID > 0, "draft id")
	unique([]release{r}, tag, commit, r.ID)
	// Pin the POST responses before consulting the mutable draft.
	uploaded := r
	check(len(r.Assets) == 0, "nonempty draft")
	for _, k := range buildNames13 {
		var x assetInfo
		done(json.Unmarshal(gh(1<<20, "api", fmt.Sprintf("https://uploads.github.com/repos/%s/releases/%d/assets?name=%s", repo, r.ID, k), "--input", filepath.Join(dir, k), "-H", "Content-Type: application/octet-stream", "-X", "POST"), &x))
		check(x.Name == k && x.Size == int64(len(f[k])) && x.Digest == "sha256:"+hash(f[k]), "upload receipt")
		uploaded.Assets = append(uploaded.Assets, x)
	}
	m := inventoryBuild13(uploaded)
	check(maps.Equal(m, inventoryBuild13(snapshot(tag, commit, r.ID))), "upload changed")
	// Re-pull all 8 uploaded assets by numeric asset_id and recompute SHA-256/size.
	pulled := files{}
	for _, k := range buildNames13 {
		x := m[k]
		b := gh(x.Size, "api", fmt.Sprintf("%s/releases/assets/%d", api, x.ID), "-H", "Accept: application/octet-stream")
		check(int64(len(b)) == x.Size && x.Digest == "sha256:"+hash(b) && bytes.Equal(b, f[k]), "download digest")
		pulled[k] = b
	}
	receipt, err := upgrade.BuildReleaseReceipt(pulled, tag, commit)
	done(err)
	write(receiptOut, receipt)
	token := prepareReceipt(tag, commit, r.ID, hash(f[manifest]), inventoryHash(m))
	fmt.Printf("prepare-v1 %s %s %d %s %s %s %s\n", tag, commit, r.ID, hash(f[manifest]), inventoryHash(m), token, must(json.Marshal(m)))
	fmt.Printf("receipt-v1 %s\n", hash(receipt))
	return token
}

// receiptBytes computes the canonical deterministic internal receipt over the
// exact 8 build files. receipt.json is never an asset and never hashes itself.
func receiptBytes(f files, tag, commit string) []byte {
	build := build8From(f)
	raw, err := upgrade.BuildReleaseReceipt(build, tag, commit)
	done(err)
	return raw
}

func verifyInternalReceipt(raw []byte, f files, tag, commit string) bool {
	if !bytes.Equal(raw, receiptBytes(f, tag, commit)) {
		return false
	}
	fdoc, err := upgrade.ParseFirstInstallManifest(f[upgrade.FirstInstallManifestName])
	return err == nil && fdoc.ReceiptSHA256 == hash(raw)
}

func generateInternalReceipt(dir, tag, commit, out string) {
	f := load13(dir)
	absDir := must(filepath.Abs(dir))
	absOut := must(filepath.Abs(out))
	check(filepath.Dir(absOut) != absDir, "receipt must be outside release set")
	check(!slices.Contains(names13, filepath.Base(absOut)), "receipt name conflicts with release asset")
	raw := receiptBytes(f, tag, commit)
	fdoc, err := upgrade.ParseFirstInstallManifest(f[upgrade.FirstInstallManifestName])
	done(err)
	check(fdoc.ReceiptSHA256 == hash(raw), "internal receipt")
	write(out, raw)
	fmt.Println(hash(raw))
}

func returnReceipt(tag, commit string, id int64, inventory string) string {
	return hash([]byte(fmt.Sprintf("return-v1 %s %s %d %s", tag, commit, id, inventory)))
}

func checkReturnDir(dir string, allowed, present []string) {
	st := must(os.Lstat(dir))
	check(st.IsDir(), "return dir")
	entries := must(os.ReadDir(dir))
	names := []string{}
	for _, e := range entries {
		check(e.Type().IsRegular(), "return dir regular")
		check(slices.Contains(allowed, e.Name()), "return dir unexpected file")
		names = append(names, e.Name())
	}
	for _, p := range present {
		check(slices.Contains(names, p), "return dir missing file")
	}
}

func ensureCreateEmptyDir(dir string) {
	if st, err := os.Lstat(dir); err == nil {
		check(st.IsDir(), "return dir")
		entries := must(os.ReadDir(dir))
		check(len(entries) == 0, "return dir not empty")
	} else {
		check(os.IsNotExist(err), "return dir")
		done(os.Mkdir(dir, 0700))
	}
}

// uploadReturn13 uploads the exact 5 offline return files once into the Draft
// that currently holds the exact 8 unsigned build assets. Never overwrites.
func uploadReturn13(unsignedDir, returnDir, tag, commit string, validateBuild func(files, string, string), verifyAll func(files, string, string)) string {
	u := loadBuild13(unsignedDir)
	validateBuild(u, tag, commit)
	ret := loadReturn13(returnDir)
	full := files{}
	for k, b := range u {
		full[k] = b
	}
	for k, b := range ret {
		full[k] = b
	}
	check(len(full) == len(names13), "release asset set")
	verifyAll(full, tag, commit)

	id := number(os.Getenv("DRAFT_ID"))
	prepareR := os.Getenv("PREPARE_RECEIPT")
	guard(tag, commit)
	before := inventoryBuild13(snapshot(tag, commit, id))
	for k, x := range before {
		check(x.Digest == "sha256:"+hash(u[k]) && x.Size == int64(len(u[k])), "draft asset mismatch")
	}
	check(prepareReceipt(tag, commit, id, hash(u[manifest]), inventoryHash(before)) == prepareR, "prepare receipt")

	all := map[string]assetInfo{}
	for k, v := range before {
		all[k] = v
	}
	for _, k := range returnNames13 {
		var x assetInfo
		done(json.Unmarshal(gh(1<<20, "api", fmt.Sprintf("https://uploads.github.com/repos/%s/releases/%d/assets?name=%s", repo, id, k), "--input", filepath.Join(returnDir, k), "-H", "Content-Type: application/octet-stream", "-X", "POST"), &x))
		check(x.Name == k && x.Size == int64(len(ret[k])) && x.Digest == "sha256:"+hash(ret[k]), "upload receipt")
		all[k] = x
	}
	var expAssets []assetInfo
	for _, k := range names13 {
		expAssets = append(expAssets, all[k])
	}
	expInv := inventory13(release{Assets: expAssets})
	afterInv := inventory13(snapshot(tag, commit, id))
	check(maps.Equal(expInv, afterInv), "upload changed")
	retInv := map[string]assetInfo{}
	for _, k := range returnNames13 {
		retInv[k] = all[k]
	}
	fullHash := inventoryHash(afterInv)
	retHash := inventoryHash(retInv)
	token := returnReceipt(tag, commit, id, retHash)
	fmt.Printf("return-v1 %s %s %d %s %s %s %s %s\n", tag, commit, id, hash(full[manifest]), retHash, fullHash, token, must(json.Marshal(retInv)))
	return token
}

// finalize13 verifies the exact 13-asset Draft, all receipts and full release
// signatures before issuing the single PATCH that publishes the Draft.
func finalize13(tag, commit string, verifyAll func(files, string, string)) {
	id := number(os.Getenv("DRAFT_ID"))
	expectedManifest := os.Getenv("EXPECTED_MANIFEST")
	expectedInventory := os.Getenv("EXPECTED_INVENTORY")
	prepareR := os.Getenv("PREPARE_RECEIPT")
	returnR := os.Getenv("RETURN_RECEIPT")
	receiptSHA := os.Getenv("RECEIPT_SHA256")
	for _, h := range []string{expectedManifest, expectedInventory, prepareR, returnR, receiptSHA} {
		check(isHex64(h), "approval input")
	}
	current := func() map[string]assetInfo {
		guard(tag, commit)
		return inventory13(snapshot(tag, commit, id))
	}
	before := current()
	check(inventoryHash(before) == expectedInventory, "cold asset identity")
	unsigned8 := map[string]assetInfo{}
	for _, k := range buildNames13 {
		unsigned8[k] = before[k]
	}
	return5 := map[string]assetInfo{}
	for _, k := range returnNames13 {
		return5[k] = before[k]
	}
	check(prepareReceipt(tag, commit, id, expectedManifest, inventoryHash(unsigned8)) == prepareR, "prepare receipt")
	check(returnReceipt(tag, commit, id, inventoryHash(return5)) == returnR, "return receipt")
	f := files{}
	for _, k := range names13 {
		x := before[k]
		f[k] = gh(x.Size, "api", fmt.Sprintf("%s/releases/assets/%d", api, x.ID), "-H", "Accept: application/octet-stream")
		check(x.Digest == "sha256:"+hash(f[k]) && x.Size == int64(len(f[k])), "download digest")
	}
	check(hash(f[manifest]) == expectedManifest, "cold manifest")
	expectedReceipt, err := upgrade.BuildReleaseReceipt(build8From(f), tag, commit)
	done(err)
	expectedReceiptSHA := hash(expectedReceipt)
	check(expectedReceiptSHA == receiptSHA, "internal receipt")
	verifyAll(f, tag, commit)
	fdoc, err := upgrade.ParseFirstInstallManifest(f[upgrade.FirstInstallManifestName])
	done(err)
	check(fdoc.ReceiptSHA256 == expectedReceiptSHA, "internal receipt")
	check(maps.Equal(before, current()), "draft changed")
	gh(1<<20, "api", fmt.Sprintf("%s/releases/%d", api, id), "-X", "PATCH", "-F", "draft=false")
}

func prepareRecoveryAuth(unsignedDir, tag, commit, rPubPath, returnDir string, validateBuild func(files, string, string)) {
	u := loadBuild13(unsignedDir)
	validateBuild(u, tag, commit)
	rPub := file(rPubPath, 32)
	check(len(rPub) == 32, "recovery public key")
	m := must(upgrade.ParseRelease(u[manifest], tag))
	check(m.Commit == commit, "manifest commit")
	var arm *upgrade.Asset
	for i := range m.Assets {
		if m.Assets[i].Arch == upgrade.FirstInstallArch {
			arm = &m.Assets[i]
		}
	}
	check(arm != nil && arm.Name == upgrade.FirstInstallPanelName, "panel asset")
	armBin := u[arm.Name]
	check(armBin != nil && int64(len(armBin)) == arm.Size && hash(armBin) == arm.SHA, "panel asset")
	rawA, err := upgrade.BuildRecoveryAuthRaw(upgrade.RecoveryKeyID(rPub), m.Version, m.Commit, hash(u[manifest]), arm.Name, arm.SHA, arm.Size, m.Web)
	done(err)
	if _, err := upgrade.CheckRecoveryAuthConsistency(m, u[manifest], rawA); err != nil {
		panic(err)
	}
	ensureCreateEmptyDir(returnDir)
	write(filepath.Join(returnDir, upgrade.RecoveryAuthName), rawA)
}

func prepareFirstInstallManifest(unsignedDir, tag, commit, returnDir, pPubPath, receiptPath string, validateBuild func(files, string, string)) {
	u := loadBuild13(unsignedDir)
	validateBuild(u, tag, commit)
	checkReturnDir(returnDir, []string{upgrade.RecoveryAuthName, upgrade.RecoveryAuthSignatureName}, []string{upgrade.RecoveryAuthName})
	rawA := file(filepath.Join(returnDir, upgrade.RecoveryAuthName), 64<<10)
	rawReceipt := file(receiptPath, 64<<10)
	check(upgrade.VerifyReleaseReceipt(rawReceipt, u, tag, commit) == nil, "receipt mismatch")
	pPub := file(pPubPath, 32)
	check(len(pPub) == 32, "release public key")
	m := must(upgrade.ParseRelease(u[manifest], tag))
	check(m.Commit == commit, "manifest commit")
	_, rawF, err := upgrade.BuildAndCheckFirstInstallManifest(m, u[manifest], rawA, upgrade.RecoveryKeyID(pPub), hash(rawReceipt), fPayloadsFrom(u))
	done(err)
	write(filepath.Join(returnDir, upgrade.FirstInstallManifestName), rawF)
}

// signRecoveryOffline runs on the isolated R machine. Before using the R seed
// it verifies P(M), P(F), F.recovery_auth_sha256 == SHA-256(raw A), P != R and
// full M/A/F/X/receipt consistency. R signs ONLY the already-existing raw A
// bytes and never re-marshals A.
func signRecoveryOffline(unsignedDir, returnDir, tag, commit, seedPath, rPubPath, pPubPath string) {
	u := loadBuild13(unsignedDir)
	checkReturnDir(returnDir,
		[]string{upgrade.RecoveryAuthName, upgrade.FirstInstallManifestName, upgrade.ReleaseManifestSignatureName, upgrade.FirstInstallSignatureName},
		[]string{upgrade.RecoveryAuthName, upgrade.FirstInstallManifestName, upgrade.ReleaseManifestSignatureName, upgrade.FirstInstallSignatureName})
	rawA := file(filepath.Join(returnDir, upgrade.RecoveryAuthName), 64<<10)
	rawF := file(filepath.Join(returnDir, upgrade.FirstInstallManifestName), 64<<10)
	sigM := file(filepath.Join(returnDir, upgrade.ReleaseManifestSignatureName), 64)
	sigF := file(filepath.Join(returnDir, upgrade.FirstInstallSignatureName), 64)
	pPub := file(pPubPath, 32)
	check(len(pPub) == 32, "release public key")
	rPub := file(rPubPath, 32)
	check(len(rPub) == 32, "recovery public key")
	prod := []ed25519.PublicKey{pPub}
	rec := []ed25519.PublicKey{rPub}
	if bytes.Equal(pPub, rPub) || upgrade.RecoveryKeyID(pPub) == upgrade.RecoveryKeyID(rPub) {
		panic("production signing and recovery anchors must be disjoint (P != R)")
	}
	m, err := upgrade.VerifyReleaseManifestWithKeys(prod, u[manifest], sigM, tag)
	done(err)
	check(m.Commit == commit, "manifest commit")
	f, err := upgrade.VerifyFirstInstallManifestWithKeys(prod, rec, rawF, sigF)
	done(err)
	if f.RecoveryAuthSHA256 != hash(rawA) {
		panic("recovery auth hash mismatch")
	}
	receipt, err := upgrade.BuildReleaseReceipt(build8From(u), tag, commit)
	done(err)
	if _, err := upgrade.CheckFirstInstallConsistency(m, u[manifest], rawA, rawF, hash(receipt), fPayloadsFrom(u)); err != nil {
		panic(err)
	}
	c, err := upgrade.ParseRecoveryCredential(rawA)
	done(err)
	check(upgrade.RecoveryKeyID(rPub) == c.KeyID, "independent key")
	seed := readSeed(seedPath)
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	check(bytes.Equal(key.Public().(ed25519.PublicKey), rPub), "independent key")
	sig, err := upgrade.SignRecoveryRaw(key, rawA)
	done(err)
	check(len(sig) == ed25519.SignatureSize, "signature")
	check(ed25519.Verify(rPub, upgrade.RecoverySigningMessage(rawA), sig), "self verification")
	write(filepath.Join(returnDir, upgrade.RecoveryAuthSignatureName), sig)
	if len(loadReturn13(returnDir)) != 5 {
		panic("return dir")
	}
}

// signPOffline runs on the isolated P machine. It verifies unsigned A/M/F/X
// consistency and the deterministic receipt binding, rejects P == R, then signs
// raw M (legacy no-domain format) and raw F (FirstInstallDomain) without
// re-encoding either document.
func signPOffline(unsignedDir, tag, commit, seedPath, pPubPath, returnDir, rPubPath string, validateBuild func(files, string, string)) {
	u := loadBuild13(unsignedDir)
	validateBuild(u, tag, commit)
	checkReturnDir(returnDir,
		[]string{upgrade.RecoveryAuthName, upgrade.FirstInstallManifestName},
		[]string{upgrade.RecoveryAuthName, upgrade.FirstInstallManifestName})
	rawA := file(filepath.Join(returnDir, upgrade.RecoveryAuthName), 64<<10)
	rawF := file(filepath.Join(returnDir, upgrade.FirstInstallManifestName), 64<<10)
	pPub := file(pPubPath, 32)
	check(len(pPub) == 32, "release public key")
	rPub := file(rPubPath, 32)
	check(len(rPub) == 32, "recovery public key")
	if bytes.Equal(pPub, rPub) || upgrade.RecoveryKeyID(pPub) == upgrade.RecoveryKeyID(rPub) {
		panic("production signing and recovery anchors must be disjoint (P != R)")
	}
	prod := []ed25519.PublicKey{pPub}
	rec := []ed25519.PublicKey{rPub}
	cA, err := upgrade.ParseRecoveryCredential(rawA)
	done(err)
	check(cA.KeyID == upgrade.RecoveryKeyID(rPub), "recovery key id mismatch")
	m := must(upgrade.ParseRelease(u[manifest], tag))
	check(m.Commit == commit, "manifest commit")
	check(m.KeyID == upgrade.RecoveryKeyID(pPub), "release key id mismatch")
	receipt, err := upgrade.BuildReleaseReceipt(build8From(u), tag, commit)
	done(err)
	if _, err := upgrade.CheckFirstInstallConsistency(m, u[manifest], rawA, rawF, hash(receipt), fPayloadsFrom(u)); err != nil {
		panic(err)
	}
	seed := readSeed(seedPath)
	defer clear(seed)
	sigM := signWithSeed(u, tag, commit, seed, pPub)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	check(bytes.Equal(key.Public().(ed25519.PublicKey), pPub), "independent key")
	sigF, err := upgrade.SignFirstInstallRaw(key, rawF)
	done(err)
	if _, err := upgrade.VerifyReleaseManifestWithKeys(prod, u[manifest], sigM, tag); err != nil {
		panic(err)
	}
	if _, err := upgrade.VerifyFirstInstallManifestWithKeys(prod, rec, rawF, sigF); err != nil {
		panic(err)
	}
	write(filepath.Join(returnDir, upgrade.ReleaseManifestSignatureName), sigM)
	write(filepath.Join(returnDir, upgrade.FirstInstallSignatureName), sigF)
}

// verifyDeviceMaterialData validates an exact 13-asset file map plus the
// deterministic receipt.json bytes against verifyAll. It returns a non-nil
// error on any validation failure.
func verifyDeviceMaterialData(f13 files, rawReceipt []byte, verifyAll func(files, string, string)) (err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("%v", e)
		}
	}()
	check(len(f13) == len(names13), "material file count")
	for _, n := range names13 {
		check(f13[n] != nil, "material file count")
	}
	for n := range f13 {
		check(slices.Contains(names13, n), "material unexpected file")
	}
	check(rawReceipt != nil, "material receipt missing")
	var hint struct {
		Tag    string `json:"tag"`
		Commit string `json:"commit"`
	}
	done(json.Unmarshal(f13[manifest], &hint))
	check(tagRE.MatchString(hint.Tag) && shaRE.MatchString(hint.Commit), "material identity")
	verifyAll(f13, hint.Tag, hint.Commit)
	expected, err := upgrade.BuildReleaseReceipt(build8From(f13), hint.Tag, hint.Commit)
	done(err)
	check(bytes.Equal(rawReceipt, expected), "receipt mismatch")
	fdoc, err := upgrade.ParseFirstInstallManifest(f13[upgrade.FirstInstallManifestName])
	done(err)
	check(fdoc.ReceiptSHA256 == hash(rawReceipt), "receipt mismatch")
	return nil
}

// deviceMaterialVerifier is the default repo-free verifier used by the device
// bootstrap entry. Tests may substitute a temporary anchor verifier; production
// always uses the embedded production anchors via verifyRelease13Offline.
var deviceMaterialVerifier = verifyRelease13Offline

// verifyDeviceMaterial13 is the device bootstrap verification entry: the
// directory must contain the exact 13 release assets plus receipt.json. It is
// strictly offline and never invokes git or reads a Git repository.
func verifyDeviceMaterial13(dir string) {
	st := must(os.Lstat(dir))
	check(st.IsDir(), "material directory")
	entries := must(os.ReadDir(dir))
	check(len(entries) == len(names13)+1, "material file count")
	f13 := files{}
	var rawReceipt []byte
	for _, e := range entries {
		n := e.Name()
		p := filepath.Join(dir, n)
		if n == upgrade.FirstInstallReceiptName {
			check(rawReceipt == nil, "material file count")
			rawReceipt = file(p, 64<<10)
			continue
		}
		max := allowed13()[n]
		check(max > 0, "material unexpected file")
		f13[n] = file(p, max)
	}
	done(verifyDeviceMaterialData(f13, rawReceipt, deviceMaterialVerifier))
	fmt.Printf("verified-material-13 %s\n", hash(rawReceipt))
}
