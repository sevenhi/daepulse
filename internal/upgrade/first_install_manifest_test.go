package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

type release13Fixture struct {
	prodPub  ed25519.PublicKey
	prodPriv ed25519.PrivateKey
	recPub   ed25519.PublicKey
	recPriv  ed25519.PrivateKey
	tag      string
	version  string
	commit   string
	m        Manifest
	a        RecoveryCredential
	f        FirstInstallManifest
	rawM     []byte
	sigM     []byte
	rawA     []byte
	sigA     []byte
	rawF     []byte
	sigF     []byte
	receipt  []byte
	files    map[string][]byte
}

func newRelease13Fixture(t *testing.T) *release13Fixture {
	t.Helper()
	prodPub, prodPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recPub, recPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clear(prodPriv)
		clear(recPriv)
	})
	return buildRelease13Fixture(t, prodPub, prodPriv, recPub, recPriv, "v0.4.0", strings.Repeat("a", 40), "gen1")
}

func buildRelease13Fixture(t *testing.T, prodPub ed25519.PublicKey, prodPriv ed25519.PrivateKey, recPub ed25519.PublicKey, recPriv ed25519.PrivateKey, tag, commit, salt string) *release13Fixture {
	t.Helper()
	version := strings.TrimPrefix(tag, "v")
	amd64 := []byte("amd64-panel-" + salt)
	arm64 := []byte("arm64-panel-" + salt)
	web := map[string]string{
		"/":            digest([]byte(page + salt)),
		"/assets/a.js": digest([]byte("app-" + salt)),
	}
	webRaw, err := json.Marshal(web)
	if err != nil || !validWeb(webRaw) {
		t.Fatalf("invalid test web %v", err)
	}
	m := manifest{
		Schema:    2,
		Repo:      repo,
		Tag:       tag,
		Version:   version,
		Commit:    commit,
		Published: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Web:       web,
		Assets: []asset{
			{Name: "daepulse-linux-amd64", OS: "linux", Arch: "amd64", Size: int64(len(amd64)), SHA: digest(amd64)},
			{Name: "daepulse-linux-arm64", OS: "linux", Arch: "arm64", Size: int64(len(arm64)), SHA: digest(arm64)},
		},
		KeyID: digest(prodPub),
	}
	rawM, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sigM := ed25519.Sign(prodPriv, rawM)
	arm := m.Assets[1]
	rawA, err := BuildRecoveryAuthRaw(digest(recPub), m.Version, m.Commit, digest(rawM), arm.Name, arm.SHA, arm.Size, m.Web)
	if err != nil {
		t.Fatal(err)
	}
	sigA, err := SignRecoveryRaw(recPriv, rawA)
	if err != nil {
		t.Fatal(err)
	}
	build8 := map[string][]byte{
		"daepulse-linux-amd64":               amd64,
		"daepulse-linux-arm64":               arm64,
		"release-manifest.json":              rawM,
		"SHA256SUMS":                         legacyChecksums13(amd64, arm64, rawM),
		"daepulse-upgrader-linux-arm64":      []byte("upgrader-" + salt),
		"daepulse-upgrader.init":             []byte("init-" + salt),
		"daepulse-first-install-linux-arm64": []byte("first-install-" + salt),
		"mt6000-first-install":               []byte("script-" + salt),
	}
	receipt, err := BuildReleaseReceipt(build8, tag, commit)
	if err != nil {
		t.Fatal(err)
	}
	payloads := map[string][]byte{
		"daepulse-linux-arm64":               arm64,
		"daepulse-upgrader-linux-arm64":      build8["daepulse-upgrader-linux-arm64"],
		"daepulse-upgrader.init":             build8["daepulse-upgrader.init"],
		"daepulse-first-install-linux-arm64": build8["daepulse-first-install-linux-arm64"],
		"mt6000-first-install":               build8["mt6000-first-install"],
	}
	f, rawF, err := BuildAndCheckFirstInstallManifest(m, rawM, rawA, digest(prodPub), digest(receipt), payloads)
	if err != nil {
		t.Fatal(err)
	}
	sigF, err := SignFirstInstallRaw(prodPriv, rawF)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"daepulse-linux-amd64":               build8["daepulse-linux-amd64"],
		"daepulse-linux-arm64":               build8["daepulse-linux-arm64"],
		"release-manifest.json":              build8["release-manifest.json"],
		"SHA256SUMS":                         build8["SHA256SUMS"],
		"daepulse-upgrader-linux-arm64":      build8["daepulse-upgrader-linux-arm64"],
		"daepulse-upgrader.init":             build8["daepulse-upgrader.init"],
		"daepulse-first-install-linux-arm64": build8["daepulse-first-install-linux-arm64"],
		"mt6000-first-install":               build8["mt6000-first-install"],
		"release-manifest.json.sig":          sigM,
		"first-install-manifest.json":        rawF,
		"first-install-manifest.json.sig":    sigF,
		"recovery-auth.json":                 rawA,
		"recovery-auth.json.sig":             sigA,
	}
	return &release13Fixture{
		prodPub: prodPub, prodPriv: prodPriv, recPub: recPub, recPriv: recPriv,
		tag: tag, version: version, commit: commit,
		m: m, a: mustParseA(t, rawA), f: f,
		rawM: rawM, sigM: sigM, rawA: rawA, sigA: sigA, rawF: rawF, sigF: sigF, receipt: receipt, files: files,
	}
}

func mustParseA(t *testing.T, raw []byte) RecoveryCredential {
	t.Helper()
	c, err := ParseRecoveryCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func cloneFiles(m map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(m))
	for k, v := range m {
		out[k] = bytes.Clone(v)
	}
	return out
}

func signF(t *testing.T, priv ed25519.PrivateKey, raw []byte) []byte {
	t.Helper()
	sig, err := SignFirstInstallRaw(priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func signA(t *testing.T, priv ed25519.PrivateKey, raw []byte) []byte {
	t.Helper()
	sig, err := SignRecoveryRaw(priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func marshalF(t *testing.T, f FirstInstallManifest) []byte {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func marshalA(t *testing.T, c RecoveryCredential) []byte {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustVerify13(t *testing.T, fx *release13Fixture) VerifiedRelease13 {
	t.Helper()
	out, err := VerifyRelease13WithKeys([]ed25519.PublicKey{fx.prodPub}, []ed25519.PublicKey{fx.recPub}, fx.files, fx.tag, fx.commit)
	if err != nil {
		t.Fatalf("valid 13-asset fixture rejected: %v", err)
	}
	return out
}

func TestFirstInstallSchemaConstantsAndPositive13(t *testing.T) {
	if FirstInstallDomain != "daepulse-first-install-v1\n" {
		t.Fatalf("canonical first-install domain drifted: %q", FirstInstallDomain)
	}
	if recoveryAuthDomain != "daepulse-recovery-auth-v1\n" {
		t.Fatalf("recovery domain drifted: %q", recoveryAuthDomain)
	}
	wantB := []string{"daepulse-linux-amd64", "daepulse-linux-arm64", "release-manifest.json", "SHA256SUMS"}
	wantX := []string{"daepulse-upgrader-linux-arm64", "daepulse-upgrader.init", "daepulse-first-install-linux-arm64", "mt6000-first-install"}
	wantReturn := []string{"release-manifest.json.sig", "first-install-manifest.json", "first-install-manifest.json.sig", "recovery-auth.json", "recovery-auth.json.sig"}
	if !slices.Equal(LegacyBuildAssetNames(), wantB) || !slices.Equal(FirstInstallAssetNames(), wantX) || !slices.Equal(OfflineReturnAssetNames(), wantReturn) {
		t.Fatalf("canonical asset lists drifted")
	}
	wantBuild := append(append([]string{}, wantB...), wantX...)
	wantFinal := append(append([]string{}, wantBuild...), wantReturn...)
	if !slices.Equal(BuildArtifactAssetNames(), wantBuild) || !slices.Equal(FinalReleaseAssetNames(), wantFinal) || len(FinalReleaseAssetNames()) != 13 {
		t.Fatalf("8/13 canonical sets drifted")
	}
	wantSpecs := []FirstInstallFileSpec{
		{"daepulse-first-install-linux-arm64", "/etc/daepulse/first-install/<install_id>/daepulse-first-install", "0700", FirstInstallScopeDeviceBatch},
		{"daepulse-linux-arm64", "/usr/bin/daepulse", "0755", FirstInstallScopeDeviceSystem},
		{"daepulse-upgrader-linux-arm64", "/usr/libexec/daepulse-upgrader", "0755", FirstInstallScopeDeviceSystem},
		{"daepulse-upgrader.init", "/etc/init.d/daepulse-upgrader", "0755", FirstInstallScopeDeviceSystem},
		{"mt6000-first-install", "ops/mt6000-first-install", "0700", FirstInstallScopeOperatorBatch},
	}
	if !slices.Equal(FirstInstallFileSpecs(), wantSpecs) {
		t.Fatalf("F file specs drifted: %+v", FirstInstallFileSpecs())
	}
	if wantFileNames := []string{"daepulse-first-install-linux-arm64", "daepulse-linux-arm64", "daepulse-upgrader-linux-arm64", "daepulse-upgrader.init", "mt6000-first-install"}; !slices.Equal(FirstInstallFileNames(), wantFileNames) {
		t.Fatalf("F file names drifted: %+v", FirstInstallFileNames())
	}
	if ReleaseReceiptKind != "mt6000-material-receipt" || FirstInstallReceiptName != "receipt.json" {
		t.Fatalf("receipt constants drifted")
	}

	fx := newRelease13Fixture(t)
	out := mustVerify13(t, fx)
	if out.FirstInstall.Schema != 1 || out.FirstInstall.Purpose != "first-install" || out.FirstInstall.Product != "daepulse" ||
		out.FirstInstall.OS != "linux" || out.FirstInstall.Arch != "arm64" || out.FirstInstall.KeyID != digest(fx.prodPub) ||
		out.FirstInstall.ReceiptSHA256 != digest(fx.receipt) {
		t.Fatalf("unexpected F header: %+v", out.FirstInstall)
	}
	if out.Recovery.KeyID != digest(fx.recPub) || out.Recovery.Purpose != "recovery" || out.Recovery.PanelName != "daepulse-linux-arm64" {
		t.Fatalf("unexpected A: %+v", out.Recovery)
	}
	if !strings.Contains(string(fx.rawF), `"schema":1,"purpose":"first-install"`) ||
		!strings.Contains(string(fx.rawF), `"receipt_sha256":"`+digest(fx.receipt)+`"`) {
		t.Fatalf("canonical F field order/schema drifted: %s", fx.rawF)
	}
	if len(out.FirstInstall.Files) != 5 {
		t.Fatalf("F files count %d", len(out.FirstInstall.Files))
	}
	for i, spec := range wantSpecs {
		x := out.FirstInstall.Files[i]
		if x.Name != spec.Name || x.TargetPath != spec.TargetPath || x.Mode != spec.Mode || x.Scope != spec.Scope {
			t.Fatalf("F file[%d] = %+v, want %+v", i, x, spec)
		}
	}
	// Receipt is deterministic and does not reference itself.
	if !bytes.Equal(fx.receipt, mustReceipt(t, fx)) || strings.Contains(string(fx.receipt), `"receipt.json"`) {
		t.Fatalf("receipt not deterministic/self-free: %s", fx.receipt)
	}
	if _, err := ParseReleaseReceipt(fx.receipt, fx.tag, fx.commit); err != nil {
		t.Fatal(err)
	}
	// Parse helper must also accept exactly what builder produced.
	if _, err := ParseFirstInstallManifest(fx.rawF); err != nil {
		t.Fatal(err)
	}
}

func mustReceipt(t *testing.T, fx *release13Fixture) []byte {
	t.Helper()
	build := map[string][]byte{}
	for _, n := range BuildArtifactAssetNames() {
		build[n] = fx.files[n]
	}
	raw, err := BuildReleaseReceipt(build, fx.tag, fx.commit)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestFirstInstall13EachAssetMutationAndSetMembership(t *testing.T) {
	fx := newRelease13Fixture(t)
	prod := []ed25519.PublicKey{fx.prodPub}
	rec := []ed25519.PublicKey{fx.recPub}
	for _, name := range FinalReleaseAssetNames() {
		mut := cloneFiles(fx.files)
		mut[name][0] ^= 1
		if _, err := VerifyRelease13WithKeys(prod, rec, mut, fx.tag, fx.commit); err == nil {
			t.Fatalf("mutated asset %s accepted", name)
		}
		miss := cloneFiles(fx.files)
		delete(miss, name)
		if _, err := VerifyRelease13WithKeys(prod, rec, miss, fx.tag, fx.commit); err == nil {
			t.Fatalf("missing asset %s accepted", name)
		}
	}
	for _, extra := range []string{"extra", "receipt.json"} {
		extraFiles := cloneFiles(fx.files)
		extraFiles[extra] = []byte("{}")
		if _, err := VerifyRelease13WithKeys(prod, rec, extraFiles, fx.tag, fx.commit); err == nil {
			t.Fatalf("extra asset %s accepted", extra)
		}
	}
	// Legacy-5 downgrade set must be rejected by 13 verifier.
	legacy5 := map[string][]byte{}
	for _, n := range []string{"daepulse-linux-amd64", "daepulse-linux-arm64", "release-manifest.json", "SHA256SUMS", "release-manifest.json.sig"} {
		legacy5[n] = bytes.Clone(fx.files[n])
	}
	if _, err := VerifyRelease13WithKeys(prod, rec, legacy5, fx.tag, fx.commit); err == nil {
		t.Fatal("legacy 5-file set accepted by 13 verifier")
	}
}

func TestFirstInstallFStrictJSONAndFields(t *testing.T) {
	fx := newRelease13Fixture(t)
	valid := fx.rawF
	replaceOnce := func(s, old, new string) string {
		t.Helper()
		if !strings.Contains(s, old) {
			t.Fatalf("mutation anchor %q missing", old)
		}
		return strings.Replace(s, old, new, 1)
	}
	firstSize := fmt.Sprint(fx.f.Files[0].Size)
	idxFiles := strings.Index(string(valid), `"files":`)
	if idxFiles < 0 {
		t.Fatal("files field missing")
	}
	bad := map[string]string{
		"dup-key":         replaceOnce(string(valid), `"schema":1`, `"schema":1,"schema":1`),
		"case-alias":      replaceOnce(string(valid), `"schema":1`, `"Schema":1`),
		"unknown-key":     replaceOnce(string(valid), `"schema":1`, `"schema":1,"extra":1`),
		"trailing":        string(valid) + `{}`,
		"null":            replaceOnce(string(valid), `"schema":1`, `"schema":null`),
		"bool":            replaceOnce(string(valid), `"schema":1`, `"schema":true`),
		"string-number":   replaceOnce(string(valid), `"size":`+firstSize, `"size":"`+firstSize+`"`),
		"float-size":      replaceOnce(string(valid), `"size":`+firstSize, `"size":`+firstSize+`.5`),
		"zero-size":       replaceOnce(string(valid), `"size":`+firstSize, `"size":0`),
		"negative-size":   replaceOnce(string(valid), `"size":`+firstSize, `"size":-1`),
		"huge-size":       replaceOnce(string(valid), `"size":`+firstSize, fmt.Sprintf(`"size":%d`, binaryLimit+1)),
		"empty-files":     string(valid[:idxFiles]) + `"files":[]}`,
		"file-extra":      replaceOnce(string(valid), `"name":"daepulse-first-install-linux-arm64"`, `"name":"daepulse-first-install-linux-arm64","x":1`),
		"file-case":       replaceOnce(string(valid), `"target_path":`, `"Target_Path":`),
		"file-null":       replaceOnce(string(valid), `"mode":"0755"`, `"mode":null`),
		"file-no-scope":   replaceOnce(string(valid), `,"scope":"device_batch"`, ``),
		"file-scope-null": replaceOnce(string(valid), `"scope":"device_batch"`, `"scope":null`),
		"file-scope-bad":  replaceOnce(string(valid), `"scope":"device_batch"`, `"scope":"other"`),
		"file-order":      replaceOnce(string(valid), `"name":"daepulse-first-install-linux-arm64"`, `"name":"daepulse-linux-arm64"`),
		"no-receipt":      replaceOnce(string(valid), `"receipt_sha256":"`+digest(fx.receipt)+`",`, ``),
		"receipt-null":    replaceOnce(string(valid), `"receipt_sha256":"`+digest(fx.receipt)+`"`, `"receipt_sha256":null`),
		"receipt-upper":   replaceOnce(string(valid), `"receipt_sha256":"`+digest(fx.receipt)+`"`, `"Receipt_Sha256":"`+digest(fx.receipt)+`"`),
	}
	for name, raw := range bad {
		if _, err := ParseFirstInstallManifest([]byte(raw)); err == nil {
			t.Fatalf("bad F JSON %s accepted", name)
		}
	}
	// Trailing whitespace is allowed by the strict parser (JSON whitespace),
	// but any such post-signing change must fail signature verification.
	spaced := append(bytes.Clone(valid), ' ')
	if _, err := ParseFirstInstallManifest(spaced); err != nil {
		t.Fatalf("trailing whitespace should remain parseable for signature check: %v", err)
	}
	if _, err := VerifyFirstInstallManifestWithKeys([]ed25519.PublicKey{fx.prodPub}, []ed25519.PublicKey{fx.recPub}, spaced, fx.sigF); !errors.Is(err, ErrFirstInstallSignature) {
		t.Fatalf("post-signing whitespace change must fail F signature, got %v", err)
	}

	// Typed field mutations, properly re-signed by P, must still be rejected by
	// schema/spec validation.
	mutations := map[string]func(*FirstInstallManifest){
		"purpose":   func(f *FirstInstallManifest) { f.Purpose = "recovery" },
		"schema":    func(f *FirstInstallManifest) { f.Schema = 2 },
		"product":   func(f *FirstInstallManifest) { f.Product = "other" },
		"os":        func(f *FirstInstallManifest) { f.OS = "darwin" },
		"arch":      func(f *FirstInstallManifest) { f.Arch = "amd64" },
		"key-id":    func(f *FirstInstallManifest) { f.KeyID = digest(fx.recPub) },
		"target":    func(f *FirstInstallManifest) { f.Files[0].TargetPath = "/tmp/evil" },
		"mode":      func(f *FirstInstallManifest) { f.Files[0].Mode = "0777" },
		"scope":     func(f *FirstInstallManifest) { f.Files[0].Scope = FirstInstallScopeDeviceSystem },
		"file-name": func(f *FirstInstallManifest) { f.Files[0].Name = "daepulse-upgrader-wrapper" },
		"drop-file": func(f *FirstInstallManifest) { f.Files = f.Files[:4] },
		"dup-file":  func(f *FirstInstallManifest) { f.Files[4] = f.Files[3] },
	}
	for name, mutate := range mutations {
		f2 := fx.f
		f2.Files = slices.Clone(fx.f.Files)
		mutate(&f2)
		raw := marshalF(t, f2)
		sig := signF(t, fx.prodPriv, raw)
		if _, err := VerifyFirstInstallManifestWithKeys([]ed25519.PublicKey{fx.prodPub}, []ed25519.PublicKey{fx.recPub}, raw, sig); err == nil {
			t.Fatalf("tampered F field %s accepted", name)
		}
	}
	// Cross-document fields are valid standalone F fields but must be rejected
	// by full 13-asset verification when they disagree with M/A.
	crossMutations := map[string]func(*FirstInstallManifest){
		"version":      func(f *FirstInstallManifest) { f.Version = "0.4.1" },
		"commit":       func(f *FirstInstallManifest) { f.Commit = strings.Repeat("b", 40) },
		"rel-hash":     func(f *FirstInstallManifest) { f.ReleaseManifestSHA256 = strings.Repeat("c", 64) },
		"auth-hash":    func(f *FirstInstallManifest) { f.RecoveryAuthSHA256 = strings.Repeat("d", 64) },
		"receipt-hash": func(f *FirstInstallManifest) { f.ReceiptSHA256 = strings.Repeat("9", 64) },
		"file-sha":     func(f *FirstInstallManifest) { f.Files[0].SHA256 = strings.Repeat("e", 64) },
		"file-size":    func(f *FirstInstallManifest) { f.Files[0].Size++ },
	}
	for name, mutate := range crossMutations {
		f2 := fx.f
		f2.Files = slices.Clone(fx.f.Files)
		mutate(&f2)
		raw := marshalF(t, f2)
		sig := signF(t, fx.prodPriv, raw)
		files := cloneFiles(fx.files)
		files["first-install-manifest.json"] = raw
		files["first-install-manifest.json.sig"] = sig
		if _, err := VerifyRelease13WithKeys([]ed25519.PublicKey{fx.prodPub}, []ed25519.PublicKey{fx.recPub}, files, fx.tag, fx.commit); err == nil {
			t.Fatalf("cross-mismatched F field %s accepted by 13 verifier", name)
		}
	}
}

func TestFirstInstallDomainsKeyRolesAndLengths(t *testing.T) {
	fx := newRelease13Fixture(t)
	prod := []ed25519.PublicKey{fx.prodPub}
	rec := []ed25519.PublicKey{fx.recPub}
	checkF := func(raw, sig []byte) error {
		_, err := VerifyFirstInstallManifestWithKeys(prod, rec, raw, sig)
		return err
	}
	checkA := func(raw, sig []byte) error {
		_, err := VerifyRecoveryCredentialWithKeys(prod, rec, raw, sig)
		return err
	}
	// Missing domain prefix (legacy raw-manifest style signature) and wrong domain.
	if err := checkF(fx.rawF, ed25519.Sign(fx.prodPriv, fx.rawF)); err == nil {
		t.Fatal("F signed without domain accepted")
	}
	if err := checkF(fx.rawF, ed25519.Sign(fx.prodPriv, append([]byte("daepulse-first-install-v1"), fx.rawF...))); err == nil {
		t.Fatal("F signed with domain missing trailing LF accepted")
	}
	if err := checkF(fx.rawF, ed25519.Sign(fx.prodPriv, append([]byte("mt6000-material-v1\n"), fx.rawF...))); err == nil {
		t.Fatal("F signed with old mt6000-material-v1 domain accepted")
	}
	if err := checkF(fx.rawF, ed25519.Sign(fx.prodPriv, append([]byte(recoveryAuthDomain), fx.rawF...))); err == nil {
		t.Fatal("F signed with recovery domain accepted")
	}
	if err := checkA(fx.rawA, ed25519.Sign(fx.recPriv, fx.rawA)); err == nil {
		t.Fatal("A signed without domain accepted")
	}
	if err := checkA(fx.rawA, ed25519.Sign(fx.recPriv, append([]byte(FirstInstallDomain), fx.rawA...))); err == nil {
		t.Fatal("A signed with first-install domain accepted")
	}
	// Bad signature lengths 63/65/128 (including hex-looking 128 bytes).
	for _, n := range []int{63, 65, 128} {
		badSig := bytes.Repeat([]byte{'a'}, n)
		if err := checkF(fx.rawF, badSig); err == nil {
			t.Fatalf("F signature length %d accepted", n)
		}
		if err := checkA(fx.rawA, badSig); err == nil {
			t.Fatalf("A signature length %d accepted", n)
		}
		files := cloneFiles(fx.files)
		files["first-install-manifest.json.sig"] = badSig
		if _, err := VerifyRelease13WithKeys(prod, rec, files, fx.tag, fx.commit); err == nil {
			t.Fatalf("13-set F signature length %d accepted", n)
		}
		files = cloneFiles(fx.files)
		files["recovery-auth.json.sig"] = badSig
		if _, err := VerifyRelease13WithKeys(prod, rec, files, fx.tag, fx.commit); err == nil {
			t.Fatalf("13-set A signature length %d accepted", n)
		}
	}
	// P signs A; R signs F; swapped key_id bindings.
	rawAPByP := marshalA(t, fx.a)
	sigAPByP := ed25519.Sign(fx.prodPriv, RecoverySigningMessage(rawAPByP))
	if err := checkA(rawAPByP, sigAPByP); err == nil {
		t.Fatal("A signed by P accepted")
	}
	f2 := fx.f
	f2.Files = slices.Clone(fx.f.Files)
	rawFR := marshalF(t, f2)
	sigFR := signF(t, fx.recPriv, rawFR)
	if err := checkF(rawFR, sigFR); err == nil {
		t.Fatal("F signed by R accepted")
	}
	// F key_id = R key id, signed by R (and signed by P).
	f2.KeyID = digest(fx.recPub)
	rawFBadID := marshalF(t, f2)
	if err := checkF(rawFBadID, signF(t, fx.recPriv, rawFBadID)); err == nil {
		t.Fatal("F with R key_id signed by R accepted")
	}
	if err := checkF(rawFBadID, signF(t, fx.prodPriv, rawFBadID)); err == nil {
		t.Fatal("F with R key_id signed by P accepted")
	}
	// A key_id = P key id, signed by P and by R.
	a2 := fx.a
	rawABadID := marshalA(t, a2)
	_ = rawABadID
	a2.KeyID = digest(fx.prodPub)
	rawABadID = marshalA(t, a2)
	if err := checkA(rawABadID, signA(t, fx.recPriv, rawABadID)); err == nil {
		t.Fatal("A with P key_id signed by R accepted")
	}
	if err := checkA(rawABadID, ed25519.Sign(fx.prodPriv, RecoverySigningMessage(rawABadID))); err == nil {
		t.Fatal("A with P key_id signed by P accepted")
	}
	// R == P must be rejected as overlapping anchors.
	if _, err := VerifyRelease13WithKeys([]ed25519.PublicKey{fx.prodPub}, []ed25519.PublicKey{fx.prodPub}, fx.files, fx.tag, fx.commit); !errors.Is(err, ErrRecoveryOverlap) {
		t.Fatalf("P == R must be rejected with ErrRecoveryOverlap, got %v", err)
	}
	// Swapping P/R roles in explicit verifier calls must fail for F, A and 13.
	if _, err := VerifyFirstInstallManifestWithKeys([]ed25519.PublicKey{fx.recPub}, []ed25519.PublicKey{fx.prodPub}, fx.rawF, fx.sigF); err == nil {
		t.Fatal("F accepted with P/R swapped")
	}
	if _, err := VerifyRecoveryCredentialWithKeys([]ed25519.PublicKey{fx.recPub}, []ed25519.PublicKey{fx.prodPub}, fx.rawA, fx.sigA); err == nil {
		t.Fatal("A accepted with P/R swapped")
	}
	if _, err := VerifyRelease13WithKeys([]ed25519.PublicKey{fx.recPub}, []ed25519.PublicKey{fx.prodPub}, fx.files, fx.tag, fx.commit); err == nil {
		t.Fatal("13-asset release accepted with P/R swapped")
	}
	// Production wrapper must fail closed for test-key release (production P/R embedded).
	if _, err := VerifyRelease13(fx.files, fx.tag, fx.commit); err == nil {
		t.Fatal("production VerifyRelease13 accepted test-key release")
	}
}

func TestFirstInstallWhitespaceAndRecoveryAuthHashBinding(t *testing.T) {
	fx := newRelease13Fixture(t)
	prod := []ed25519.PublicKey{fx.prodPub}
	rec := []ed25519.PublicKey{fx.recPub}
	// Post-signing whitespace change to A breaks A signature.
	spacedA := append(bytes.Clone(fx.rawA), ' ')
	files := cloneFiles(fx.files)
	files["recovery-auth.json"] = spacedA
	if _, err := VerifyRelease13WithKeys(prod, rec, files, fx.tag, fx.commit); err == nil {
		t.Fatal("whitespace-changed A accepted")
	}
	// Even if R re-signs the whitespace-changed A, F.recovery_auth_sha256 must
	// reject the mismatch.
	files["recovery-auth.json.sig"] = signA(t, fx.recPriv, spacedA)
	if _, err := VerifyRelease13WithKeys(prod, rec, files, fx.tag, fx.commit); err == nil {
		t.Fatal("re-signed whitespace-changed A accepted despite F recovery_auth_sha256")
	}
	// Post-signing whitespace change to F breaks F signature.
	spacedF := append(bytes.Clone(fx.rawF), ' ')
	files = cloneFiles(fx.files)
	files["first-install-manifest.json"] = spacedF
	if _, err := VerifyRelease13WithKeys(prod, rec, files, fx.tag, fx.commit); err == nil {
		t.Fatal("whitespace-changed F accepted")
	}
	// F tampered target_path/mode/scope, properly re-signed, fails 13 verification.
	for name, mut := range map[string]func(*FirstInstallManifest){
		"target_path": func(f *FirstInstallManifest) { f.Files[0].TargetPath = "/etc/daepulse/first-install/<install_id>/evil" },
		"mode":        func(f *FirstInstallManifest) { f.Files[0].Mode = "0777" },
		"scope":       func(f *FirstInstallManifest) { f.Files[0].Scope = FirstInstallScopeOperatorBatch },
	} {
		f2 := fx.f
		f2.Files = slices.Clone(fx.f.Files)
		mut(&f2)
		raw := marshalF(t, f2)
		files := cloneFiles(fx.files)
		files["first-install-manifest.json"] = raw
		files["first-install-manifest.json.sig"] = signF(t, fx.prodPriv, raw)
		if _, err := VerifyRelease13WithKeys(prod, rec, files, fx.tag, fx.commit); err == nil {
			t.Fatalf("F tampered %s accepted", name)
		}
	}
}

func TestReleaseReceiptDeterministicStrictAndBinding(t *testing.T) {
	fx := newRelease13Fixture(t)
	build := map[string][]byte{}
	for _, n := range BuildArtifactAssetNames() {
		build[n] = fx.files[n]
	}
	r1, err := BuildReleaseReceipt(build, fx.tag, fx.commit)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := BuildReleaseReceipt(build, fx.tag, fx.commit)
	if err != nil || !bytes.Equal(r1, r2) {
		t.Fatal("receipt not byte-deterministic")
	}
	if !bytes.Equal(r1, fx.receipt) || VerifyReleaseReceipt(r1, build, fx.tag, fx.commit) != nil {
		t.Fatal("fixture receipt not canonical")
	}
	if strings.Contains(string(r1), "receipt.json") || strings.Contains(string(r1), `"receipt"`) {
		t.Fatalf("receipt references itself: %s", r1)
	}
	if _, err := ParseReleaseReceipt(r1, fx.tag, fx.commit); err != nil {
		t.Fatal(err)
	}
	// Any build byte change changes the receipt and fails verification.
	for _, n := range BuildArtifactAssetNames() {
		mut := map[string][]byte{}
		for k, v := range build {
			mut[k] = bytes.Clone(v)
		}
		mut[n][0] ^= 1
		raw, err := BuildReleaseReceipt(mut, fx.tag, fx.commit)
		if err != nil || bytes.Equal(raw, r1) || VerifyReleaseReceipt(r1, mut, fx.tag, fx.commit) == nil {
			t.Fatalf("changed build file %s accepted by receipt", n)
		}
	}
	// Strict JSON rejections.
	valid := string(r1)
	bad := map[string]string{
		"trailing":    valid + "{}",
		"dup":         strings.Replace(valid, `"schema":1`, `"schema":1,"schema":1`, 1),
		"case-alias":  strings.Replace(valid, `"schema":1`, `"Schema":1`, 1),
		"unknown":     strings.Replace(valid, `"schema":1`, `"schema":1,"x":1`, 1),
		"null":        strings.Replace(valid, `"schema":1`, `"schema":null`, 1),
		"wrong-kind":  strings.Replace(valid, ReleaseReceiptKind, "other", 1),
		"wrong-tag":   strings.Replace(valid, fx.tag, "v0.4.1", 1),
		"asset-null":  strings.Replace(valid, `"size":`, `"size":null,"x":`, 1),
		"asset-extra": strings.Replace(valid, `"size":`, `"x":1,"size":`, 1),
		"asset-order": func() string {
			r, _ := ParseReleaseReceipt(r1, fx.tag, fx.commit)
			r.Assets[0], r.Assets[1] = r.Assets[1], r.Assets[0]
			return string(mustJSON(t, r))
		}(),
	}
	for name, raw := range bad {
		if _, err := ParseReleaseReceipt([]byte(raw), fx.tag, fx.commit); err == nil {
			t.Fatalf("bad receipt %s accepted", name)
		}
	}
	if _, err := ParseReleaseReceipt(r1, "v0.4.1", fx.commit); err == nil {
		t.Fatal("receipt accepted with wrong tag")
	}
	if _, err := ParseReleaseReceipt(r1, fx.tag, strings.Repeat("b", 40)); err == nil {
		t.Fatal("receipt accepted with wrong commit")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFirstInstallCrossConsistencyAndMixing(t *testing.T) {
	fx := newRelease13Fixture(t)
	prod := []ed25519.PublicKey{fx.prodPub}
	rec := []ed25519.PublicKey{fx.recPub}
	// Second generation with same keys but different commit/panel bytes.
	fx2 := buildRelease13Fixture(t, fx.prodPub, fx.prodPriv, fx.recPub, fx.recPriv, "v0.4.0", strings.Repeat("b", 40), "gen2")
	mustVerify13(t, fx2)

	// M from another commit combined with A/F from generation 1.
	mix := cloneFiles(fx.files)
	mix["release-manifest.json"] = fx2.rawM
	mix["release-manifest.json.sig"] = fx2.sigM
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
		t.Fatal("M from another commit accepted")
	}
	// M2 with commit argument of generation 2 but stale A/F.
	mix = cloneFiles(fx.files)
	mix["release-manifest.json"] = fx2.rawM
	mix["release-manifest.json.sig"] = fx2.sigM
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx2.tag, fx2.commit); err == nil {
		t.Fatal("M2 with generation-1 A/F accepted")
	}
	// A and F from different generations (same M1/M2? use F2 with A1 and M1).
	mix = cloneFiles(fx.files)
	mix["first-install-manifest.json"] = fx2.rawF
	mix["first-install-manifest.json.sig"] = fx2.sigF
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
		t.Fatal("F from another generation accepted")
	}
	// A from another generation signed by R, same M1/F1.
	mix = cloneFiles(fx.files)
	mix["recovery-auth.json"] = fx2.rawA
	mix["recovery-auth.json.sig"] = fx2.sigA
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
		t.Fatal("A from another generation accepted")
	}
	// Wrong manifest commit/version in A (validly signed by R) rejected by cross-check.
	aAlt := fx.a
	aAlt.Version = "0.4.9"
	rawAAlt := marshalA(t, aAlt)
	mix = cloneFiles(fx.files)
	mix["recovery-auth.json"] = rawAAlt
	mix["recovery-auth.json.sig"] = signA(t, fx.recPriv, rawAAlt)
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
		t.Fatal("A with wrong version accepted")
	}
	aAlt = fx.a
	aAlt.PanelSize++
	rawAAlt = marshalA(t, aAlt)
	mix = cloneFiles(fx.files)
	mix["recovery-auth.json"] = rawAAlt
	mix["recovery-auth.json.sig"] = signA(t, fx.recPriv, rawAAlt)
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
		t.Fatal("A with wrong panel size accepted")
	}
	// A wrong os/arch/product/purpose/panel_name signed by R rejected.
	for name, mutate := range map[string]func(*RecoveryCredential){
		"os":         func(a *RecoveryCredential) { a.OS = "darwin" },
		"arch":       func(a *RecoveryCredential) { a.Arch = "amd64" },
		"product":    func(a *RecoveryCredential) { a.Product = "other" },
		"purpose":    func(a *RecoveryCredential) { a.Purpose = "first-install" },
		"panel_name": func(a *RecoveryCredential) { a.PanelName = "daepulse-linux-amd64" },
	} {
		aAlt := fx.a
		mutate(&aAlt)
		raw := marshalA(t, aAlt)
		mix = cloneFiles(fx.files)
		mix["recovery-auth.json"] = raw
		mix["recovery-auth.json.sig"] = signA(t, fx.recPriv, raw)
		if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
			t.Fatalf("A with wrong %s accepted", name)
		}
	}
	// Manifest arm64 asset metadata mismatch with actual panel bytes.
	m := fx.m
	m.Assets = slices.Clone(fx.m.Assets)
	m.Assets[1].SHA = strings.Repeat("f", 64)
	rawMAlt := marshalJSONManifest(t, m)
	mix = cloneFiles(fx.files)
	mix["release-manifest.json"] = rawMAlt
	mix["release-manifest.json.sig"] = ed25519.Sign(fx.prodPriv, rawMAlt)
	mix["SHA256SUMS"] = legacyChecksums13(fx.files["daepulse-linux-amd64"], fx.files["daepulse-linux-arm64"], rawMAlt)
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
		t.Fatal("manifest asset size/sha mismatch accepted")
	}
	// Wrong manifest asset names/os/arch rejected even when re-signed.
	for name, mutate := range map[string]func(*Asset){
		"asset-name": func(a *Asset) { a.Name = "daepulse-linux-armv7" },
		"asset-os":   func(a *Asset) { a.OS = "darwin" },
		"asset-arch": func(a *Asset) { a.Arch = "riscv64" },
	} {
		mBad := fx.m
		mBad.Assets = slices.Clone(fx.m.Assets)
		mutate(&mBad.Assets[1])
		raw := marshalJSONManifest(t, mBad)
		mix = cloneFiles(fx.files)
		mix["release-manifest.json"] = raw
		mix["release-manifest.json.sig"] = ed25519.Sign(fx.prodPriv, raw)
		mix["SHA256SUMS"] = legacyChecksums13(fx.files["daepulse-linux-amd64"], fx.files["daepulse-linux-arm64"], raw)
		if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
			t.Fatalf("manifest %s accepted", name)
		}
	}
	// SHA256SUMS rules: must cover exactly the two panel ELFs and manifest.
	mix = cloneFiles(fx.files)
	mix["SHA256SUMS"] = []byte(strings.Replace(string(fx.files["SHA256SUMS"]), "release-manifest.json", "daepulse-linux-arm64", 1))
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
		t.Fatal("wrong SHA256SUMS accepted")
	}
	// F key_id from another P key (disjoint from M.KeyID) rejected.
	otherPub, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f2 := fx.f
	f2.Files = slices.Clone(fx.f.Files)
	f2.KeyID = digest(otherPub)
	rawF2 := marshalF(t, f2)
	mix = cloneFiles(fx.files)
	mix["first-install-manifest.json"] = rawF2
	mix["first-install-manifest.json.sig"] = signF(t, otherPriv, rawF2)
	if _, err := VerifyRelease13WithKeys(prod, rec, mix, fx.tag, fx.commit); err == nil {
		t.Fatal("F key_id mismatch accepted")
	}
}

func marshalJSONManifest(t *testing.T, m Manifest) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
