package main

import (
	"bytes"
	"crypto/ed25519"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

func expectPanic(t *testing.T, want string, fn func()) {
	t.Helper()
	var got any
	func() {
		defer func() { got = recover() }()
		fn()
	}()
	if got == nil || fmt.Sprint(got) != want {
		t.Fatalf("want panic %q got %v", want, got)
	}
}

type toolFixture13 struct {
	prodPub  ed25519.PublicKey
	prodPriv ed25519.PrivateKey
	recPub   ed25519.PublicKey
	recPriv  ed25519.PrivateKey
	tag      string
	version  string
	commit   string
	m        upgrade.Manifest
	rawM     []byte
	sigM     []byte
	rawA     []byte
	sigA     []byte
	rawF     []byte
	sigF     []byte
	receipt  []byte
	files    files // exact 13
	build8   files // exact 8
	return5  files // exact 5
}

func toolFixture(t *testing.T) *toolFixture13 {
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
	return toolFixtureWithKeys(t, prodPub, prodPriv, recPub, recPriv, "v0.4.0", mustHead(t))
}

func mustHead(t *testing.T) string {
	t.Helper()
	c := execGit(t, "rev-parse", "HEAD")
	return strings.TrimSpace(c)
}

func execGit(t *testing.T, args ...string) string {
	t.Helper()
	return git(args...)
}

func toolFixtureWithKeys(t *testing.T, prodPub ed25519.PublicKey, prodPriv ed25519.PrivateKey, recPub ed25519.PublicKey, recPriv ed25519.PrivateKey, tag, commit string) *toolFixture13 {
	t.Helper()
	version := strings.TrimPrefix(tag, "v")
	amd64 := []byte("amd64-panel")
	arm64 := []byte("arm64-panel")
	web := map[string]string{
		"/":              hash([]byte("<!doctype html><html><body><script src=\"/assets/app.js\"></script></body></html>")),
		"/assets/app.js": hash([]byte("app")),
	}
	m := upgrade.Manifest{
		Schema:    2,
		Repo:      "sevenhi/daepulse",
		Tag:       tag,
		Version:   version,
		Commit:    commit,
		Published: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Web:       web,
		Assets: []upgrade.Asset{
			{Name: "daepulse-linux-amd64", OS: "linux", Arch: "amd64", Size: int64(len(amd64)), SHA: hash(amd64)},
			{Name: "daepulse-linux-arm64", OS: "linux", Arch: "arm64", Size: int64(len(arm64)), SHA: hash(arm64)},
		},
		KeyID: hash(prodPub),
	}
	rawM := must(json.Marshal(m))
	sigM := ed25519.Sign(prodPriv, rawM)
	rawA, err := upgrade.BuildRecoveryAuthRaw(hash(recPub), m.Version, m.Commit, hash(rawM), "daepulse-linux-arm64", hash(arm64), int64(len(arm64)), web)
	if err != nil {
		t.Fatal(err)
	}
	sigA, err := upgrade.SignRecoveryRaw(recPriv, rawA)
	if err != nil {
		t.Fatal(err)
	}
	sums := fmt.Sprintf("%s  daepulse-linux-amd64\n%s  daepulse-linux-arm64\n%s  release-manifest.json\n", hash(amd64), hash(arm64), hash(rawM))
	build8 := files{
		"daepulse-linux-amd64":               amd64,
		"daepulse-linux-arm64":               arm64,
		"release-manifest.json":              rawM,
		"SHA256SUMS":                         []byte(sums),
		"daepulse-upgrader-linux-arm64":      []byte("upgrader"),
		"daepulse-upgrader.init":             []byte("init"),
		"daepulse-first-install-linux-arm64": []byte("first-install"),
		"mt6000-first-install":               []byte("script"),
	}
	receipt, err := upgrade.BuildReleaseReceipt(build8, tag, commit)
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
	_, rawF, err := upgrade.BuildAndCheckFirstInstallManifest(m, rawM, rawA, hash(prodPub), hash(receipt), payloads)
	if err != nil {
		t.Fatal(err)
	}
	sigF, err := upgrade.SignFirstInstallRaw(prodPriv, rawF)
	if err != nil {
		t.Fatal(err)
	}
	return5 := files{
		"release-manifest.json.sig":       sigM,
		"first-install-manifest.json":     rawF,
		"first-install-manifest.json.sig": sigF,
		"recovery-auth.json":              rawA,
		"recovery-auth.json.sig":          sigA,
	}
	all := files{}
	for k, v := range build8 {
		all[k] = bytes.Clone(v)
	}
	for k, v := range return5 {
		all[k] = bytes.Clone(v)
	}
	return &toolFixture13{
		prodPub: prodPub, prodPriv: prodPriv, recPub: recPub, recPriv: recPriv,
		tag: tag, version: version, commit: commit, m: m,
		rawM: rawM, sigM: sigM, rawA: rawA, sigA: sigA, rawF: rawF, sigF: sigF, receipt: receipt,
		files: all, build8: build8, return5: return5,
	}
}

func writeFiles(t *testing.T, dir string, m files) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for k, v := range m {
		if err := os.WriteFile(filepath.Join(dir, k), v, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func verify13Fixture(fx *toolFixture13) func(files, string, string) {
	return func(f files, tag, commit string) {
		_, err := upgrade.VerifyRelease13WithKeys([]ed25519.PublicKey{fx.prodPub}, []ed25519.PublicKey{fx.recPub}, f, tag, commit)
		done(err)
	}
}

func noopValidate(files, string, string) {}

func TestDefaultHelperELFFileValidation(t *testing.T) {
	fx := toolFixture(t)
	// Default helper checks must reject non-ELF/fake helper payloads for both
	// required helper asset names and unknown helper names (no default allow).
	for _, name := range []string{"daepulse-upgrader-linux-arm64", "daepulse-first-install-linux-arm64", "unknown-helper"} {
		var got any
		func() {
			defer func() { got = recover() }()
			checkHelperELF(name, fx.files[name], fx.commit)
		}()
		if got == nil {
			t.Fatalf("checkHelperELF(%q) accepted non-ELF helper", name)
		}
	}
}

func TestBundle13NamesAllowedAndArchive(t *testing.T) {
	if len(names13) != 13 || len(buildNames13) != 8 || len(returnNames13) != 5 || len(allowed13()) != 13 || len(allowedBuild13()) != 8 || len(allowedReturn13()) != 5 {
		t.Fatalf("unexpected 8/13 set sizes")
	}
	fx := toolFixture(t)
	raw := bundle(fx.build8, buildNames13, false)
	f := unpack13(raw, hash(raw))
	if len(f) != 8 {
		t.Fatalf("unpack13 size %d", len(f))
	}
	reject(t, "archive-digest", "archive digest", func() { unpack13(raw, hash(nil)) })
	for _, tc := range []struct {
		name string
		path string
		link bool
	}{
		{"duplicate", buildNames13[1], false},
		{"escape", "../a", false},
		{"absolute", "/x", false},
		{"backslash", `..\app`, false},
		{"symlink", buildNames13[0], true},
		{"dir", buildNames13[0] + "/", false},
	} {
		t.Run("zip-"+tc.name, func(t *testing.T) {
			paths := append([]string{}, buildNames13...)
			paths[0] = tc.path
			m := files{}
			for _, n := range buildNames13 {
				m[n] = fx.build8[n]
			}
			b := bundle(m, paths, tc.link)
			reject(t, tc.name, "unsafe zip", func() { unpack13(b, hash(b)) })
		})
	}
	extra := files{}
	for k, v := range fx.build8 {
		extra[k] = v
	}
	extra["receipt.json"] = []byte("{}")
	rawExtra := bundle(extra, append(append([]string{}, buildNames13...), "receipt.json"), false)
	reject(t, "zip-extra-receipt", "zip entries", func() { unpack13(rawExtra, hash(rawExtra)) })

	// Oversized script entry.
	big := files{}
	for k, v := range fx.build8 {
		big[k] = v
	}
	big["mt6000-first-install"] = make([]byte, (1<<20)+1)
	rawBig := bundle(big, buildNames13, false)
	reject(t, "zip-oversized", "unsafe zip", func() { unpack13(rawBig, hash(rawBig)) })

	// Directory sets: exact 8/5/13, extra receipt rejected, symlink rejected.
	dir8 := filepath.Join(t.TempDir(), "b8")
	writeFiles(t, dir8, fx.build8)
	if len(loadBuild13(dir8)) != 8 {
		t.Fatal("loadBuild13")
	}
	dirRet := filepath.Join(t.TempDir(), "ret")
	writeFiles(t, dirRet, fx.return5)
	if len(loadReturn13(dirRet)) != 5 {
		t.Fatal("loadReturn13")
	}
	dir13 := filepath.Join(t.TempDir(), "all")
	writeFiles(t, dir13, fx.files)
	if len(load13(dir13)) != 13 {
		t.Fatal("load13")
	}
	writeFiles(t, dir13, files{"receipt.json": []byte("{}")})
	reject(t, "dir-extra-receipt", "file count", func() { load13(dir13) })
	dirRetReceipt := filepath.Join(t.TempDir(), "ret2")
	writeFiles(t, dirRetReceipt, fx.return5)
	writeFiles(t, dirRetReceipt, files{"receipt.json": []byte("{}")})
	reject(t, "dir-return-receipt", "file count", func() { loadReturn13(dirRetReceipt) })
	dirLink := filepath.Join(t.TempDir(), "link")
	writeFiles(t, dirLink, fx.return5)
	done(os.Remove(filepath.Join(dirLink, "recovery-auth.json")))
	done(os.Symlink(filepath.Join(dirRet, "recovery-auth.json"), filepath.Join(dirLink, "recovery-auth.json")))
	reject(t, "dir-symlink", "regular files only", func() { loadReturn13(dirLink) })
}

func TestInternalReceiptAndTamper(t *testing.T) {
	fx := toolFixture(t)
	raw1 := receiptBytes(fx.files, fx.tag, fx.commit)
	raw2 := receiptBytes(fx.files, fx.tag, fx.commit)
	if !bytes.Equal(raw1, raw2) || !verifyInternalReceipt(raw1, fx.files, fx.tag, fx.commit) {
		t.Fatal("receipt not deterministic/verifiable")
	}
	if strings.Contains(string(raw1), "receipt.json") || strings.Contains(string(raw1), `"receipt"`) {
		t.Fatalf("receipt must not hash/include itself: %s", raw1)
	}
	// Tampering any receipt byte or any release file fails equality/hash.
	tampered := append(bytes.Clone(raw1), ' ')
	if verifyInternalReceipt(tampered, fx.files, fx.tag, fx.commit) || hash(tampered) == hash(raw1) {
		t.Fatal("tampered receipt accepted")
	}
	mut := files{}
	for k, v := range fx.files {
		mut[k] = bytes.Clone(v)
	}
	mut["mt6000-first-install"][0] ^= 1
	if verifyInternalReceipt(raw1, mut, fx.tag, fx.commit) {
		t.Fatal("receipt accepted with changed release file")
	}

	dir13 := filepath.Join(t.TempDir(), "all")
	writeFiles(t, dir13, fx.files)
	outDir := t.TempDir()
	out := filepath.Join(outDir, "receipt.json")
	generateInternalReceipt(dir13, fx.tag, fx.commit, out)
	b := file(out, 1<<20)
	if !bytes.Equal(b, raw1) {
		t.Fatal("generated receipt mismatch")
	}
	// Receipt must stay outside the release set and never collide with an asset name.
	reject(t, "receipt-inside-dir", "receipt must be outside release set", func() {
		generateInternalReceipt(dir13, fx.tag, fx.commit, filepath.Join(dir13, "receipt.json"))
	})
	reject(t, "receipt-asset-name", "receipt name conflicts with release asset", func() {
		generateInternalReceipt(dir13, fx.tag, fx.commit, filepath.Join(outDir, "recovery-auth.json"))
	})
	// Mixed into upload set: dir with receipt is rejected by exact 13 load.
	writeFiles(t, dir13, files{"receipt.json": raw1})
	reject(t, "receipt-mixed-load", "file count", func() { load13(dir13) })
}

func TestPrepareRecoveryAuthAndFirstInstallManifest(t *testing.T) {
	fx := toolFixture(t)
	dir8 := filepath.Join(t.TempDir(), "u8")
	writeFiles(t, dir8, fx.build8)
	rPubPath := filepath.Join(t.TempDir(), "rpub")
	write(rPubPath, fx.recPub)
	pPubPath := filepath.Join(t.TempDir(), "ppub")
	write(pPubPath, fx.prodPub)
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")
	write(receiptPath, fx.receipt)
	retDir := filepath.Join(t.TempDir(), "ret")
	prepareRecoveryAuth(dir8, fx.tag, fx.commit, rPubPath, retDir, noopValidate)
	gotA := file(filepath.Join(retDir, "recovery-auth.json"), 64<<10)
	if !bytes.Equal(gotA, fx.rawA) {
		t.Fatal("prepare-recovery-auth produced non-canonical A")
	}
	// Non-empty return dir fails.
	reject(t, "auth-nonempty", "return dir not empty", func() {
		prepareRecoveryAuth(dir8, fx.tag, fx.commit, rPubPath, retDir, noopValidate)
	})
	// Wrong R public key length/type.
	badPub := filepath.Join(t.TempDir(), "badpub")
	write(badPub, []byte("short"))
	reject(t, "auth-bad-pub", "recovery public key", func() {
		prepareRecoveryAuth(dir8, fx.tag, fx.commit, badPub, filepath.Join(t.TempDir(), "x"), noopValidate)
	})
	// Arm64 panel bytes inconsistent with signed manifest asset metadata.
	badDir := filepath.Join(t.TempDir(), "bad8")
	bad := files{}
	for k, v := range fx.build8 {
		bad[k] = bytes.Clone(v)
	}
	bad["daepulse-linux-arm64"][0] ^= 1
	writeFiles(t, badDir, bad)
	reject(t, "auth-panel-mismatch", "panel asset", func() {
		prepareRecoveryAuth(badDir, fx.tag, fx.commit, rPubPath, filepath.Join(t.TempDir(), "x2"), noopValidate)
	})

	// Prepare F from A and the deterministic receipt.json.
	prepareFirstInstallManifest(dir8, fx.tag, fx.commit, retDir, pPubPath, receiptPath, noopValidate)
	gotF := file(filepath.Join(retDir, "first-install-manifest.json"), 64<<10)
	if !bytes.Equal(gotF, fx.rawF) {
		t.Fatal("prepare-first-install-manifest produced non-canonical F")
	}
	badReceipt := filepath.Join(t.TempDir(), "badreceipt.json")
	write(badReceipt, append(bytes.Clone(fx.receipt), ' '))
	badReceiptRet := t.TempDir()
	writeFiles(t, badReceiptRet, files{"recovery-auth.json": fx.rawA})
	emptyRet := t.TempDir()
	reject(t, "f-bad-receipt", "receipt mismatch", func() {
		prepareFirstInstallManifest(dir8, fx.tag, fx.commit, badReceiptRet, pPubPath, badReceipt, noopValidate)
	})
	// Expected failures on return dir contents.
	reject(t, "f-missing-a", "return dir missing file", func() {
		prepareFirstInstallManifest(dir8, fx.tag, fx.commit, emptyRet, pPubPath, receiptPath, noopValidate)
	})
	badRet := filepath.Join(t.TempDir(), "bret")
	writeFiles(t, badRet, files{"recovery-auth.json": fx.rawA})
	writeFiles(t, badRet, files{"receipt.json": []byte("{}")})
	reject(t, "f-receipt-unexpected", "return dir unexpected file", func() {
		prepareFirstInstallManifest(dir8, fx.tag, fx.commit, badRet, pPubPath, receiptPath, noopValidate)
	})
}

func TestSignRecoveryOfflineOnlySignsRawA(t *testing.T) {
	fx := toolFixture(t)
	dir8 := filepath.Join(t.TempDir(), "u8")
	writeFiles(t, dir8, fx.build8)
	makePUnsigned := func(aBytes, fBytes, mSig, fSig []byte) string {
		d := filepath.Join(t.TempDir(), "ret")
		writeFiles(t, d, files{
			"recovery-auth.json":              aBytes,
			"first-install-manifest.json":     fBytes,
			"release-manifest.json.sig":       mSig,
			"first-install-manifest.json.sig": fSig,
		})
		return d
	}
	rPubPath := filepath.Join(t.TempDir(), "rpub")
	write(rPubPath, fx.recPub)
	pPubPath := filepath.Join(t.TempDir(), "ppub")
	write(pPubPath, fx.prodPub)
	seedPath := filepath.Join(t.TempDir(), "seed")
	seed := fx.recPriv.Seed()
	defer clear(seed)
	write(seedPath, seed)

	retDir := makePUnsigned(fx.rawA, fx.rawF, fx.sigM, fx.sigF)
	signRecoveryOffline(dir8, retDir, fx.tag, fx.commit, seedPath, rPubPath, pPubPath)
	gotA := file(filepath.Join(retDir, "recovery-auth.json"), 64<<10)
	if !bytes.Equal(gotA, fx.rawA) {
		t.Fatal("R side rewrote raw A bytes")
	}
	if len(loadReturn13(retDir)) != 5 {
		t.Fatal("R side did not produce exact 5-file return dir")
	}
	gotSig := file(filepath.Join(retDir, "recovery-auth.json.sig"), 64)
	wantSig, err := upgrade.SignRecoveryRaw(fx.recPriv, fx.rawA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSig, wantSig) {
		t.Fatal("R signature mismatch")
	}
	// Already-signed dir rejected (zero overwrite).
	reject(t, "r-dup-sig", "return dir unexpected file", func() {
		signRecoveryOffline(dir8, retDir, fx.tag, fx.commit, seedPath, rPubPath, pPubPath)
	})
	// P(M) invalid -> rejected before seed/signature.
	badM := makePUnsigned(fx.rawA, fx.rawF, append([]byte{^fx.sigM[0]}, fx.sigM[1:]...), fx.sigF)
	reject(t, "r-bad-pm", "invalid release signature", func() {
		signRecoveryOffline(dir8, badM, fx.tag, fx.commit, seedPath, rPubPath, pPubPath)
	})
	if _, err := os.Lstat(filepath.Join(badM, "recovery-auth.json.sig")); !os.IsNotExist(err) {
		t.Fatal("R wrote signature despite bad P(M)")
	}
	// P(F) invalid -> rejected before seed/signature.
	badF := makePUnsigned(fx.rawA, fx.rawF, fx.sigM, append([]byte{^fx.sigF[0]}, fx.sigF[1:]...))
	reject(t, "r-bad-pf", "invalid first-install signature", func() {
		signRecoveryOffline(dir8, badF, fx.tag, fx.commit, seedPath, rPubPath, pPubPath)
	})
	// F.recovery_auth_sha256 != SHA-256(raw A) -> rejected.
	changedA := append(bytes.Clone(fx.rawA), ' ')
	badA := makePUnsigned(changedA, fx.rawF, fx.sigM, fx.sigF)
	reject(t, "r-auth-hash", "recovery auth hash mismatch", func() {
		signRecoveryOffline(dir8, badA, fx.tag, fx.commit, seedPath, rPubPath, pPubPath)
	})
	// P == R strictly rejected.
	overlap := makePUnsigned(fx.rawA, fx.rawF, fx.sigM, fx.sigF)
	reject(t, "r-overlap", "production signing and recovery anchors must be disjoint (P != R)", func() {
		signRecoveryOffline(dir8, overlap, fx.tag, fx.commit, seedPath, rPubPath, rPubPath)
	})
	// Wrong R public key rejected before signing.
	wrongPubPath := filepath.Join(t.TempDir(), "wrongpub")
	_, wrongPriv, _ := ed25519.GenerateKey(nil)
	defer clear(wrongPriv)
	write(wrongPubPath, wrongPriv.Public().(ed25519.PublicKey))
	unsig := makePUnsigned(fx.rawA, fx.rawF, fx.sigM, fx.sigF)
	reject(t, "r-wrong-pub", "independent key", func() {
		signRecoveryOffline(dir8, unsig, fx.tag, fx.commit, seedPath, wrongPubPath, pPubPath)
	})
	// Bad seed permissions.
	_ = os.Chmod(seedPath, 0644)
	reject(t, "r-seed-perm", "seed must be 0600 and 32 bytes", func() {
		signRecoveryOffline(dir8, unsig, fx.tag, fx.commit, seedPath, rPubPath, pPubPath)
	})
	_ = os.Chmod(seedPath, 0600)
}

type gh13State struct {
	mode        string
	fx          *toolFixture13
	tag         string
	commit      string
	rawZip      []byte
	draft       release
	patches     int
	posts       []string
	reads       int
	downloads   []string
	last        string
	failUpload  string
	raceOnRead  int
	raceMutate  func(*release)
	downloadFn  func(name string, b []byte) []byte
	tamperAsset func(*release)
}

func (s *gh13State) dispatch(max int64, args ...string) []byte {
	path := args[1]
	prev := s.last
	s.last = path
	encode := func(v any) []byte { return must(json.Marshal(v)) }
	if slices.Contains(args, "PATCH") {
		s.patches++
		check(s.patches == 1 && path == fmt.Sprintf("%s/releases/%d", api, s.draft.ID) && (prev == path || prev == "--paginate") && slices.Contains(args, "draft=false"), "PATCH order")
		check(s.mode != "ok" || len(s.downloads) == len(names13), "PATCH before all downloads")
		check(s.mode != "ok" || len(s.draft.Assets) == len(names13), "PATCH before 13 assets")
		s.draft.Draft = false
		return nil
	}
	if path == "--paginate" {
		switch args[len(args)-1] {
		case api + "/releases?per_page=100":
			if s.draft.ID == 0 {
				return []byte("[[]]")
			}
			return encode([][]release{{s.draft}})
		case fmt.Sprintf("%s/releases/42/assets?per_page=100", api):
			return encode([][]assetInfo{s.draft.Assets})
		}
	}
	switch {
	case path == api+"/actions/artifacts/22":
		return encode(map[string]any{"id": 22, "name": "release-11-1", "digest": "sha256:" + hash(s.rawZip), "workflow_run": map[string]any{"id": 11, "head_sha": s.commit}})
	case path == api+"/actions/runs/11":
		r := map[string]any{
			"id":          11,
			"name":        "Offline release",
			"path":        ".github/workflows/release.yml",
			"event":       "push",
			"status":      "completed",
			"conclusion":  "success",
			"head_branch": s.tag,
			"head_sha":    s.commit,
			"run_attempt": 1,
			"repository":  map[string]string{"full_name": repo},
		}
		switch s.mode {
		case "run-event":
			r["event"] = "workflow_dispatch"
		case "run-branch":
			r["head_branch"] = "main"
		case "run-sha":
			r["head_sha"] = strings.Repeat("b", 40)
		case "run-status":
			r["status"] = "in_progress"
		case "run-conclusion":
			r["conclusion"] = "failure"
		case "run-attempt":
			r["run_attempt"] = 2
		case "run-path":
			r["path"] = ".github/workflows/other.yml"
		case "run-name":
			r["name"] = "Other workflow"
		case "run-repo":
			r["repository"] = map[string]string{"full_name": "fork/daepulse"}
		}
		return encode(r)
	case path == api+"/actions/artifacts/22/zip":
		return s.rawZip
	case path == api+"/releases":
		check(s.draft.ID == 0 && slices.Contains(args, "draft=true") && slices.Contains(args, "tag_name="+s.tag) && slices.Contains(args, "target_commitish="+s.commit), "create")
		s.draft = release{ID: 42, Tag: s.tag, Target: s.commit, Draft: true}
		return encode(s.draft)
	case strings.HasPrefix(path, "https://uploads.github.com/"+api+"/releases/42/assets?name="):
		_, k, _ := strings.Cut(path, "?name=")
		s.posts = append(s.posts, k)
		if s.failUpload == k {
			panic("upload failed " + k)
		}
		b := file(args[3], limit)
		if want, ok := s.fx.files[k]; ok && !bytes.Equal(b, want) {
			toolCheck := func() { check(false, "upload bytes mismatch") }
			toolCheck()
		}
		x := assetInfo{ID: int64(len(s.draft.Assets) + 1), Name: k, Digest: "sha256:" + hash(b), State: "uploaded", Size: int64(len(b))}
		s.draft.Assets = append(s.draft.Assets, x)
		return encode(x)
	case path == api+"/git/ref/tags/"+s.tag:
		sha := s.commit
		if s.mode == "tag-drift" {
			sha = strings.Repeat("b", 40)
		}
		return encode(map[string]any{"ref": "refs/tags/" + s.tag, "object": map[string]string{"type": "commit", "sha": sha}})
	case path == api+"/compare/"+s.commit+"...main?per_page=1":
		return []byte(`{"status":"identical"}`)
	case path == api+"/releases/42":
		s.reads++
		if s.tamperAsset != nil {
			s.tamperAsset(&s.draft)
		}
		if s.mode == "race-on-read" && s.reads == 2 && s.raceMutate != nil {
			s.raceMutate(&s.draft)
		}
		if s.mode == "published" {
			s.draft.Draft = false
		}
		return encode(s.draft)
	case strings.HasPrefix(path, api+"/releases/assets/"):
		for _, x := range s.draft.Assets {
			if path == fmt.Sprintf("%s/releases/assets/%d", api, x.ID) {
				b := bytes.Clone(s.fx.files[x.Name])
				if s.downloadFn != nil {
					b = s.downloadFn(x.Name, b)
				}
				s.downloads = append(s.downloads, x.Name)
				return b
			}
		}
	}
	panic("unexpected gh " + path)
}

func withGH13(t *testing.T, s *gh13State) {
	t.Helper()
	old := gh
	gh = s.dispatch
	t.Cleanup(func() { gh = old })
}

func TestPrepare13AndUploadReturn13Orchestration(t *testing.T) {
	fx := toolFixture(t)
	dir8 := filepath.Join(t.TempDir(), "u8")
	writeFiles(t, dir8, fx.build8)
	rawZip := bundle(fx.build8, buildNames13, false)
	for k, v := range map[string]string{
		"BUILD_RUN_ID": "11", "BUILD_RUN_ATTEMPT": "1", "ARTIFACT_ID": "22",
		"BUNDLE_SHA256": hash(rawZip), "DRAFT_ID": "42",
	} {
		t.Setenv(k, v)
	}
	s := &gh13State{mode: "ok", fx: fx, tag: fx.tag, commit: fx.commit, rawZip: rawZip}
	withGH13(t, s)
	out := filepath.Join(t.TempDir(), "unsigned")
	receiptOut := filepath.Join(t.TempDir(), "receipt.json")
	token := prepare13(out, receiptOut, fx.tag, fx.commit, noopValidate)
	if s.patches != 0 || !slices.Equal(s.posts, buildNames13) {
		t.Fatalf("prepare13 posts=%v patches=%d", s.posts, s.patches)
	}
	if len(loadBuild13(out)) != 8 {
		t.Fatal("prepare13 output dir must hold exact 8 files")
	}
	if len(s.downloads) != 8 {
		t.Fatalf("prepare13 asset_id pullbacks = %d, want 8", len(s.downloads))
	}
	if gotReceipt := file(receiptOut, 1<<20); !bytes.Equal(gotReceipt, fx.receipt) {
		t.Fatal("prepare13 receipt.json mismatch")
	}
	s.downloads = nil
	m8 := inventoryBuild13(s.draft)
	wantToken := prepareReceipt(fx.tag, fx.commit, 42, hash(fx.rawM), inventoryHash(m8))
	if token != wantToken {
		t.Fatal("prepare13 token mismatch")
	}

	// Source build run record must be exact: workflow identity, tag push
	// event/head_branch/head_sha, completed success and run_attempt == 1.
	for mode, want := range map[string]string{
		"run-event":      "build run tag push",
		"run-branch":     "build run tag push",
		"run-sha":        "build run tag push",
		"run-status":     "build run completion/attempt",
		"run-conclusion": "build run completion/attempt",
		"run-attempt":    "build run completion/attempt",
		"run-path":       "build workflow identity",
		"run-name":       "build workflow identity",
		"run-repo":       "build workflow identity",
	} {
		t.Run("prepare-"+mode, func(t *testing.T) {
			bad := &gh13State{mode: mode, fx: fx, tag: fx.tag, commit: fx.commit, rawZip: rawZip}
			withGH13(t, bad)
			outDir := filepath.Join(t.TempDir(), "out")
			receiptFile := filepath.Join(t.TempDir(), "receipt.json")
			expectPanic(t, want, func() { prepare13(outDir, receiptFile, fx.tag, fx.commit, noopValidate) })
			if len(bad.posts) != 0 || bad.patches != 0 || bad.draft.ID != 0 {
				t.Fatalf("prepare13 wrote on bad build run: posts=%v patches=%d draft=%d", bad.posts, bad.patches, bad.draft.ID)
			}
			if _, err := os.Stat(outDir); !os.IsNotExist(err) {
				t.Fatal("prepare13 created output dir on bad build run")
			}
			if _, err := os.Stat(receiptFile); !os.IsNotExist(err) {
				t.Fatal("prepare13 wrote receipt on bad build run")
			}
		})
	}

	// Upload the exact 5 return files once into the same draft.
	s.posts = nil
	t.Setenv("PREPARE_RECEIPT", token)
	retDir := filepath.Join(t.TempDir(), "return")
	writeFiles(t, retDir, fx.return5)
	retToken := uploadReturn13(dir8, retDir, fx.tag, fx.commit, noopValidate, verify13Fixture(fx))
	if s.patches != 0 || !slices.Equal(s.posts, returnNames13) {
		t.Fatalf("uploadReturn13 posts=%v patches=%d", s.posts, s.patches)
	}
	if len(s.draft.Assets) != 13 {
		t.Fatalf("draft assets after return upload = %d", len(s.draft.Assets))
	}
	allInv := inventory13(s.draft)
	wantRetToken := returnReceipt(fx.tag, fx.commit, 42, inventoryHash(map[string]assetInfo{
		"release-manifest.json.sig":       allInv["release-manifest.json.sig"],
		"first-install-manifest.json":     allInv["first-install-manifest.json"],
		"first-install-manifest.json.sig": allInv["first-install-manifest.json.sig"],
		"recovery-auth.json":              allInv["recovery-auth.json"],
		"recovery-auth.json.sig":          allInv["recovery-auth.json.sig"],
	}))
	if retToken != wantRetToken {
		t.Fatal("uploadReturn13 token mismatch")
	}

	// Zero-overwrite: return dir already containing receipt.json is rejected.
	mixedRet := filepath.Join(t.TempDir(), "mixed")
	writeFiles(t, mixedRet, fx.return5)
	writeFiles(t, mixedRet, files{"receipt.json": []byte("{}")})
	reject(t, "return-mixed-receipt", "file count", func() {
		uploadReturn13(dir8, mixedRet, fx.tag, fx.commit, noopValidate, verify13Fixture(fx))
	})
	// Partial draft (12/13 assets) fails before any upload/PATCH.
	partialState := &gh13State{mode: "ok", fx: fx, tag: fx.tag, commit: fx.commit, rawZip: rawZip}
	withGH13(t, partialState)
	partialState.draft = s.draft
	partialState.draft.Assets = slices.Clone(s.draft.Assets[:7])
	beforePosts := len(partialState.posts)
	expectPanic(t, "asset count", func() {
		t.Setenv("PREPARE_RECEIPT", token)
		uploadReturn13(dir8, retDir, fx.tag, fx.commit, noopValidate, verify13Fixture(fx))
	})
	if partialState.patches != 0 || len(partialState.posts) != beforePosts {
		t.Fatal("partial upload mutated draft")
	}
	// Wrong prepare receipt fails before any POST/PATCH.
	badState := &gh13State{mode: "ok", fx: fx, tag: fx.tag, commit: fx.commit, rawZip: rawZip}
	withGH13(t, badState)
	badState.draft = release{ID: 42, Tag: fx.tag, Target: fx.commit, Draft: true}
	badState.draft.Assets = slices.Clone(s.draft.Assets[:8])
	beforePosts = len(badState.posts)
	expectPanic(t, "prepare receipt", func() {
		t.Setenv("PREPARE_RECEIPT", strings.Repeat("0", 64))
		uploadReturn13(dir8, retDir, fx.tag, fx.commit, noopValidate, verify13Fixture(fx))
	})
	if badState.patches != 0 || len(badState.posts) != beforePosts {
		t.Fatal("wrong prepare receipt mutated draft")
	}
}

func TestFinalize13PositiveAndNegatives(t *testing.T) {
	fx := toolFixture(t)
	rawZip := bundle(fx.build8, buildNames13, false)
	unsignedDir := filepath.Join(t.TempDir(), "u8")
	writeFiles(t, unsignedDir, fx.build8)
	s0 := &gh13State{mode: "ok", fx: fx, tag: fx.tag, commit: fx.commit, rawZip: rawZip}
	withGH13(t, s0)
	for k, v := range map[string]string{
		"BUILD_RUN_ID": "11", "BUILD_RUN_ATTEMPT": "1", "ARTIFACT_ID": "22",
		"BUNDLE_SHA256": hash(rawZip), "DRAFT_ID": "42",
	} {
		t.Setenv(k, v)
	}
	prepareReceiptOut := filepath.Join(t.TempDir(), "receipt.json")
	prepareToken := prepare13(filepath.Join(t.TempDir(), "unsigned"), prepareReceiptOut, fx.tag, fx.commit, noopValidate)
	s0.downloads = nil
	retDir := filepath.Join(t.TempDir(), "return")
	writeFiles(t, retDir, fx.return5)
	t.Setenv("PREPARE_RECEIPT", prepareToken)
	returnToken := uploadReturn13(unsignedDir, retDir, fx.tag, fx.commit, noopValidate, verify13Fixture(fx))
	if len(s0.draft.Assets) != 13 {
		t.Fatal("draft not 13")
	}
	allInv := inventory13(s0.draft)
	inv13 := inventoryHash(allInv)
	retInv := map[string]assetInfo{}
	for _, k := range returnNames13 {
		retInv[k] = allInv[k]
	}
	if returnToken != returnReceipt(fx.tag, fx.commit, 42, inventoryHash(retInv)) {
		t.Fatal("return token mismatch")
	}
	receiptRaw := file(prepareReceiptOut, 1<<20)
	if !bytes.Equal(receiptRaw, fx.receipt) || !bytes.Equal(receiptRaw, receiptBytes(fx.files, fx.tag, fx.commit)) {
		t.Fatal("prepare receipt mismatch")
	}
	receiptSHA := hash(receiptRaw)

	baseVerify := verify13Fixture(fx)
	baseEnv := map[string]string{
		"DRAFT_ID": "42", "EXPECTED_MANIFEST": hash(fx.rawM), "EXPECTED_INVENTORY": inv13,
		"PREPARE_RECEIPT": prepareToken, "RETURN_RECEIPT": returnToken, "RECEIPT_SHA256": receiptSHA,
	}
	for k, v := range baseEnv {
		t.Setenv(k, v)
	}
	runFinalize := func(t *testing.T, mode, want string, mutate func(*gh13State), verifyFn func(files, string, string)) {
		t.Helper()
		st := &gh13State{mode: mode, fx: fx, tag: fx.tag, commit: fx.commit, rawZip: rawZip}
		st.draft = release{ID: 42, Tag: fx.tag, Target: fx.commit, Draft: true, Assets: slices.Clone(s0.draft.Assets)}
		if mutate != nil {
			mutate(st)
		}
		withGH13(t, st)
		if verifyFn == nil {
			verifyFn = baseVerify
		}
		wantPatches := 0
		if want == "" {
			wantPatches = 1
		}
		var got any
		func() {
			defer func() { got = recover() }()
			finalize13(fx.tag, fx.commit, verifyFn)
		}()
		if st.patches != wantPatches || (want == "" && got != nil) || (want != "" && (got == nil || fmt.Sprint(got) != want)) {
			t.Fatalf("finalize13 mode=%s want=%q PATCH=%d got=%v PATCH=%d", mode, want, wantPatches, got, st.patches)
		}
		t.Logf("finalize13 mode=%s want=%q PATCH=%d", mode, want, st.patches)
	}

	t.Run("ok", func(t *testing.T) { runFinalize(t, "ok", "", nil, nil) })
	t.Run("partial-draft", func(t *testing.T) {
		runFinalize(t, "partial", "asset count", func(s *gh13State) { s.draft.Assets = s.draft.Assets[:8] }, nil)
	})
	t.Run("partial-missing-one", func(t *testing.T) {
		runFinalize(t, "partial12", "asset count", func(s *gh13State) { s.draft.Assets = s.draft.Assets[:12] }, nil)
	})
	t.Run("extra-receipt-mixed", func(t *testing.T) {
		runFinalize(t, "extra-receipt", "asset metadata", func(s *gh13State) {
			s.draft.Assets = append(s.draft.Assets, assetInfo{ID: 99, Name: "receipt.json", Digest: "sha256:" + hash(receiptRaw), State: "uploaded", Size: int64(len(receiptRaw))})
		}, nil)
	})
	t.Run("download-digest", func(t *testing.T) {
		runFinalize(t, "download-digest", "download digest", func(s *gh13State) {
			s.downloadFn = func(name string, b []byte) []byte {
				if name == "first-install-manifest.json" {
					b[0] ^= 1
				}
				return b
			}
		}, nil)
	})
	t.Run("receipt-tampered", func(t *testing.T) {
		t.Setenv("RECEIPT_SHA256", hash(append(bytes.Clone(receiptRaw), ' ')))
		runFinalize(t, "receipt-tampered", "internal receipt", nil, nil)
	})
	t.Run("prepare-receipt", func(t *testing.T) {
		t.Setenv("PREPARE_RECEIPT", strings.Repeat("a", 64))
		runFinalize(t, "prepare-receipt", "prepare receipt", nil, nil)
	})
	t.Run("return-receipt", func(t *testing.T) {
		t.Setenv("RETURN_RECEIPT", strings.Repeat("a", 64))
		runFinalize(t, "return-receipt", "return receipt", nil, nil)
	})
	t.Run("inventory", func(t *testing.T) {
		t.Setenv("EXPECTED_INVENTORY", strings.Repeat("a", 64))
		runFinalize(t, "inventory", "cold asset identity", nil, nil)
	})
	t.Run("manifest-refill", func(t *testing.T) {
		t.Setenv("EXPECTED_MANIFEST", strings.Repeat("a", 64))
		runFinalize(t, "manifest-refill", "prepare receipt", nil, nil)
	})
	t.Run("asset-dup-id", func(t *testing.T) {
		runFinalize(t, "asset-dup-id", "asset pages duplicate", func(s *gh13State) {
			s.draft.Assets[3].ID = s.draft.Assets[0].ID
		}, nil)
	})
	t.Run("asset-dup-name", func(t *testing.T) {
		runFinalize(t, "asset-dup-name", "asset pages duplicate", func(s *gh13State) {
			s.draft.Assets = append(s.draft.Assets, assetInfo{ID: 98, Name: "mt6000-first-install", Digest: "sha256:" + hash(nil), State: "uploaded", Size: 1})
		}, nil)
	})
	t.Run("asset-wrong-size", func(t *testing.T) {
		runFinalize(t, "asset-wrong-size", "cold asset identity", func(s *gh13State) {
			for i := range s.draft.Assets {
				if s.draft.Assets[i].Name == "mt6000-first-install" {
					s.draft.Assets[i].Size++
				}
			}
		}, nil)
	})
	t.Run("asset-wrong-digest", func(t *testing.T) {
		runFinalize(t, "asset-wrong-digest", "cold asset identity", func(s *gh13State) {
			for i := range s.draft.Assets {
				if s.draft.Assets[i].Name == "recovery-auth.json" {
					s.draft.Assets[i].Digest = "sha256:" + strings.Repeat("0", 64)
				}
			}
		}, nil)
	})
	t.Run("tag-drift", func(t *testing.T) {
		runFinalize(t, "tag-drift", "tag drift or not main ancestor", nil, nil)
	})
	t.Run("published", func(t *testing.T) {
		runFinalize(t, "published", "release conflict", nil, nil)
	})
	t.Run("draft-changed", func(t *testing.T) {
		runFinalize(t, "race-on-read", "draft changed", func(s *gh13State) {
			s.raceMutate = func(r *release) { r.Assets[0].Digest = "sha256:" + strings.Repeat("0", 64) }
		}, nil)
	})
	t.Run("verify-fail", func(t *testing.T) {
		invoked := false
		runFinalize(t, "verify-fail", "verify failed", nil, func(files, string, string) {
			invoked = true
			panic("verify failed")
		})
		if !invoked {
			t.Fatal("verify fault injection was not triggered")
		}
	})
	for _, tc := range []struct {
		name string
		file string
		want string
	}{
		{"verify-fail-pm", "release-manifest.json.sig", "invalid release signature"},
		{"verify-fail-pf", "first-install-manifest.json.sig", "invalid first-install signature"},
		{"verify-fail-ra", "recovery-auth.json.sig", "invalid recovery authorization signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, want := tc.file, tc.want
			invoked := false
			runFinalize(t, tc.name, want, nil, func(f files, tag, commit string) {
				invoked = true
				mut := files{}
				for k, v := range f {
					mut[k] = bytes.Clone(v)
				}
				mut[name][0] ^= 1
				_, err := upgrade.VerifyRelease13WithKeys([]ed25519.PublicKey{fx.prodPub}, []ed25519.PublicKey{fx.recPub}, mut, tag, commit)
				done(err)
			})
			if !invoked {
				t.Fatalf("%s verify fault injection was not triggered", tc.name)
			}
		})
	}
}

func TestOfflineRelease13(t *testing.T) {
	envDir := os.Getenv("DAEPULSE_TEST_BINARIES")
	if envDir == "" {
		t.Skip("set DAEPULSE_TEST_BINARIES for the real 8+5=13 exercise")
	}
	t.Chdir("../..")
	commit := strings.TrimSpace(git("rev-parse", "HEAD"))
	var pkg struct{ Version string }
	done(json.Unmarshal(file("frontend/package.json", 1<<20), &pkg))
	tag := "v" + pkg.Version
	prodPub, prodPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recPub, recPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(prodPriv)
	defer clear(recPriv)

	out8 := filepath.Join(t.TempDir(), "out8")
	panel := files{}
	for _, n := range names[:2] {
		panel[n] = file(filepath.Join(envDir, n), limit)
	}
	writeFiles(t, out8, panel)
	generate(out8, tag, commit, hash(prodPub))
	writeFiles(t, out8, files{
		"daepulse-upgrader-linux-arm64":      file(filepath.Join(envDir, "daepulse-upgrader-linux-arm64"), limit),
		"daepulse-first-install-linux-arm64": file(filepath.Join(envDir, "daepulse-first-install-linux-arm64"), limit),
		"daepulse-upgrader.init":             file("packaging/openwrt/daepulse-upgrader.init", 1<<20),
		"mt6000-first-install":               file("ops/mt6000-first-install", 1<<20),
	})
	build := loadBuild13(out8)
	if len(build) != 8 {
		t.Fatalf("expected 8 build files, got %d", len(build))
	}
	validateBuild13(build, tag, commit)

	keyDir := t.TempDir()
	rPubPath := filepath.Join(keyDir, "rpub")
	pPubPath := filepath.Join(keyDir, "ppub")
	write(rPubPath, recPub)
	write(pPubPath, prodPub)
	pSeedPath := filepath.Join(keyDir, "pseed")
	rSeedPath := filepath.Join(keyDir, "rseed")
	pSeed := prodPriv.Seed()
	rSeed := recPriv.Seed()
	defer clear(pSeed)
	defer clear(rSeed)
	write(pSeedPath, pSeed)
	write(rSeedPath, rSeed)

	receiptPath := filepath.Join(t.TempDir(), "receipt.json")
	rawReceipt, err := upgrade.BuildReleaseReceipt(build, tag, commit)
	if err != nil {
		t.Fatal(err)
	}
	write(receiptPath, rawReceipt)
	retDir := filepath.Join(t.TempDir(), "return")
	prepareRecoveryAuth(out8, tag, commit, rPubPath, retDir, validateBuild13)
	prepareFirstInstallManifest(out8, tag, commit, retDir, pPubPath, receiptPath, validateBuild13)
	// P signs M and F first; R verifies P(M), P(F) and F.recovery_auth_sha256
	// before using the R seed to sign raw A.
	signPOffline(out8, tag, commit, pSeedPath, pPubPath, retDir, rPubPath, validateBuild13)
	if len(filepathWalkNames(t, retDir)) != 4 {
		t.Fatal("P-side output must have exactly A, F, M.sig, F.sig")
	}
	signRecoveryOffline(out8, retDir, tag, commit, rSeedPath, rPubPath, pPubPath)
	ret := loadReturn13(retDir)
	if len(ret) != 5 {
		t.Fatalf("expected 5 return files, got %d", len(ret))
	}
	f13 := files{}
	for k, v := range build {
		f13[k] = v
	}
	for k, v := range ret {
		f13[k] = v
	}
	if _, err := upgrade.VerifyRelease13WithKeys([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{recPub}, f13, tag, commit); err != nil {
		t.Fatalf("explicit-key 13 verification failed: %v", err)
	}
	validateMaterial13(f13, tag, commit)
	expectPanic(t, "invalid release signature", func() { verifyRelease13Production(f13, tag, commit) })
	// Device material verifier data path accepts exact 13 + receipt and rejects
	// missing/tampered receipt (explicit-key verify closure for test keys).
	if err := verifyDeviceMaterialData(f13, rawReceipt, verify13Fixture(&toolFixture13{
		prodPub: prodPub, recPub: recPub,
	})); err != nil {
		t.Fatalf("device material data check failed: %v", err)
	}
	if err := verifyDeviceMaterialData(f13, append(bytes.Clone(rawReceipt), ' '), verify13Fixture(&toolFixture13{prodPub: prodPub, recPub: recPub})); err == nil {
		t.Fatal("device material accepted tampered receipt")
	}

	t.Run("offline-device-no-git", func(t *testing.T) {
		oldVerifier := deviceMaterialVerifier
		deviceMaterialVerifier = func(f files, tag, commit string) {
			verifyRelease13WithKeysOffline([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{recPub}, f, tag, commit)
		}
		defer func() { deviceMaterialVerifier = oldVerifier }()
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(outside, "cwd"), 0700); err != nil {
			t.Fatal(err)
		}
		t.Chdir(filepath.Join(outside, "cwd"))
		emptyPath := filepath.Join(outside, "empty-path")
		if err := os.MkdirAll(emptyPath, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", emptyPath)

		setupMaterial := func(t *testing.T, content files) string {
			t.Helper()
			dir := filepath.Join(t.TempDir(), "material")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			writeFiles(t, dir, content)
			write(filepath.Join(dir, upgrade.FirstInstallReceiptName), rawReceipt)
			return dir
		}
		runOffline := func(t *testing.T, dir string) {
			t.Helper()
			dispatch([]string{"verify-device-material-13", dir})
			entries, err := os.ReadDir(dir)
			done(err)
			check(len(entries) == len(names13)+1, "offline verifier mutated material")
			gotReceipt := file(filepath.Join(dir, upgrade.FirstInstallReceiptName), 64<<10)
			check(bytes.Equal(gotReceipt, rawReceipt), "offline verifier mutated receipt")
		}
		rejectOffline := func(t *testing.T, want, dir string) {
			t.Helper()
			var got any
			func() {
				defer func() { got = recover() }()
				dispatch([]string{"verify-device-material-13", dir})
			}()
			if got == nil || fmt.Sprint(got) != want {
				t.Fatalf("want %q got %v", want, got)
			}
		}
		resignF := func(t *testing.T, mutate func(*upgrade.FirstInstallManifest)) files {
			t.Helper()
			var doc upgrade.FirstInstallManifest
			done(json.Unmarshal(f13[upgrade.FirstInstallManifestName], &doc))
			mutate(&doc)
			raw, err := json.Marshal(doc)
			done(err)
			sig, err := upgrade.SignFirstInstallRaw(prodPriv, raw)
			done(err)
			m := files{}
			for k, v := range f13 {
				m[k] = bytes.Clone(v)
			}
			m[upgrade.FirstInstallManifestName] = raw
			m[upgrade.FirstInstallSignatureName] = sig
			return m
		}

		posDir := setupMaterial(t, f13)
		runOffline(t, posDir)

		badReceipt := setupMaterial(t, f13)
		done(os.WriteFile(filepath.Join(badReceipt, upgrade.FirstInstallReceiptName), append(bytes.Clone(rawReceipt), ' '), 0600))
		rejectOffline(t, "receipt mismatch", badReceipt)

		missingReceipt := setupMaterial(t, f13)
		done(os.Remove(filepath.Join(missingReceipt, upgrade.FirstInstallReceiptName)))
		rejectOffline(t, "material file count", missingReceipt)

		missingAsset := setupMaterial(t, f13)
		done(os.Remove(filepath.Join(missingAsset, upgrade.RecoveryAuthName)))
		rejectOffline(t, "material file count", missingAsset)

		extraFile := setupMaterial(t, f13)
		done(os.WriteFile(filepath.Join(extraFile, "extra.bin"), []byte("x"), 0600))
		rejectOffline(t, "material file count", extraFile)

		tamperedAsset := setupMaterial(t, f13)
		done(os.WriteFile(filepath.Join(tamperedAsset, "daepulse-upgrader.init"), append(bytes.Clone(f13["daepulse-upgrader.init"]), 'x'), 0600))
		rejectOffline(t, "invalid first-install manifest", tamperedAsset)

		tamperedPanel := setupMaterial(t, f13)
		panelTampered := bytes.Clone(f13["daepulse-linux-arm64"])
		panelTampered[len(panelTampered)-1] ^= 1
		done(os.WriteFile(filepath.Join(tamperedPanel, "daepulse-linux-arm64"), panelTampered, 0600))
		rejectOffline(t, "invalid first-install manifest", tamperedPanel)

		wrongPath := resignF(t, func(doc *upgrade.FirstInstallManifest) {
			for i := range doc.Files {
				if doc.Files[i].Name == "daepulse-linux-arm64" {
					doc.Files[i].TargetPath = "/usr/bin/daepulse-wrong"
				}
			}
		})
		rejectOffline(t, "invalid first-install manifest", setupMaterial(t, wrongPath))

		wrongMode := resignF(t, func(doc *upgrade.FirstInstallManifest) {
			for i := range doc.Files {
				if doc.Files[i].Name == "daepulse-linux-arm64" {
					doc.Files[i].Mode = "0777"
				}
			}
		})
		rejectOffline(t, "invalid first-install manifest", setupMaterial(t, wrongMode))

		symlinkFile := setupMaterial(t, f13)
		realScript := filepath.Join(outside, "real-script")
		done(os.WriteFile(realScript, f13["mt6000-first-install"], 0600))
		done(os.Remove(filepath.Join(symlinkFile, "mt6000-first-install")))
		done(os.Symlink(realScript, filepath.Join(symlinkFile, "mt6000-first-install")))
		rejectOffline(t, "regular files only", symlinkFile)

		symlinkReceipt := setupMaterial(t, f13)
		done(os.Remove(filepath.Join(symlinkReceipt, upgrade.FirstInstallReceiptName)))
		done(os.Symlink(filepath.Join(posDir, upgrade.FirstInstallReceiptName), filepath.Join(symlinkReceipt, upgrade.FirstInstallReceiptName)))
		rejectOffline(t, "regular files only", symlinkReceipt)

		rootDir := setupMaterial(t, f13)
		rootLink := filepath.Join(t.TempDir(), "material-link")
		done(os.Symlink(rootDir, rootLink))
		rejectOffline(t, "material directory", rootLink)
	})

	// Helper ELF static/provenance rejection tests on real built helpers.
	for _, n := range []string{"daepulse-upgrader-linux-arm64", "daepulse-first-install-linux-arm64"} {
		real := f13[n]
		checkHelperELF(n, real, commit)
		// Reject wrong machine (AMD64) in ELF header.
		amd := bytes.Clone(real)
		amd[18], amd[19] = 0x3e, 0x00
		reject(t, "helper-machine-"+n, "helper ELF", func() { checkHelperELF(n, amd, commit) })
		// Reject PT_INTERP program header injection.
		withInterp := bytes.Clone(real)
		ef := must(elf.NewFile(bytes.NewReader(real)))
		phoff := int(binary.LittleEndian.Uint64(withInterp[0x20:0x28]))
		phentsize := int(binary.LittleEndian.Uint16(withInterp[0x36:0x38]))
		injected := false
		for i, p := range ef.Progs {
			if p.Type != elf.PT_LOAD {
				off := phoff + i*phentsize
				binary.LittleEndian.PutUint32(withInterp[off:off+4], uint32(elf.PT_INTERP))
				injected = true
				break
			}
		}
		ef.Close()
		check(injected, "no non-PT_LOAD program header to mutate")
		reject(t, "helper-interp-"+n, "helper ELF", func() { checkHelperELF(n, withInterp, commit) })
		// Reject vcs.modified != false. Go binaries may carry more than one
		// toolchain metadata copy; mutate every occurrence so buildinfo sees it.
		mod := bytes.Clone(real)
		needle := []byte("vcs.modified=false")
		mutated := 0
		for pos := 0; ; {
			idx := bytes.Index(mod[pos:], needle)
			if idx < 0 {
				break
			}
			at := pos + idx
			mod[at+len("vcs.modified=")] = 't'
			mutated++
			pos = at + len(needle)
		}
		check(mutated > 0, "vcs.modified marker missing")
		reject(t, "helper-modified-"+n, "helper provenance", func() { checkHelperELF(n, mod, commit) })
		// Reject wrong vcs.revision.
		reject(t, "helper-revision-"+n, "helper provenance", func() { checkHelperELF(n, real, strings.Repeat("f", 40)) })
	}

	dir13 := filepath.Join(t.TempDir(), "all13")
	writeFiles(t, dir13, f13)
	if len(load13(dir13)) != 13 {
		t.Fatal("load13 failed")
	}
	// Exact 13 verifier rejects legacy 5-file boundary; legacy verifier rejects 13.
	legacyDir := filepath.Join(t.TempDir(), "legacy5")
	legacy5 := files{}
	for _, n := range append(append([]string{}, names...), signature) {
		legacy5[n] = bytes.Clone(f13[n])
	}
	writeFiles(t, legacyDir, legacy5)
	reject(t, "verify13-legacy5-downgrade", "file count", func() { load13(legacyDir) })
	reject(t, "legacy-verify-13-files", "file count", func() { load(dir13, true) })

	receiptOut := filepath.Join(t.TempDir(), "receipt2.json")
	generateInternalReceipt(dir13, tag, commit, receiptOut)
	if fileReceipt := file(receiptOut, 1<<20); !bytes.Equal(fileReceipt, rawReceipt) || !verifyInternalReceipt(fileReceipt, f13, tag, commit) {
		t.Fatal("real 13 internal receipt mismatch")
	}

	rawZip := bundle(build, buildNames13, false)
	bundlePath := filepath.Join(t.TempDir(), "artifact.zip")
	if err := os.WriteFile(bundlePath, rawZip, 0600); err != nil {
		t.Fatal(err)
	}
	unpackDir := filepath.Join(t.TempDir(), "unpacked")
	verifyArtifactBundle13(unpackDir, tag, commit, bundlePath, hash(rawZip))
	if len(loadBuild13(unpackDir)) != 8 {
		t.Fatal("verify-artifact-bundle-13 failed to write exact 8 files")
	}
}

func filepathWalkNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestSignPOfflineNegativeBeforeSourceChecks(t *testing.T) {
	fx := toolFixture(t)
	u8 := filepath.Join(t.TempDir(), "u8")
	writeFiles(t, u8, fx.build8)
	pPubPath := filepath.Join(t.TempDir(), "ppub")
	write(pPubPath, fx.prodPub)
	rPubPath := filepath.Join(t.TempDir(), "rpub")
	write(rPubPath, fx.recPub)
	seedPath := filepath.Join(t.TempDir(), "seed")
	seed := fx.prodPriv.Seed()
	defer clear(seed)
	write(seedPath, seed)
	// Missing F in return dir fails before any source/git check.
	onlyA := filepath.Join(t.TempDir(), "onlyA")
	writeFiles(t, onlyA, files{"recovery-auth.json": fx.rawA})
	reject(t, "signp-missing-f", "return dir missing file", func() {
		signPOffline(u8, fx.tag, fx.commit, seedPath, pPubPath, onlyA, rPubPath, noopValidate)
	})
	// Bad A raw bytes fail A consistency before seed/source checks.
	badADir := filepath.Join(t.TempDir(), "badA")
	writeFiles(t, badADir, files{
		"recovery-auth.json":          bytes.Replace(fx.rawA, []byte(`"product":"daepulse"`), []byte(`"product":"other"`), 1),
		"first-install-manifest.json": fx.rawF,
	})
	reject(t, "signp-bad-a", "invalid recovery authorization credential", func() {
		signPOffline(u8, fx.tag, fx.commit, seedPath, pPubPath, badADir, rPubPath, noopValidate)
	})
	// P == R rejected before any source check.
	okDir := filepath.Join(t.TempDir(), "ret")
	writeFiles(t, okDir, files{
		"recovery-auth.json":          fx.rawA,
		"first-install-manifest.json": fx.rawF,
	})
	reject(t, "signp-overlap", "production signing and recovery anchors must be disjoint (P != R)", func() {
		signPOffline(u8, fx.tag, fx.commit, seedPath, rPubPath, okDir, rPubPath, noopValidate)
	})
	// Bad F bytes rejected before source check.
	badFDir := filepath.Join(t.TempDir(), "badF")
	writeFiles(t, badFDir, files{
		"recovery-auth.json":          fx.rawA,
		"first-install-manifest.json": fx.rawF[:len(fx.rawF)-1],
	})
	reject(t, "signp-bad-f", "invalid first-install manifest", func() {
		signPOffline(u8, fx.tag, fx.commit, seedPath, pPubPath, badFDir, rPubPath, noopValidate)
	})
}
