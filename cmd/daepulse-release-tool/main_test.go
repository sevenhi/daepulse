package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

func reject(t *testing.T, name, want string, fn func()) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		original := gh
		patches := 0
		gh = func(_ int64, args ...string) []byte {
			if slices.Contains(args, "PATCH") {
				patches++
			}
			panic("unexpected gh in unit check")
		}
		defer func() {
			gh = original
			if patches != 0 {
				t.Errorf("PATCH=%d", patches)
			}
			e := recover()
			if e == nil || fmt.Sprint(e) != want {
				t.Fatalf("want %q got %v", want, e)
			}
			t.Logf("reason=%q PATCH=%d", want, patches)
		}()
		fn()
	})
}

func TestGates(t *testing.T) {
	tag := "v1.2.3"
	server := `const Version = "1.2.3"`
	pkg := `{"version":"1.2.3"}`
	versions(tag, server, pkg)
	event("prepare", "push", "refs/tags/"+tag, repo, tag, "1")
	event("finalize", "workflow_dispatch", "refs/heads/main", repo, tag, "1")
	targetOK("a", "a", "ahead")
	r := release{ID: 12, Draft: true, Tag: tag, Target: "a"}
	unique([]release{r}, tag, "a", 12)
	digest := hash(nil)
	artifactIdentity("11", "1", "22", digest, 22, 11, "release-11-1", "sha256:"+digest)
	for name, fn := range map[string]func(){
		"old-workflow":    func() { reviewed("old", "approved") },
		"tag":             func() { versions("v1.2.4", server, pkg) },
		"server":          func() { versions(tag, strings.ReplaceAll(server, "1.2", "2.2"), pkg) },
		"package":         func() { versions(tag, server, `{"version":"1.2.4"}`) },
		"old-run":         func() { event("prepare", "push", "refs/tags/"+tag, repo, tag, "2") },
		"cross-event":     func() { event("prepare", "workflow_dispatch", "refs/tags/"+tag, repo, tag, "1") },
		"push-finalize":   func() { event("finalize", "push", "refs/heads/main", repo, tag, "1") },
		"branch":          func() { event("finalize", "workflow_dispatch", "refs/heads/dev", repo, tag, "1") },
		"fork":            func() { event("prepare", "push", "refs/tags/"+tag, "fork", tag, "1") },
		"ancestry":        func() { targetOK("a", "a", "diverged") },
		"drift":           func() { targetOK("a", "b", "ahead") },
		"old-draft":       func() { unique([]release{r}, tag, "a", 0) },
		"published":       func() { p := r; p.Draft = false; unique([]release{p}, tag, "a", 12) },
		"duplicate-draft": func() { unique([]release{r, r}, tag, "a", 12) },
		"attempt":         func() { artifactIdentity("11", "2", "22", digest, 22, 11, "release-11-1", "sha256:"+digest) },
		"artifact":        func() { artifactIdentity("11", "1", "22", digest, 23, 11, "release-11-1", "sha256:"+digest) },
		"run":             func() { artifactIdentity("11", "1", "22", digest, 22, 12, "release-11-1", "sha256:"+digest) },
	} {
		want := "artifact identity"
		switch name {
		case "old-workflow":
			want = "unreviewed release code"
		case "tag", "server", "package":
			want = "source versions"
		case "old-run", "fork":
			want = "repository/tag/rerun"
		case "branch", "push-finalize", "cross-event":
			want = "event/ref"
		case "ancestry", "drift":
			want = "tag drift or not main ancestor"
		case "old-draft", "published", "duplicate-draft":
			want = "release conflict"
		}
		reject(t, name, want, fn)
	}
}

func bundle(f files, paths []string, link bool) []byte {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for i, p := range paths {
		h := &zip.FileHeader{Name: p, Method: zip.Store}
		if link && i == 0 {
			h.SetMode(os.ModeSymlink | 0777)
		}
		must(must(z.CreateHeader(h)).Write(f[p]))
	}
	done(z.Close())
	return buf.Bytes()
}
func TestArchive(t *testing.T) {
	f := files{}
	for _, k := range names {
		f[k] = []byte("ok")
	}
	raw := bundle(f, names, false)
	unpack(raw, hash(raw))
	reject(t, "wrong-digest", "archive digest", func() { unpack(raw, hash(nil)) })
	for name, path := range map[string]string{"duplicate": names[1], "escape": "../a", "extra": "unexpected", "absolute": "/x", "backslash": `..\app`, "symlink": names[0]} {
		paths := append([]string{}, names...)
		paths[0] = path
		b := bundle(f, paths, name == "symlink")
		reject(t, name, "unsafe zip", func() { unpack(b, hash(b)) })
	}
	reject(t, "extra-entry", "zip entries", func() { b := bundle(f, append(names, "x"), false); unpack(b, hash(b)) })
	f[sums] = make([]byte, 1025)
	reject(t, "oversized", "unsafe zip", func() { b := bundle(f, names, false); unpack(b, hash(b)) })
}

func TestOfflineRelease(t *testing.T) {
	dir := os.Getenv("DAEPULSE_TEST_BINARIES")
	if dir == "" {
		t.Skip("set DAEPULSE_TEST_BINARIES for the real two-ELF exercise")
	}
	t.Chdir("../..")
	commit := strings.TrimSpace(git("rev-parse", "HEAD"))
	var pkg struct{ Version string }
	done(json.Unmarshal(file("frontend/package.json", 1<<20), &pkg))
	tag := "v" + pkg.Version
	out := t.TempDir()
	for _, n := range names[:2] {
		write(filepath.Join(out, n), file(filepath.Join(dir, n), limit))
	}
	pub, key, e := ed25519.GenerateKey(nil)
	done(e)
	defer clear(key)
	seed := key.Seed()
	defer clear(seed)
	path := filepath.Join(t.TempDir(), "seed")
	write(path, seed)
	defer func() {
		done(os.Remove(path))
		if _, e := os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("seed cleanup")
		}
	}()
	generate(out, tag, commit, hash(pub))
	f := load(out, false)
	raw := bundle(f, names, false)
	f = unpack(raw, hash(raw))
	validate(f, tag, commit)
	m := must(upgrade.ParseRelease(f[manifest], tag))
	t.Logf("commit=%s assets=%d web=%d", commit, len(m.Assets), len(m.Web))
	done(os.Chmod(path, 0644))
	reject(t, "permissions", "seed must be 0600 and 32 bytes", func() { sign(f, tag, commit, path, pub) })
	done(os.Chmod(path, 0600))
	f[signature] = sign(f, tag, commit, path, pub)
	write(filepath.Join(out, signature), f[signature])
	f = load(out, true)
	testVerify := func(k ed25519.PublicKey) {
		check(ed25519.Verify(k, f[manifest], f[signature]), "test signature")
		check(hash(k) == must(upgrade.ParseRelease(f[manifest], tag)).KeyID, "key id")
		validate(f, tag, commit)
	}
	exerciseGH(t, tag, commit, raw, f, pub)
	// Production trust anchor is embedded: test-key-signed manifests fail verification ("invalid release signature", never "upgrade disabled") with PATCH=0.
	reject(t, "production-disabled", "invalid release signature", func() { verify(f, tag, commit) })
	reject(t, "wrong-public", "test signature", func() { testVerify(make([]byte, 32)) })
	f[signature][0] ^= 1
	reject(t, "signature", "test signature", func() { testVerify(pub) })
	f[signature][0] ^= 1
	f[names[0]][0] ^= 1
	reject(t, "byte", "identity or checksums", func() { validate(f, tag, commit) })
	f[names[0]][0] ^= 1
	for _, a := range m.Assets {
		b := f[a.Name]
		web := embedded(b, a.Arch, commit)
		i := bytes.Index(b, web["/icon.svg"])
		check(i >= 0, "index")
		b[i] ^= 1
		reject(t, "embed-"+a.Arch, "web", func() { check(maps.Equal(embedded(b, a.Arch, commit).fingerprints(), m.Web), "web") })
		b[i] ^= 1
	}
	dirty := file(filepath.Join(dir, "dirty"), limit)
	info := must(buildinfo.Read(bytes.NewReader(dirty)))
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	check(settings["vcs.modified"] == "true", "expected dirty fixture")
	reject(t, "dirty", "build provenance mismatch", func() { embedded(dirty, "amd64", settings["vcs.revision"]) })
}

// Fake only the gh process boundary. All Git reads, ZIP handling, asset
// downloads, receipt checks and the decision to issue PATCH run in-process.
func exerciseGH(t *testing.T, tag, commit string, raw []byte, f files, pub ed25519.PublicKey) {
	old := gh
	defer func() { gh = old }()
	digest := hash(raw)
	for k, v := range map[string]string{"GITHUB_RUN_ID": "11", "GITHUB_RUN_ATTEMPT": "1", "ARTIFACT_ID": "22", "BUNDLE_SHA256": digest, "DRAFT_ID": "42"} {
		t.Setenv(k, v)
	}
	encode := func(v any) []byte { return must(json.Marshal(v)) }
	var draft release
	var mode, last string
	var patches, reads int
	makeAsset := func(k string, id int64) assetInfo {
		return assetInfo{id, k, "sha256:" + hash(f[k]), "uploaded", int64(len(f[k]))}
	}
	gh = func(max int64, args ...string) []byte {
		path := args[1]
		prev := last
		last = path
		if slices.Contains(args, "PATCH") {
			patches++
			check(prev == api+"/releases/42" && path == prev && slices.Contains(args, "draft=false"), "PATCH order")
			return nil
		}
		switch {
		case path == api+"/actions/artifacts/22":
			name := "release-11-1"
			if mode == "attempt" {
				name = "release-11-2"
			}
			return encode(map[string]any{"id": 22, "name": name, "digest": "sha256:" + digest, "workflow_run": map[string]any{"id": 11, "head_sha": commit}})
		case path == api+"/actions/artifacts/22/zip":
			if mode == "archive" {
				return raw[1:]
			}
			return raw
		case path == "--paginate":
			if draft.ID == 0 {
				return []byte("[[]]")
			}
			return encode([][]release{{draft}})
		case path == api+"/releases":
			check(draft.ID == 0 && slices.Contains(args, "draft=true") && slices.Contains(args, "tag_name="+tag) && slices.Contains(args, "target_commitish="+commit), "create")
			draft = release{ID: 42, Tag: tag, Target: commit, Draft: true}
			return encode(draft)
		case strings.HasPrefix(path, "https://uploads.github.com/"+api+"/releases/42/assets?name="):
			_, k, _ := strings.Cut(path, "?name=")
			check(bytes.Equal(file(args[3], limit), f[k]), "upload bytes")
			x := makeAsset(k, int64(len(draft.Assets)+1))
			draft.Assets = append(draft.Assets, x)
			if mode == "upload-swap" && x.ID == 4 {
				draft.Assets[0].ID = 90
			}
			return encode(x)
		case path == api+"/git/ref/tags/"+tag:
			sha := commit
			if mode == "drift" {
				sha = strings.Repeat("b", 40)
			}
			return encode(map[string]any{"ref": "refs/tags/" + tag, "object": map[string]string{"type": "commit", "sha": sha}})
		case path == api+"/compare/"+commit+"...main?per_page=1":
			if mode == "ancestry" {
				return []byte(`{"status":"diverged"}`)
			}
			return []byte(`{"status":"identical"}`)
		case path == api+"/releases/42":
			reads++
			if mode == "race" && reads == 2 {
				draft.Assets[4].ID = 99
			}
			return encode(draft)
		case strings.HasPrefix(path, api+"/releases/assets/"):
			for _, x := range draft.Assets {
				if path == fmt.Sprintf("%s/releases/assets/%d", api, x.ID) {
					b := f[x.Name]
					if mode == "download" && x.Name == sums {
						b = bytes.Clone(b)
						b[0] ^= 1
					}
					return b
				}
			}
		}
		panic("unexpected gh " + path)
	}
	run := func(t *testing.T, want string, fn func()) {
		patches, reads = 0, 0
		defer func() {
			e := recover()
			n := 0
			if want == "" {
				n = 1
			}
			if patches != n || (want == "" && e != nil) || (want != "" && (e == nil || fmt.Sprint(e) != want)) {
				t.Fatalf("want %q PATCH=%d got %v PATCH=%d", want, n, e, patches)
			}
			t.Logf("reason=%q PATCH=%d", want, patches)
		}()
		fn()
	}
	token := prepare(filepath.Join(t.TempDir(), "out"), tag, commit)
	check(patches == 0, "prepare published")
	unsigned := draft
	for name, want := range map[string]string{"attempt": "artifact identity", "archive": "archive digest", "old-draft": "release conflict", "upload-swap": "upload changed"} {
		t.Run("prepare-"+name, func(t *testing.T) {
			mode = name
			draft = release{}
			if name == "old-draft" {
				draft = unsigned
			}
			run(t, want, func() { prepare(filepath.Join(t.TempDir(), "out"), tag, commit) })
		})
	}
	sig := makeAsset(signature, 5)
	t.Setenv("EXPECTED_MANIFEST", hash(f[manifest]))
	t.Setenv("EXPECTED_INVENTORY", inventoryHash(inventory(unsigned, false)))
	t.Setenv("PREPARE_RECEIPT", token)
	t.Setenv("SIGNATURE_RECEIPT", signatureReceipt(42, sig))
	for name, want := range map[string]string{
		"ok":               "",
		"unsigned-id":      "cold asset identity",
		"signature-id":     "signature receipt",
		"signature-digest": "signature receipt",
		"receipt-draft":    "signature receipt",
		"refill":           "prepare receipt",
		"manifest-refill":  "prepare receipt",
		"race":             "draft changed",
		"download":         "download digest",
		"drift":            "tag drift or not main ancestor",
		"ancestry":         "tag drift or not main ancestor",
		"published":        "release conflict",
		"extra":            "asset metadata",
		// Test-key signature must be rejected by the configured production trust anchor with PATCH=0.
		"empty-anchor": "invalid release signature",
		"wrong-key":    "test signature",
	} {
		t.Run("finalize-"+name, func(t *testing.T) {
			mode = name
			draft = unsigned
			draft.Assets = append(slices.Clone(unsigned.Assets), sig)
			key := pub
			switch name {
			case "unsigned-id":
				draft.Assets[0].ID = 99
			case "signature-id":
				draft.Assets[4].ID = 99
			case "signature-digest":
				draft.Assets[4].Digest = "sha256:" + hash(nil)
			case "receipt-draft":
				t.Setenv("SIGNATURE_RECEIPT", signatureReceipt(43, sig))
			case "refill":
				// Recompute the single approval input from a substituted inventory.
				forged := inventory(unsigned, false)
				x := forged[sums]
				x.ID = 99
				forged[sums] = x
				t.Setenv("EXPECTED_INVENTORY", inventoryHash(forged))
			case "manifest-refill":
				t.Setenv("EXPECTED_MANIFEST", hash(nil))
			case "published":
				draft.Draft = false
			case "extra":
				draft.Assets = append(draft.Assets, makeAsset("other", 6))
			case "wrong-key":
				key = make([]byte, 32)
			}
			verifier := func(b files, tag, commit string) {
				check(ed25519.Verify(key, b[manifest], b[signature]), "test signature")
				check(hash(key) == must(upgrade.ParseRelease(b[manifest], tag)).KeyID, "key id")
				validate(b, tag, commit)
			}
			// Production verify uses embedded productionKeys(), not the test keypair.
			if name == "empty-anchor" {
				verifier = verify
			}
			run(t, want, func() { finalize(tag, commit, verifier) })
		})
	}
}
