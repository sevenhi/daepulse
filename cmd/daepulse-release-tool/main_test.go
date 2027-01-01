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
	event("prepare", "workflow_dispatch", "refs/heads/main", repo, tag, "1")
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
		"old-run":         func() { event("prepare", "workflow_dispatch", "refs/heads/main", repo, tag, "2") },
		"cross-event":     func() { event("prepare", "workflow_dispatch", "refs/tags/"+tag, repo, tag, "1") },
		"push-prepare":    func() { event("prepare", "push", "refs/tags/"+tag, repo, tag, "1") },
		"push-finalize":   func() { event("finalize", "push", "refs/tags/"+tag, repo, tag, "1") },
		"branch":          func() { event("finalize", "workflow_dispatch", "refs/heads/dev", repo, tag, "1") },
		"fork":            func() { event("prepare", "workflow_dispatch", "refs/heads/main", "fork", tag, "1") },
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
		case "branch", "push-prepare", "push-finalize", "cross-event":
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

// Legacy 5-file prepare/finalize write entrypoints are closed: reject before
// any env/network/PATCH work.
func TestLegacyWriteEntrypointsDisabled(t *testing.T) {
	calls := 0
	original := gh
	defer func() { gh = original }()
	gh = func(int64, ...string) []byte {
		calls++
		panic("unexpected gh in disabled write")
	}
	for _, cmd := range []string{"prepare", "finalize"} {
		t.Run(cmd, func(t *testing.T) {
			calls = 0
			e := func() (e any) {
				defer func() { e = recover() }()
				dispatch([]string{cmd, t.TempDir(), "v1.2.3", strings.Repeat("a", 40)})
				return nil
			}()
			check(fmt.Sprint(e) == "legacy release write disabled", "disabled write")
			check(calls == 0, "network call in disabled write")
		})
	}
}

// Legacy 4/5-file sign-offline write entrypoint is closed: reject before any
// seed read, file write or network call.
func TestLegacySignOfflineDisabled(t *testing.T) {
	calls := 0
	original := gh
	defer func() { gh = original }()
	gh = func(int64, ...string) []byte {
		calls++
		panic("unexpected gh in disabled sign-offline")
	}
	dir := t.TempDir()
	seed := filepath.Join(t.TempDir(), "seed")
	pub := filepath.Join(t.TempDir(), "pub")
	e := func() (e any) {
		defer func() { e = recover() }()
		dispatch([]string{"sign-offline", dir, "v1.2.3", strings.Repeat("a", 40), seed, pub})
		return nil
	}()
	check(fmt.Sprint(e) == "legacy sign-offline disabled", "disabled sign-offline")
	check(calls == 0, "network call in disabled sign-offline")
	entries, err := os.ReadDir(dir)
	done(err)
	check(len(entries) == 0, "sign-offline wrote output")
}

func TestFinalize13EventGate(t *testing.T) {
	for k, v := range map[string]string{
		"GITHUB_EVENT_NAME":  "push",
		"GITHUB_REF":         "refs/tags/v1.2.3",
		"GITHUB_REPOSITORY":  repo,
		"GITHUB_RUN_ATTEMPT": "1",
	} {
		t.Setenv(k, v)
	}
	calls := 0
	original := gh
	defer func() { gh = original }()
	gh = func(int64, ...string) []byte {
		calls++
		panic("unexpected gh before event gate")
	}
	reject(t, "finalize-13-push", "event/ref", func() {
		dispatch([]string{"finalize-13", "-", "v1.2.3", strings.Repeat("a", 40)})
	})
	check(calls == 0, "network call before event gate")
}

func TestRootSymlinkRejected(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "release")
	done(os.Symlink(real, link))
	reject(t, "load-root-symlink", "release directory", func() { load(link, false) })
	reject(t, "load13-root-symlink", "release directory", func() { load13(link) })
	reject(t, "verify-root-symlink", "release directory", func() {
		dispatch([]string{"verify-release-13", link, "v1.2.3", strings.Repeat("a", 40)})
	})
}

func TestPaginatedAssetsSingleEmptyPage(t *testing.T) {
	old := gh
	defer func() { gh = old }()
	var path string
	gh = func(_ int64, args ...string) []byte {
		path = args[len(args)-1]
		return []byte(`[[]]`)
	}
	if got := paginatedAssets(42); got != nil {
		t.Fatalf("single empty asset page must return nil, got %#v", got)
	}
	check(path == api+"/releases/42/assets?per_page=100", "asset pagination path")
}

func TestSnapshotPaginatesAssets(t *testing.T) {
	tag, commit := "v1.2.3", strings.Repeat("a", 40)
	mkAsset := func(i int) assetInfo {
		return assetInfo{ID: int64(i), Name: fmt.Sprintf("asset-%03d", i), Digest: "sha256:" + hash([]byte(fmt.Sprint(i))), State: "uploaded", Size: 1}
	}
	encode := func(v any) []byte { return must(json.Marshal(v)) }
	old := gh
	defer func() { gh = old }()
	for name, tc := range map[string]struct {
		pages [][]assetInfo
		want  string
	}{
		"two-pages": {pages: [][]assetInfo{
			func() []assetInfo {
				var a []assetInfo
				for i := 1; i <= 100; i++ {
					a = append(a, mkAsset(i))
				}
				return a
			}(),
			{mkAsset(101), mkAsset(102), mkAsset(103)},
		}},
		"short-first": {pages: [][]assetInfo{[]assetInfo{mkAsset(1)}, []assetInfo{mkAsset(2)}}, want: "asset pages"},
		"empty-page":  {pages: [][]assetInfo{[]assetInfo{}, []assetInfo{mkAsset(1)}}, want: "asset pages"},
		"dup-id": {pages: [][]assetInfo{
			func() []assetInfo {
				var a []assetInfo
				for i := 1; i <= 100; i++ {
					a = append(a, mkAsset(i))
				}
				return a
			}(),
			[]assetInfo{{ID: 100, Name: "unique-name", Digest: "sha256:" + hash(nil), State: "uploaded", Size: 1}},
		}, want: "asset pages duplicate"},
		"dup-name": {pages: [][]assetInfo{
			func() []assetInfo {
				var a []assetInfo
				for i := 1; i <= 100; i++ {
					a = append(a, mkAsset(i))
				}
				return a
			}(),
			[]assetInfo{{ID: 101, Name: "asset-001", Digest: "sha256:" + hash(nil), State: "uploaded", Size: 1}},
		}, want: "asset pages duplicate"},
	} {
		t.Run(name, func(t *testing.T) {
			gh = func(_ int64, args ...string) []byte {
				path := args[len(args)-1]
				if strings.Contains(path, "/assets?per_page=100") {
					return encode(tc.pages)
				}
				switch {
				case strings.HasPrefix(path, api+"/releases?"):
					return encode([][]release{{}}) // list view only; snapshot replaces assets from pagination
				case path == api+"/releases/42":
					// Embedded assets are deliberately truncated; snapshot must replace them.
					return encode(release{ID: 42, Draft: true, Tag: tag, Target: commit, Assets: []assetInfo{mkAsset(999)}})
				}
				panic("unexpected gh " + path + " " + strings.Join(args, " "))
			}
			// list view must contain the matching release (encoded above as one page with release).
			ghList := gh
			gh = func(max int64, args ...string) []byte {
				path := args[len(args)-1]
				if strings.HasPrefix(path, api+"/releases?") {
					return encode([][]release{{release{ID: 42, Draft: true, Tag: tag, Target: commit}}})
				}
				return ghList(max, args...)
			}
			if tc.want == "" {
				r := snapshot(tag, commit, 42)
				check(len(r.Assets) == 103 && r.Assets[102].Name == "asset-103", "paginated asset count")
				return
			}
			var got any
			func() {
				defer func() { got = recover() }()
				snapshot(tag, commit, 42)
			}()
			check(fmt.Sprint(got) == tc.want, "snapshot rejection")
		})
	}
}
