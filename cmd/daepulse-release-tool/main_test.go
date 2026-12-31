package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"debug/buildinfo"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/upgrade"
)

// Route negative cases through the same final gate and count actual calls to
// its publication callback. A panic after publication must still fail the test.
func reject(t *testing.T, name string, fn func()) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		calls := 0
		defer func() {
			if recover() == nil || calls != 0 {
				t.Fatalf("expected rejection before publish, calls=%d", calls)
			}
		}()
		f := files{manifest: []byte("sample")}
		m := map[string]assetInfo{}
		publish(f, hash(f[manifest]), hash([]byte("{}")), m, fn, func() map[string]assetInfo { return m }, func() { calls++ })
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
		reject(t, name, fn)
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
	reject(t, "wrong-digest", func() { unpack(raw, hash(nil)) })
	for name, path := range map[string]string{"duplicate": names[1], "escape": "../a", "extra": "unexpected", "absolute": "/x", "backslash": `..\app`, "symlink": names[0]} {
		paths := append([]string{}, names...)
		paths[0] = path
		b := bundle(f, paths, name == "symlink")
		reject(t, name, func() { unpack(b, hash(b)) })
	}
	reject(t, "extra-entry", func() { b := bundle(f, append(names, "x"), false); unpack(b, hash(b)) })
	f[sums] = make([]byte, 1025)
	reject(t, "oversized", func() { b := bundle(f, names, false); unpack(b, hash(b)) })
}

func TestPublication(t *testing.T) {
	f := files{}
	var r release
	for k := range allowed(true) {
		f[k] = []byte(k)
		r.Assets = append(r.Assets, assetInfo{int64(len(r.Assets) + 1), k, "sha256:" + hash(f[k]), "uploaded", int64(len(k))})
	}
	before := inventory(r, true)
	unsigned := maps.Clone(before)
	delete(unsigned, signature)
	cold := hash(must(json.Marshal(unsigned)))
	for _, name := range []string{"manifest", "cold-swap", "late-swap", "signature-swap", "digest", "extra", "ok"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			defer func() {
				e := recover()
				if name == "ok" {
					if e != nil || calls != 1 {
						t.Fatal(e, calls)
					}
				} else if e == nil || calls != 0 {
					t.Fatal("failed open", calls)
				}
			}()
			expected := hash(f[manifest])
			first := maps.Clone(before)
			last := maps.Clone(before)
			switch name {
			case "manifest":
				expected = hash(nil)
			case "cold-swap":
				x := first[sums]
				x.ID++
				first[sums] = x
				last = first
			case "late-swap", "signature-swap":
				k := sums
				if name == "signature-swap" {
					k = signature
				}
				x := last[k]
				x.ID++
				last[k] = x
			case "digest":
				x := first[signature]
				x.Digest = hash(nil)
				first[signature] = x
			case "extra":
				bad := r
				bad.Assets = append(bad.Assets, assetInfo{Name: "extra"})
				inventory(bad, true)
			}
			publish(f, expected, cold, first, func() {}, func() map[string]assetInfo { return last }, func() { calls++ })
		})
	}
}

// Opt in with a clean repository and binaries built outside it. Test keys
// never enter the production verifier or a workflow input.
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
	reject(t, "permissions", func() { sign(f, tag, commit, path, pub) })
	done(os.Chmod(path, 0600))
	f[signature] = sign(f, tag, commit, path, pub)
	write(filepath.Join(out, signature), f[signature])
	f = load(out, true)
	testVerify := func(k ed25519.PublicKey) {
		check(ed25519.Verify(k, f[manifest], f[signature]), "test signature")
		check(hash(k) == must(upgrade.ParseRelease(f[manifest], tag)).KeyID, "key id")
		validate(f, tag, commit)
	}
	var r release
	for n, b := range f {
		r.Assets = append(r.Assets, assetInfo{int64(len(r.Assets) + 1), n, "sha256:" + hash(b), "uploaded", int64(len(b))})
	}
	inv := inventory(r, true)
	unsigned := maps.Clone(inv)
	delete(unsigned, signature)
	calls := 0
	publish(f, hash(f[manifest]), hash(must(json.Marshal(unsigned))), inv, func() { testVerify(pub) }, func() map[string]assetInfo { return inv }, func() { calls++ })
	if calls != 1 {
		t.Fatal(calls)
	}
	reject(t, "production-disabled", func() { verify(f, tag, commit) })
	reject(t, "wrong-public", func() { testVerify(make([]byte, 32)) })
	f[signature][0] ^= 1
	reject(t, "signature", func() { testVerify(pub) })
	f[signature][0] ^= 1
	f[names[0]][0] ^= 1
	reject(t, "byte", func() { validate(f, tag, commit) })
	f[names[0]][0] ^= 1
	for _, a := range m.Assets {
		b := f[a.Name]
		web := embedded(b, a.Arch, commit)
		i := bytes.Index(b, web["/"])
		check(i >= 0, "index")
		b[i] ^= 1
		reject(t, "embed-"+a.Arch, func() { check(maps.Equal(embedded(b, a.Arch, commit).fingerprints(), m.Web), "web") })
		b[i] ^= 1
	}
	dirty := file(filepath.Join(dir, "dirty"), limit)
	info := must(buildinfo.Read(bytes.NewReader(dirty)))
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	check(settings["vcs.modified"] == "true", "expected dirty fixture")
	reject(t, "dirty", func() { embedded(dirty, "amd64", settings["vcs.revision"]) })
}
