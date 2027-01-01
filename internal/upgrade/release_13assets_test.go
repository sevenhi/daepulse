package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Reviewer condition 1 pre-check: a Release hosting 13 assets (4 legacy build
// files + 4 X helpers/scripts + 5 offline return files) must remain fully
// consumable by the OLD release verifier and downloader, which only know the
// four legacy names and never enumerate GitHub Release assets.
func TestLegacyConsumerWithThirteenAssetRelease(t *testing.T) {
	amd64, arm64, commit := buildTwoArchPanelFixture(t)
	rawM, sigM, pub := signedTwoArchManifest(t, commit, amd64, arm64)
	keys := []ed25519.PublicKey{pub}
	// VerifyRelease wraps verify(productionKeys(), ...); the legacy core verify
	// is exercised with an explicit test key because production P is offline.
	if _, _, err := verify(keys, rawM, sigM, tag, "0.0.0", "amd64"); err != nil {
		t.Fatalf("old verify must accept legacy manifest of a 13-asset release: %v", err)
	}
	if _, _, err := verify(keys, rawM, sigM, tag, "0.0.0", "arm64"); err != nil {
		t.Fatalf("old verify(arm64) must accept legacy manifest of a 13-asset release: %v", err)
	}
	m, err := ParseRelease(rawM, tag)
	if err != nil || len(m.Assets) != 2 {
		t.Fatalf("old ParseRelease must see exactly two panel assets: assets=%d err=%v", len(m.Assets), err)
	}

	// Simulated GitHub Release asset store with the exact 13 final asset names.
	release := map[string][]byte{
		"daepulse-linux-amd64":               amd64,
		"daepulse-linux-arm64":               arm64,
		"release-manifest.json":              rawM,
		"SHA256SUMS":                         []byte("legacy sums\n"),
		"daepulse-upgrader-linux-arm64":      []byte("X-upgrader"),
		"daepulse-upgrader.init":             []byte("X-init"),
		"daepulse-first-install-linux-arm64": []byte("X-first-install"),
		"mt6000-first-install":               []byte("X-script"),
		"release-manifest.json.sig":          sigM,
		"first-install-manifest.json":        []byte("F-raw"),
		"first-install-manifest.json.sig":    bytes.Repeat([]byte{1}, 64),
		"recovery-auth.json":                 []byte("A-raw"),
		"recovery-auth.json.sig":             bytes.Repeat([]byte{2}, 64),
	}
	if len(release) != 13 {
		t.Fatalf("simulated release must host exactly 13 assets, got %d", len(release))
	}
	legacyNames := map[string]bool{
		"daepulse-linux-amd64": true, "daepulse-linux-arm64": true,
		"release-manifest.json": true, "release-manifest.json.sig": true,
	}

	for _, tc := range []struct {
		arch string
		data []byte
	}{{"amd64", amd64}, {"arm64", arm64}} {
		var requested []string
		tr := mock(func(r *http.Request) (*http.Response, error) {
			const prefix = "https://github.com/" + repo + "/releases/download/" + tag + "/"
			if !strings.HasPrefix(r.URL.String(), prefix) {
				t.Fatalf("unexpected URL %s", r.URL)
			}
			name := strings.TrimPrefix(r.URL.String(), prefix)
			if !legacyNames[name] {
				t.Fatalf("old consumer requested non-legacy asset %q", name)
			}
			b, ok := release[name]
			if !ok {
				t.Fatalf("missing simulated asset %q", name)
			}
			requested = append(requested, name)
			return response(b), nil
		})
		b, err := fetch(context.Background(), tr, keys, tag, current, "linux", tc.arch)
		if err != nil {
			t.Fatalf("old fetch(%s) must succeed on a 13-asset release: %v", tc.arch, err)
		}
		if !bytes.Equal(b.Binary, tc.data) || !bytes.Equal(b.Manifest, rawM) || !bytes.Equal(b.Signature, sigM) {
			t.Fatalf("old fetch(%s) returned changed bundle", tc.arch)
		}
		want := []string{"release-manifest.json", "release-manifest.json.sig", "daepulse-linux-" + tc.arch}
		if !reflect.DeepEqual(requested, want) {
			t.Fatalf("old fetch(%s) requested %v, want only %v", tc.arch, requested, want)
		}
	}
}

func buildTwoArchPanelFixture(t *testing.T) (amd64, arm64 []byte, commit string) {
	t.Helper()
	dir := t.TempDir()
	run := func(name string, env []string, args ...string) string {
		t.Helper()
		c := exec.Command(name, args...)
		c.Dir = dir
		c.Env = append(os.Environ(), env...)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	cleanEnv := []string{"GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local", "GOSUMDB=off", "GOTELEMETRY=off", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}
	run("git", cleanEnv, "init", "-q")
	run("go", cleanEnv, "mod", "init", "github.com/"+repo)
	if err := os.MkdirAll(dir+"/cmd/daepulse", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/cmd/daepulse/main.go", []byte("package main\nfunc main(){}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("git", cleanEnv, "add", ".")
	run("git", cleanEnv, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
	commit = run("git", cleanEnv, "rev-parse", "HEAD")
	build := func(arch string) []byte {
		env := append([]string{}, cleanEnv...)
		env = append(env, "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
		// Keep build outputs outside the git worktree so the next build stays
		// vcs.modified=false.
		out := t.TempDir() + "/panel-" + arch
		run("go", env, "build", "-buildvcs=true", "-trimpath", "-o", out, "./cmd/daepulse")
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	return build("amd64"), build("arm64"), commit
}

func signedTwoArchManifest(t *testing.T, commit string, amd64, arm64 []byte) (raw, sig []byte, pub ed25519.PublicKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	web := map[string]string{"/": digest([]byte(page)), "/assets/app.js": digest([]byte("app"))}
	webRaw, _ := json.Marshal(web)
	if !validWeb(webRaw) {
		t.Fatal("test web map invalid")
	}
	m := manifest{
		Schema:    2,
		Repo:      repo,
		Tag:       tag,
		Version:   strings.TrimPrefix(tag, "v"),
		Commit:    commit,
		Published: time.Now().UTC().Truncate(time.Second),
		Web:       web,
		Assets: []asset{
			{Name: "daepulse-linux-amd64", OS: "linux", Arch: "amd64", Size: int64(len(amd64)), SHA: digest(amd64)},
			{Name: "daepulse-linux-arm64", OS: "linux", Arch: "arm64", Size: int64(len(arm64)), SHA: digest(arm64)},
		},
		KeyID: digest(pub),
	}
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig = ed25519.Sign(key, raw)
	return raw, sig, pub
}
