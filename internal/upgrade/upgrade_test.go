package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const tag = "v1.0.0"
const current = "0.3.0"

func TestAdmission(t *testing.T) {
	if _, e := Fetch(context.Background(), tag, current); e != ErrDisabled {
		t.Fatal(e)
	}
	if _, e := ReverifyBeforeStop(Bundle{}, tag, current); e != ErrDisabled {
		t.Fatal(e)
	}
	for _, p := range [][2]string{{"1.0.0", "1.0.0-rc.2"}, {"1.0.0-rc.10", "1.0.0-rc.2"}, {"1.0.0-a", "1.0.0-9"}, {"1.0.0-a.b", "1.0.0-a"}} {
		if !newer(p[0], p[1]) || newer(p[1], p[0]) {
			t.Fatal(p)
		}
	}
	for _, s := range []string{"01.0.0", "1.0", "1.0.0-01", "1.0.0-a..b", "1.0.0+meta", "0.9.0", "1.0.0"} {
		if newer(s, "1.0.0") {
			t.Fatal(s)
		}
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	keys := []ed25519.PublicKey{pub}
	entry := `{"name":"app","os":"linux","arch":"amd64","size":1,"sha256":"` + strings.Repeat("a", 64) + `"}`
	raw := `{"key_id":"` + digest(pub) + `","schema_version":1,"repo":"sevenhi/daepulse","version":"1.0.0","tag":"v1.0.0","published_at":"2026-12-01T00:00:00Z","commit":"` + strings.Repeat("b", 40) + `","assets":[` + entry + `]}`
	check := func(s, version string, signature []byte) error {
		_, _, e := verify(keys, []byte(s), signature, tag, version, "amd64")
		return e
	}
	sig := ed25519.Sign(key, []byte(raw))
	if e := check(raw, current, sig); e != nil {
		t.Fatal(e)
	}
	if check(raw+" ", current, sig) == nil || check(raw, "2.0.0", sig) == nil {
		t.Fatal("signature or downgrade")
	}
	for _, p := range [][2]string{
		{"{", `{"repo":"bad",`}, {"{", `{"extra":1,`}, {"repo", "Repo"}, {"sevenhi", "other"}, {"v1", "v2"}, {"bbbb", "BBBB"}, {"2026", "000x"}, {":1,", ":2,"}, {"app", "../app"}, {"app", "a..b"}, {"amd64", "arm64"},
		{entry, entry + "," + strings.Replace(entry, "app", "other", 1)}, {entry, entry + "," + strings.Replace(entry, "amd64", "arm64", 1)},
		{entry, `{"name":"bad",` + entry[1:]}, {entry, `{"other":1,` + entry[1:]}, {"]}", "]}{}"}, {"00Z", "00+24:00"},
	} {
		s := strings.Replace(raw, p[0], p[1], 1)
		if s == raw {
			t.Fatal("ineffective mutation", p)
		}
		if check(s, current, ed25519.Sign(key, []byte(s))) == nil {
			t.Fatal(p)
		}
	}
}

type mock func(*http.Request) (*http.Response, error)

func (m mock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }
func response(data []byte) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: -1, Body: io.NopCloser(bytes.NewReader(data))}
}

func TestBoundary(t *testing.T) {
	for _, host := range []string{"https://github.com.evil", "http://github.com", "https://github.com:444", "https://user@github.com", "https://github.com:443"} {
		path := releasePath(tag, "app")
		u, _ := url.Parse(host + path)
		start, _ := http.NewRequest("GET", "https://github.com"+path, nil)
		check := redirect(tag, "app")
		r := &http.Request{URL: u, Header: http.Header{"Authorization": {"secret"}, "Cookie": {"secret"}}}
		r.Response = response(nil)
		r.Response.Header.Set("Location", host+path)
		if (check(r, []*http.Request{start}) == nil) != (host == "https://github.com:443") || len(r.Header) != 0 || check(r, make([]*http.Request, 4)) == nil {
			t.Fatal(host)
		}
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	for _, mode := range []string{"gzip", "large", "signature", "redirect", "loop"} {
		calls := 0
		tr := mock(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls > 4 || r.URL.Host != "github.com" {
				t.Fatal(r.URL)
			}
			resp := response(nil)
			switch mode {
			case "gzip":
				resp.Header.Set("Content-Encoding", "gzip")
			case "large":
				return response(make([]byte, manifestLimit+1)), nil
			case "signature":
				if calls == 2 {
					return response(make([]byte, signatureLimit+1)), nil
				}
			default:
				resp.StatusCode = 302
				resp.Header.Set("Location", "https://evil.example/")
				if mode == "loop" {
					resp.Header.Set("Location", r.URL.String())
				}
			}
			return resp, nil
		})
		_, e := fetch(context.Background(), tr, []ed25519.PublicKey{pub}, tag, current, "linux", "amd64")
		want := 1
		if mode == "signature" {
			want = 2
		}
		if mode == "loop" {
			want = 4
		}
		if e == nil || calls != want {
			t.Fatal(mode, calls, e)
		}
	}
}

func fixture(t *testing.T) ([]byte, string, func(string), func() []byte) {
	dir := t.TempDir()
	arch := "amd64"
	run := func(args ...string) string {
		c := exec.Command(args[0], args[1:]...)
		c.Dir = dir
		c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local", "GOSUMDB=off", "GOTELEMETRY=off", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, e := c.CombinedOutput()
		if e != nil {
			t.Fatalf("%v %s", e, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(s string) {
		if e := os.WriteFile(dir+"/main.go", []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	run("git", "init", "-q")
	run("go", "mod", "init", "github.com/"+repo)
	if e := os.MkdirAll(dir+"/cmd/daepulse", 0700); e != nil {
		t.Fatal(e)
	}
	write("package main\nfunc main(){}\n")
	if e := os.Rename(dir+"/main.go", dir+"/cmd/daepulse/main.go"); e != nil {
		t.Fatal(e)
	}
	run("git", "add", ".")
	run("git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
	commit := run("git", "rev-parse", "HEAD")
	build := func() []byte {
		run("go", "build", "-buildvcs=true", "-o", dir+"/app", "./cmd/daepulse")
		data, e := os.ReadFile(dir + "/app")
		if e != nil {
			t.Fatal(e)
		}
		return data
	}
	arch = "arm64"
	arm := build()
	if e := inspect(arm, arch, commit); e != nil {
		t.Fatal(e)
	}
	arch = "amd64"

	if e := os.Remove(dir + "/app"); e != nil {
		t.Fatal(e)
	}
	return build(), commit, write, build
}
func TestStatic(t *testing.T) {
	data, commit, write, build := fixture(t)
	pub, key, _ := ed25519.GenerateKey(nil)
	keys := []ed25519.PublicKey{pub}
	a := asset{"app", "linux", "amd64", int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data))}
	raw, _ := json.Marshal(manifest{1, repo, tag, "1.0.0", commit, time.Now().UTC(), nil, []asset{a}, digest(pub)})
	sig := ed25519.Sign(key, raw)
	download := func(bin []byte) (Bundle, error) {
		objects := [][]byte{raw, sig, bin}
		tr := mock(func(r *http.Request) (*http.Response, error) {
			if len(objects) == 0 || !strings.HasPrefix(r.URL.String(), "https://github.com/"+repo+"/releases/download/"+tag+"/") {
				t.Fatal(r.URL)
			}
			resp := response(objects[0])
			objects = objects[1:]
			return resp, nil
		})
		return fetch(context.Background(), tr, keys, tag, current, "linux", "amd64")
	}
	b, e := download(data)
	if e != nil {
		t.Fatal(e)
	}
	id, e := recheck(keys, b, tag, current, "linux", "amd64")
	if e != nil || id.SignedProductVersion != "1.0.0" || id.BuildRevision != commit {
		t.Fatal(id, e)
	}
	b.Binary[0] ^= 1
	if _, e = recheck(keys, b, tag, current, "linux", "amd64"); e == nil {
		t.Fatal("changed file")
	}
	b.Binary[0] ^= 1
	b.Signature[0] ^= 1
	if _, e = recheck(keys, b, tag, current, "linux", "amd64"); e == nil {
		t.Fatal("changed signature")
	}
	if _, e = download(data[1:]); e == nil {
		t.Fatal("short")
	}
	if _, e = download(append(bytes.Clone(data), 0)); e == nil {
		t.Fatal("long")
	}
	interp := bytes.Clone(data)
	interp[64] = 3 // first ELF64 program header, PT_INTERP
	if e = inspect(interp, "amd64", commit); e == nil || e.Error() != "dynamic ELF" {
		t.Fatal(e)
	}
	missing := bytes.ReplaceAll(data, []byte("\xff Go buildinf:"), make([]byte, 14))
	write("package main\n")
	if inspect(missing, "amd64", commit) == nil || inspect(data, "arm64", commit) == nil || inspect(data, "amd64", strings.Repeat("0", 40)) == nil || inspect(build(), "amd64", commit) == nil {
		t.Fatal("invalid provenance accepted")
	}
}
