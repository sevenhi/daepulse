package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestKeyBinding(t *testing.T) {
	a, x, _ := ed25519.GenerateKey(nil)
	defer clear(x)
	b, y, _ := ed25519.GenerateKey(nil)
	defer clear(y)
	keys := []ed25519.PublicKey{a, b}
	m := manifest{2, repo, tag, "1.0.0", strings.Repeat("a", 40), time.Now().UTC(), map[string]string{"/": digest([]byte("p")), "/assets/a.js": digest([]byte("a"))}, []asset{{"app", "linux", "amd64", 1, digest(nil)}}, digest(a)}
	raw, _ := json.Marshal(m)
	other := bytes.Replace(raw, []byte(digest(a)), []byte(digest(b)), 1)
	test := func(table []ed25519.PublicKey, data, sig []byte, want bool) {
		_, _, e := verify(table, data, sig, tag, current, "amd64")
		if (e == nil) != want {
			t.Fatalf("key binding %v", e)
		}
	}
	sig := ed25519.Sign(x, raw)
	test(keys, raw, sig, true)
	test(keys, other, ed25519.Sign(y, other), true)
	test(keys, other, sig, false)
	test(keys, other, ed25519.Sign(x, other), false)
	test(nil, raw, sig, false)
	test([]ed25519.PublicKey{a, a}, raw, sig, false)
	for _, field := range []string{"", `,"key_id":""`, `,"key_id":" "`, `,"key_id":"` + digest(nil) + `"`, `,"key_id":"` + digest(a) + `","key_id":"` + digest(a) + `"`, `,"key_id":"` + digest(a) + `","public_key":"x"`} {
		data := []byte(strings.Split(string(raw), `,"key_id"`)[0] + field + "}")
		test(keys, data, ed25519.Sign(x, data), false)
	}
}

func TestViteLoopback(t *testing.T) {
	root := os.DirFS("../web/dist")
	if _, e := fs.Stat(root, "index.html"); e != nil {
		t.Skip("build Vite first")
	}
	web := map[string]string{}
	lazy := ""
	if e := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, e error) error {
		if e != nil || d.IsDir() || p == ".gitkeep" {
			return e
		}
		b, e := fs.ReadFile(root, p)
		if e != nil {
			return e
		}
		if p == "index.html" {
			p = ""
		}
		if strings.HasSuffix(p, ".js") && !strings.HasPrefix(p, "assets/index-") {
			lazy = "/" + p
		}
		web["/"+p] = digest(b)
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if lazy == "" {
		t.Fatal("lazy chunk")
	}
	server := httptest.NewServer(http.FileServer(http.FS(root)))
	defer server.Close()
	client := server.Client()
	client.Timeout = 2 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cache := map[string]reply{}
	get := func(p string) reply {
		if r, ok := cache[p]; ok {
			return r
		}
		res, e := client.Get(server.URL + p)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		if e != nil {
			t.Fatal(e)
		}
		r := reply{res.StatusCode, res.Header.Get("Content-Type"), b}
		cache[p] = r
		return r
	}
	if !webOK(web, get) {
		for p, r := range cache {
			t.Log(p, r.MIME)
		}
		t.Fatal("actual Vite")
	}
	for _, p := range []string{"/icon.svg", "/manifest.webmanifest", lazy} {
		for _, bad := range []reply{{Code: 404}, {Code: 302}, {200, "text/plain", cache[p].Body}, {200, cache[p].MIME, []byte("changed")}} {
			if webOK(web, func(path string) reply {
				if p == path {
					return bad
				}
				return get(path)
			}) {
				t.Fatal(p)
			}
		}
	}
	for _, path := range []string{"", "//other/a", "https://example.org", "/%2e%2e/a", "/../a", `/x"><base href="/`} {
		page := bytes.Replace(cache["/"].Body, []byte("/icon.svg"), []byte(path), 1)
		web["/"] = digest(page)
		if webOK(web, func(p string) reply {
			if p == "/" {
				return reply{200, "text/html", page}
			}
			return get(p)
		}) {
			t.Fatal(path)
		}
	}
}
