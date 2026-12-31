package server

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"github.com/sevenhi/daepulse/internal/upgrade"
	"github.com/sevenhi/daepulse/internal/web"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestViteLoopback(t *testing.T) {
	root, err := web.DistFS()
	if err != nil {
		t.Fatal(err)
	}
	digest := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	type reply = upgrade.WebReply
	webOK := upgrade.CheckWeb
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
	server := httptest.NewServer(http.HandlerFunc((&Server{distFS: root}).handleSPA))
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
		r := reply{Code: res.StatusCode, MIME: res.Header.Get("Content-Type"), Body: b}
		cache[p] = r
		return r
	}
	if !webOK(web, get) {
		for p, r := range cache {
			t.Log(p, r.MIME)
		}
		t.Fatal("actual Vite")
	}
	for p, r := range cache {
		res, e := client.Head(server.URL + p)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != r.MIME || digest(r.Body) != web[p] {
			t.Fatal(p)
		}
	}
	for _, p := range []string{"/absent.js", "/client/route.css", "/missing.webmanifest", "/api/absent.svg"} {
		r := get(p)
		if strings.HasPrefix(p, "/api/") {
			if r.Code != 404 || !strings.HasPrefix(r.MIME, "application/json") {
				t.Fatal(p, r.MIME)
			}
		} else if r.Code != 200 || !strings.HasPrefix(r.MIME, "text/html") || digest(r.Body) != web["/"] {
			t.Fatal(p)
		}
	}
	for _, p := range []string{"/icon.svg", "/manifest.webmanifest", lazy} {
		for _, bad := range []reply{{Code: 404}, {Code: 302}, {Code: 200, MIME: "text/plain", Body: cache[p].Body}, {Code: 200, MIME: cache[p].MIME, Body: []byte("changed")}} {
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
				return reply{Code: 200, MIME: "text/html", Body: page}
			}
			return get(p)
		}) {
			t.Fatal(path)
		}
	}
}
