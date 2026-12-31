package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime"
	"regexp"
	"strings"
	"time"
)

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

var localAsset = regexp.MustCompile(`^/assets/[A-Za-z0-9_-]+\.(js|css)$`)

func validWeb(raw []byte) bool {
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil || len(m) > 256 || len(m) < 2 || m["/"] == "" {
		return false
	}
	keys := make([]string, 0, len(m))
	for path, h := range m {
		if (path != "/" && path != "/icon.svg" && path != "/manifest.webmanifest" && !localAsset.MatchString(path)) || len(path) > 256 || !hex64.MatchString(h) || h == digest(nil) {
			return false
		}
		keys = append(keys, path)
	}
	_, e := exactObject(raw, strings.Join(keys, " "))
	return e == nil
}

type reply = WebReply
type WebReply struct {
	Code int
	MIME string
	Body []byte
}

// Match the complete reviewed Vite template. No arbitrary tags, URL decoding,
// relative resolution, redirects or attribute interpretation.
var vitePage = regexp.MustCompile(`^<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1\.0, viewport-fit=cover" />
    <meta name="theme-color" content="#0f766e" />
    <meta name="apple-mobile-web-app-capable" content="yes" />
    <meta name="apple-mobile-web-app-status-bar-style" content="default" />
    <link rel="icon" type="image/svg\+xml" href="/icon\.svg" />
    <link rel="manifest" href="/manifest\.webmanifest" />
    <title>DaePulse · 网络控制面</title>
    <script type="module" crossorigin src="(/assets/index-[A-Za-z0-9_-]+\.js)"></script>
    <link rel="stylesheet" crossorigin href="(/assets/index-[A-Za-z0-9_-]+\.css)">
  </head>
  <body>
    <div id="root"></div>
  </body>
</html>
$`)
var simplePage = regexp.MustCompile(`^<!doctype html><html><body><script src="(/assets/[A-Za-z0-9_-]+\.js)"></script></body></html>$`)

func webOK(web map[string]string, get func(string) reply) bool { return CheckWeb(web, get) }

// get is a single fixed-origin, no-follow observation from the supervisor.
// Reject late responses even if the observer exhausted its transport budget.
func CheckWeb(web map[string]string, get func(string) WebReply) bool {
	deadline := time.Now().Add(10 * time.Second)
	budget := 16 << 20
	raw, e := json.Marshal(web)
	if e != nil || len(raw) > manifestLimit || !validWeb(raw) {
		return false
	}
	read := func(path, typ string) []byte {
		if time.Now().After(deadline) {
			return nil
		}
		r := get(path)
		budget -= len(r.Body)
		mt, _, err := mime.ParseMediaType(r.MIME)
		if time.Now().After(deadline) || budget < 0 || len(r.Body) == 0 || len(r.Body) > 4<<20 || err != nil || mt != typ || r.Code != 200 || digest(r.Body) != web[path] {
			return nil
		}
		return r.Body
	}
	return CheckWebFiles(web, read)
}

// CheckWebFiles checks the signed page before following any references.
// The caller enforces transport, MIME and digest checks for every read.
func CheckWebFiles(web map[string]string, read func(string, string) []byte) bool {
	body := read("/", "text/html")
	refs := vitePage.FindSubmatch(body)
	if refs != nil {
		if web["/icon.svg"] == "" || web["/manifest.webmanifest"] == "" {
			return false
		}
	} else {
		refs = simplePage.FindSubmatch(body)
	}
	if refs == nil {
		return false
	}
	for _, ref := range refs[1:] {
		if web[string(ref)] == "" {
			return false
		}
	}
	for p := range web {
		if p == "/" {
			continue
		}
		typ := "text/javascript"
		switch {
		case p == "/icon.svg":
			typ = "image/svg+xml"
		case p == "/manifest.webmanifest":
			typ = "application/manifest+json"
		case strings.HasSuffix(p, ".css"):
			typ = "text/css"
		}
		if len(read(p, typ)) == 0 {
			return false
		}
	}
	return true
}
