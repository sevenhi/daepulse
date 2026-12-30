package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime"
	"regexp"
	"strings"
)

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

var localAsset = regexp.MustCompile(`^/assets/[A-Za-z0-9_-]+\.(js|css)$`)

func validWeb(raw []byte) bool {
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil || len(m) < 2 || m["/"] == "" {
		return false
	}
	keys := make([]string, 0, len(m))
	for path, h := range m {
		if (path != "/" && !localAsset.MatchString(path)) || !hex64.MatchString(h) {
			return false
		}
		keys = append(keys, path)
	}
	_, e := exactObject(raw, strings.Join(keys, " "))
	return e == nil
}

// Offline fixture responses represent one loopback GET each. Redirects
// are never followed. Accept a deliberately narrow signed HTML dialect.
type reply struct {
	Code int
	MIME string
	Body []byte
}

var element = regexp.MustCompile(`^(?:<script src="(/assets/[A-Za-z0-9_-]+\.js)"></script>|<link rel="stylesheet" href="(/assets/[A-Za-z0-9_-]+\.css)">)`)

func webOK(web map[string]string, get func(string) reply) bool {
	read := func(path, typ string) []byte {
		if web[path] == "" {
			return nil
		}
		r := get(path)
		mt, _, err := mime.ParseMediaType(r.MIME)
		if err != nil || mt != typ || r.Code != 200 || digest(r.Body) != web[path] {
			return nil
		}
		return r.Body
	}
	body := string(read("/", "text/html"))
	inner, ok := strings.CutPrefix(body, "<!doctype html><html><body>")
	inner, end := strings.CutSuffix(inner, "</body></html>")
	if !ok || !end {
		return false
	}
	seen := map[string]bool{}
	for strings.TrimSpace(inner) != "" {
		inner = strings.TrimSpace(inner)
		match := element.FindStringSubmatch(inner)
		if match == nil {
			return false
		}
		path, typ := match[1], "text/javascript"
		if path == "" {
			path, typ = match[2], "text/css"
		}
		if seen[path] || len(read(path, typ)) == 0 {
			return false
		}
		seen[path] = true
		inner = inner[len(match[0]):]
	}
	return len(seen) > 0 && len(seen)+1 == len(web)
}
