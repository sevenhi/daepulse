package upgrade

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

func allowed(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return false
	}
	// Never accept literal IP addresses as an official release host.
	host := u.Hostname()
	if net.ParseIP(host) != nil || strings.ContainsAny(host, "/\\@") {
		return false
	}
	switch host {
	case "api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return u.Host == host || u.Host == host+":443"
	}
	return false
}
func releasePath(tag, name string) string {
	return "/" + repo + "/releases/download/" + tag + "/" + name
}

// Fail closed for opaque CDN IDs without an independently pinned mapping.
// Query parameters are transport credentials, never evidence of asset identity.
func redirect(tag, name string) func(*http.Request, []*http.Request) error {
	path := releasePath(tag, name)
	return func(r *http.Request, via []*http.Request) error {
		r.Header.Del("Authorization")
		r.Header.Del("Cookie")
		r.Header.Del("Referer")
		bad := errors.New("release redirect denied")
		if len(via) == 0 || len(via) > 3 || r.Response == nil || via[0].URL.Hostname() != "github.com" || via[0].URL.Path != path || !allowed(via[0].URL) || !allowed(r.URL) {
			return bad
		}
		locations := r.Response.Header.Values("Location")
		if len(locations) != 1 {
			return bad
		}
		// Inspect Location before net/url resolution can erase dot segments.
		raw, _, _ := strings.Cut(locations[0], "?")
		expected := path
		if r.URL.Hostname() == "api.github.com" {
			expected = "/repos" + path
		}
		if raw != "https://"+r.URL.Host+expected || r.URL.Path != expected || r.URL.RawPath != "" || strings.Contains(locations[0], "#") {
			return bad
		}
		if (r.URL.Hostname() == "github.com" || r.URL.Hostname() == "api.github.com") && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
			return bad
		}
		return nil
	}
}

// Fetch returns only an in-memory bundle. No installation or recovery actions.
func Fetch(ctx context.Context, tag, current string) (Bundle, error) {
	tr := &http.Transport{Proxy: nil, DisableCompression: true, DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 15 * time.Second}
	defer tr.CloseIdleConnections()
	return fetch(ctx, tr, productionKeys(), tag, current, runtime.GOOS, runtime.GOARCH)
}
func fetch(ctx context.Context, tr http.RoundTripper, keys []ed25519.PublicKey, tag, current, os, arch string) (Bundle, error) {
	if len(keys) == 0 {
		return Bundle{}, ErrDisabled
	}
	if len(tag) < 2 || tag[0] != 'v' || !newer(tag[1:], current) {
		return Bundle{}, errors.New("invalid upgrade tag")
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	get := func(name string, limit int64, timeout time.Duration) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		r, e := http.NewRequestWithContext(ctx, "GET", "https://github.com/"+repo+"/releases/download/"+tag+"/"+name, nil)
		if e != nil || !allowed(r.URL) {
			return nil, errors.New("invalid release URL")
		}
		client := http.Client{Transport: tr, CheckRedirect: redirect(tag, name)}
		resp, e := client.Do(r)
		if e != nil {
			return nil, errors.New("release request failed")
		}
		defer resp.Body.Close()
		enc := resp.Header.Values("Content-Encoding")
		if resp.StatusCode != 200 || resp.Uncompressed || len(enc) > 1 || (len(enc) == 1 && enc[0] != "identity") || resp.ContentLength > limit {
			return nil, errors.New("invalid release response")
		}
		data, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if e != nil || int64(len(data)) > limit || (resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength) {
			return nil, errors.New("invalid release body")
		}
		return data, nil
	}
	var b Bundle
	var e error
	if b.Manifest, e = get("release-manifest.json", manifestLimit, 15*time.Second); e != nil {
		return Bundle{}, e
	}
	if b.Signature, e = get("release-manifest.json.sig", signatureLimit, 15*time.Second); e != nil {
		return Bundle{}, e
	}
	_, a, e := verify(keys, b.Manifest, b.Signature, tag, current, arch)
	if e != nil {
		return Bundle{}, e
	}
	if b.Binary, e = get(a.Name, a.Size, 120*time.Second); e != nil {
		return Bundle{}, e
	}
	if _, e = recheck(keys, b, tag, current, os, arch); e != nil {
		return Bundle{}, e
	}
	return b, nil
}
