package upgrade

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
)

func TestBoundRedirect(t *testing.T) {
	path := releasePath(tag, "release-manifest.json")
	base := "https://github.com"
	cdn := "https://release-assets.githubusercontent.com"
	secret := "?sig=private%2Fvalue"
	pub, _, _ := ed25519.GenerateKey(nil)
	for _, loc := range []string{base + "/", base + "/next", base + "/other" + path, base + strings.Replace(path, tag, "v2", 1), base + path + ".sig", base + "/x/.." + path, "../" + path, base + "/" + path, base + "/%2e" + path, base + "/%2f" + path, base + "/\\" + path, cdn + "/", cdn + "/opaque" + secret, cdn + path + secret + "#fragment", cdn + path + "%zz" + secret, "valid"} {
		calls := 0
		tr := mock(func(r *http.Request) (*http.Response, error) {
			calls++
			resp := response(nil)
			resp.StatusCode = 302
			if loc == "valid" {
				switch calls {
				case 1:
					resp.Header.Set("Location", "https://api.github.com/repos"+path)
				case 2:
					resp.Header.Set("Location", cdn+path+secret)
				case 3:
					if r.URL.RawQuery != secret[1:] || r.Header.Get("Referer") != "" {
						t.Fatal("credentials")
					}
					resp.StatusCode = 200
				case 4:
					if r.URL.Path != path+".sig" {
						t.Fatal("missing next object")
					}
					resp.StatusCode = 400
				}
			} else {
				resp.Header.Set("Location", loc)
			}
			return resp, nil
		})
		_, e := fetch(context.Background(), tr, []ed25519.PublicKey{pub}, tag, current, "linux", "amd64")
		want := 1
		if loc == "valid" {
			want = 4
		}
		if e == nil || strings.Contains(e.Error(), "private") || calls != want {
			t.Fatalf("unexpected result after %d requests", calls)
		}
	}
}
