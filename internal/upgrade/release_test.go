package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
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
