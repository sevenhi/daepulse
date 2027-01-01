package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func makeRawCredentialA(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	m := map[string]any{
		"schema":                  1,
		"purpose":                 "recovery",
		"key_id":                  RecoveryKeyID(priv.Public().(ed25519.PublicKey)),
		"product":                 "daepulse",
		"os":                      "linux",
		"arch":                    "arm64",
		"version":                 "0.4.0",
		"commit":                  strings.Repeat("a", 40),
		"release_manifest_sha256": strings.Repeat("b", 64),
		"panel_name":              "daepulse-linux-arm64",
		"panel_sha256":            strings.Repeat("c", 64),
		"panel_size":              4096,
		"web_assets": map[string]string{
			"/":            strings.Repeat("1", 64),
			"/icon.svg":    strings.Repeat("2", 64),
			"/assets/a.js": strings.Repeat("3", 64),
		},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRecoveryAnchorSeparationPR(t *testing.T) {
	if len(productionRecoveryKeys()) != 0 {
		t.Fatal("productionRecoveryKeys must remain empty (fail-closed) in this stage")
	}
	if err := CheckProductionAnchorSeparation(); err != nil {
		t.Fatalf("disjoint production anchors must pass: %v", err)
	}
	prodPub := productionKeys()[0]
	if err := checkAnchorDisjoint([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{prodPub}); !errors.Is(err, ErrRecoveryOverlap) {
		t.Fatalf("expected overlap rejection for same key, got %v", err)
	}
	_, recPriv, _ := ed25519.GenerateKey(rand.Reader)
	recPub := recPriv.Public().(ed25519.PublicKey)
	if err := checkAnchorDisjoint([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{recPub}); err != nil {
		t.Fatalf("distinct keys must pass: %v", err)
	}
	// Empty production recovery anchor fails closed on verify regardless of valid sig.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw := makeRawCredentialA(t, priv)
	sig, err := SignRecoveryRaw(priv, raw)
	if err != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("sign raw failed: %v", err)
	}
	if _, err := VerifyRecoveryCredential(raw, sig); !errors.Is(err, ErrRecoveryAnchorEmpty) {
		t.Fatalf("empty production recovery anchor must fail closed, got %v", err)
	}
	// P/R swap: signing with prod key and putting key in rec overlap must reject.
	if _, err := verifyRecoveryWithKeys([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{prodPub}, raw, sig); !errors.Is(err, ErrRecoveryOverlap) {
		t.Fatalf("P==R overlap must fail with ErrRecoveryOverlap, got %v", err)
	}
}

func TestRecoveryCredentialRawBytesDomainAndStrictJSON(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	rec := []ed25519.PublicKey{pub}
	raw := makeRawCredentialA(t, priv)
	sig, err := SignRecoveryRaw(priv, raw)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Exact raw bytes verify OK (not re-marshalled).
	c, err := verifyRecoveryWithKeys(nil, rec, raw, sig)
	if err != nil || c.Purpose != "recovery" || c.Schema != 1 {
		t.Fatalf("valid raw A must verify, got %v", err)
	}
	// 2. Any added whitespace changes raw bytes -> verification of raw must FAIL
	// (even though JSON is semantically identical and re-encoding would produce same).
	withSpace := append([]byte("  "), raw...)
	withSpace = append(withSpace, '\n')
	if _, err := verifyRecoveryWithKeys(nil, rec, withSpace, sig); !errors.Is(err, ErrRecoveryAuthSignature) {
		t.Fatalf("whitespace-modified raw must fail signature check on raw bytes, got %v", err)
	}
	// Re-encoding c via json.Marshal proves canonical re-marshal != original formatting:
	// verify domain||raw succeeds ONLY for exact original bytes.
	indented := bytes.Replace(raw, []byte(`"schema":1`), []byte(`"schema": 1`), 1)
	if _, err := verifyRecoveryWithKeys(nil, rec, indented, sig); !errors.Is(err, ErrRecoveryAuthSignature) {
		t.Fatalf("inserted space inside JSON must fail raw-byte signature, got %v", err)
	}
	// Re-encoding c to compact JSON and verifying indented sig must fail (never re-encode).
	cJSON, _ := json.Marshal(c)
	if bytes.Equal(cJSON, indented) {
		t.Fatal("test fixture expected indented != compact re-marshal")
	}
	if _, err := verifyRecoveryWithKeys(nil, rec, indented, sig); err == nil {
		t.Fatal("re-encoded JSON path would wrongly verify; must verify raw only")
	}

	// 3. Wrong domain / missing trailing LF.
	noLF := ed25519.Sign(priv, append([]byte("daepulse-recovery-auth-v1"), raw...))
	wrongDomain := ed25519.Sign(priv, append([]byte("daepulse-release-auth-v1\n"), raw...))
	if _, err := verifyRecoveryWithKeys(nil, rec, raw, noLF); !errors.Is(err, ErrRecoveryAuthSignature) {
		t.Fatalf("domain without LF must be rejected: %v", err)
	}
	if _, err := verifyRecoveryWithKeys(nil, rec, raw, wrongDomain); !errors.Is(err, ErrRecoveryAuthSignature) {
		t.Fatalf("wrong domain must be rejected: %v", err)
	}

	// 4. Wrong length .sig (63 or 65 or hex-encoded 128).
	for _, n := range []int{0, 63, 65, 128} {
		if _, err := verifyRecoveryWithKeys(nil, rec, raw, make([]byte, n)); !errors.Is(err, ErrRecoveryAuthSignature) {
			t.Fatalf("sig len %d must be rejected with ErrRecoveryAuthSignature, got %v", n, err)
		}
	}

	// 5. Strict JSON token precheck cases.
	replaceField := func(old, new string) []byte {
		s := strings.Replace(string(raw), old, new, 1)
		if s == string(raw) {
			t.Fatalf("replacement %q did not match fixture", old)
		}
		return []byte(s)
	}
	cases := map[string][]byte{
		"malformed-json":      []byte(`{"schema":1,`),
		"non-utf8":            append([]byte(`{"schema":"`), append([]byte{0xff}, []byte(`"}`)...)...),
		"exact-dup-key":       replaceField(`"schema":1`, `"schema":1,"schema":1`),
		"case-fold-dup-key":   replaceField(`"schema":1`, `"schema":1,"SCHEMA":1`),
		"case-alias-key":      replaceField(`"schema":1`, `"Schema":1`),
		"unknown-key":         replaceField(`"schema":1`, `"extra":1,"schema":1`),
		"missing-key":         []byte(`{"schema":1}`),
		"null-required":       replaceField(`"purpose":"recovery"`, `"purpose":null`),
		"null-web-asset":      replaceField(`"web_assets":{`, `"web_assets":null,"dummy_x":{`), // fails anyway
		"empty-array":         replaceField(`"product":"daepulse"`, `"product":[]`),
		"zero-panel-size":     replaceField(`"panel_size":4096`, `"panel_size":0`),
		"negative-size":       replaceField(`"panel_size":4096`, `"panel_size":-5`),
		"oversized-number":    replaceField(`"panel_size":4096`, `"panel_size":99999999999`),
		"trailing-garbage":    append(append([]byte{}, raw...), []byte(` {}`)...),
		"trailing-second-obj": append(append([]byte{}, raw...), []byte(`{"a":1}`)...),
		"empty-array-root":    []byte(`[]`),
		"short-commit":        replaceField(strings.Repeat("a", 40), strings.Repeat("a", 39)),
		"bad-panel-name":      replaceField(`"daepulse-linux-arm64"`, `"../evil"`),
	}
	// Exact empty web_assets object rejected by validWeb.
	emptyWebStart := strings.Index(string(raw), `"web_assets":{`)
	emptyWebEnd := strings.Index(string(raw), `},"panel_`)
	_ = emptyWebEnd
	cases["empty-web-assets"] = []byte(`{"schema":1,"purpose":"recovery","key_id":"` + strings.Repeat("a", 64) + `","product":"daepulse","os":"linux","arch":"arm64","version":"0.4.0","commit":"` + strings.Repeat("a", 40) + `","release_manifest_sha256":"` + strings.Repeat("b", 64) + `","panel_name":"p","panel_sha256":"` + strings.Repeat("c", 64) + `","panel_size":10,"web_assets":{}}`)
	_ = emptyWebStart

	for name, badRaw := range cases {
		badSig, _ := SignRecoveryRaw(priv, badRaw)
		if _, err := ParseRecoveryCredential(badRaw); !errors.Is(err, ErrRecoveryAuthInvalid) {
			t.Fatalf("%s: ParseRecoveryCredential must reject with ErrRecoveryAuthInvalid, got %v", name, err)
		}
		if _, err := verifyRecoveryWithKeys(nil, rec, badRaw, badSig); err == nil {
			t.Fatalf("%s: verifyRecoveryWithKeys must reject even with matching sig", name)
		}
	}
}
