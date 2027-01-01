package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	const wantRHex = "ef1f13bc3bfa1b05e38e8c27776a4a115571ee4450c6efeabc5fc184f61fa52b"
	const wantRKeyID = "49ecc92cabd37040fd95a082d71957250e7497148f708b39d862309a231fd961"
	const wantPKeyID = "cb56dab67cecfd15eb1ffacba37ac6f495d2784083219f506c60730575d3a4fc"
	recs := productionRecoveryKeys()
	if len(recs) != 1 || len(recs[0]) != 32 {
		t.Fatalf("productionRecoveryKeys must contain exactly one 32-byte key, got %d", len(recs))
	}
	if hex.EncodeToString(recs[0]) != wantRHex {
		t.Fatalf("R public key mismatch: got %x", recs[0])
	}
	if sum := sha256.Sum256(recs[0]); hex.EncodeToString(sum[:]) != wantRKeyID || RecoveryKeyID(recs[0]) != wantRKeyID {
		t.Fatalf("R_KEY_ID mismatch: sha256=%x", sum)
	}
	if err := CheckProductionAnchorSeparation(); err != nil {
		t.Fatalf("disjoint production anchors P and R must pass separation: %v", err)
	}
	prodPub := productionKeys()[0]
	pSum := sha256.Sum256(prodPub)
	if hex.EncodeToString(pSum[:]) != wantPKeyID {
		t.Fatalf("P_KEY_ID unexpected: %x", pSum)
	}
	// Strict P != R mutual exclusion: neither bytes nor key_id may match.
	if bytes.Equal(prodPub, recs[0]) || digest(prodPub) == digest(recs[0]) {
		t.Fatal("P and R must be strictly distinct in both key bytes and KEY_ID")
	}
	// Empty recovery anchor STILL fails closed when explicitly passed (parameter-level fail-closed).
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw := makeRawCredentialA(t, priv)
	sig, err := SignRecoveryRaw(priv, raw)
	if err != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("sign raw failed: %v", err)
	}
	if _, err := verifyRecoveryWithKeys(productionKeys(), nil, raw, sig); !errors.Is(err, ErrRecoveryAnchorEmpty) {
		t.Fatalf("empty recovery anchor passed explicitly must fail closed with ErrRecoveryAnchorEmpty, got %v", err)
	}
	// Valid production anchor: unknown/ephemeral signer fails closed under VerifyRecoveryCredential.
	if _, err := VerifyRecoveryCredential(raw, sig); !errors.Is(err, ErrRecoveryAuthSignature) && !errors.Is(err, ErrRecoveryAuthInvalid) {
		t.Fatalf("untrusted signer must fail closed against production R anchor, got %v", err)
	}
	// P/R swap: overlap must reject.
	if err := checkAnchorDisjoint([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{prodPub}); !errors.Is(err, ErrRecoveryOverlap) {
		t.Fatalf("expected overlap rejection for same key, got %v", err)
	}
}

func TestRecoveryProductionAnchorCrossImpersonationPR(t *testing.T) {
	recs := productionRecoveryKeys()
	prods := productionKeys()
	rID := RecoveryKeyID(recs[0])

	// 1. Attacker with P's role (simulated by an external key not in R) signs A claiming
	//    R_KEY_ID or P key_id -> production VerifyRecoveryCredential hard-rejects.
	_, pSimPriv, _ := ed25519.GenerateKey(rand.Reader)
	rawP := makeRawCredentialA(t, pSimPriv) // key_id = attacker key hash
	sigP, err := SignRecoveryRaw(pSimPriv, rawP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecoveryCredential(rawP, sigP); err == nil {
		t.Fatal("P-role (non-R) signature on A must be rejected by production R anchor")
	}
	// Even if attacker sets A's key_id field to R_KEY_ID with non-R signature, reject.
	rawFakeRID := makeRawCredentialAWithKeyID(t, rID)
	sigFakeR, err := SignRecoveryRaw(pSimPriv, rawFakeRID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecoveryCredential(rawFakeRID, sigFakeR); err == nil {
		t.Fatal("non-R private key signing A with key_id=R_KEY_ID must be rejected (key_id must match pub hash)")
	}
	// key_id mismatch directly rejected by verifyRecoveryWithKeys with R in trust set.
	if _, err := verifyRecoveryWithKeys(prods, recs, rawFakeRID, sigFakeR); err == nil {
		t.Fatal("key_id R_KEY_ID must not be trusted without matching public key hash and signature")
	}

	// 2. R private key role signing release manifest M via manifest.go verify():
	//    we cannot use R's offline private key (never in repo); test both directions:
	//    (a) actual production P keys table rejects a manifest signed by simulated R priv
	//        whose key_id equals real R_KEY_ID? verify() requires digest(pub)==hint.ID, so
	//        to bind R_KEY_ID to a signer we verify with verify() using R pub as table and
	//        a signature produced by non-R key -> hard reject ("invalid release signature").
	// Full schema_version=2 manifest fixture passing parse()/validWeb() format
	// checks so verify() reaches signature verification (fails BEFORE parse()).
	fullManifest := func(keyID string) []byte {
		h := strings.Repeat("a", 64)
		web := fmt.Sprintf(`{"/":"%s","/assets/app.js":"%s"}`, strings.Repeat("b", 64), h)
		m := fmt.Sprintf(`{"schema_version":2,"repo":"sevenhi/daepulse","tag":"v0.4.0","version":"0.4.0","commit":"%s","published_at":"2026-12-28T08:00:00Z","web_assets_sha256":%s,"assets":[{"name":"daepulse-linux-arm64","os":"linux","arch":"arm64","size":1024,"sha256":"%s"},{"name":"daepulse-linux-amd64","os":"linux","arch":"amd64","size":1024,"sha256":"%s"}],"key_id":"%s"}`,
			strings.Repeat("c", 40), web, strings.Repeat("d", 64), strings.Repeat("e", 64), keyID)
		// Sanity: if signed with its matching key, the fixture itself passes verify().
		return []byte(m)
	}
	rawM := fullManifest(rID)
	// Verify fixture completeness: R's pubkey is in recs, a signature by non-R key
	// must fail specifically with "invalid release signature", NOT a format error.
	forgedSig := make([]byte, ed25519.SignatureSize)
	_, rndPriv, _ := ed25519.GenerateKey(rand.Reader)
	forgedSig = ed25519.Sign(rndPriv, rawM)
	if _, _, err := verify(recs, rawM, forgedSig, "v0.4.0", "0.3.1", "arm64"); err == nil ||
		!strings.Contains(err.Error(), "invalid release signature") {
		t.Fatalf("manifest M with key_id=R_KEY_ID signed by non-R key must fail signature verification, got %v", err)
	}
	// Same fixture signed by a key that is NOT in recs (and signed by rndPriv whose
	// key_id does not match) fails key lookup -> also "invalid release signature".
	// Simulated R-role private key (not P) signing M for P's key_id also fails verify().
	pID := RecoveryKeyID(prods[0])
	rawM2 := fullManifest(pID)
	sigSimR := ed25519.Sign(rndPriv, rawM2)
	if _, _, err := verify(prods, rawM2, sigSimR, "v0.4.0", "0.3.1", "arm64"); err == nil ||
		!strings.Contains(err.Error(), "invalid release signature") {
		t.Fatalf("manifest M with key_id=P_KEY_ID signed by non-P key must fail signature verification, got %v", err)
	}
	// Positive fixture control: signed by rndPriv with its own key_id, verify()
	// with [pubOf(rndPriv)] passes parse() + signature completely, proving the
	// fixture is format-complete and only the signer/key binding fails above.
	otherPub := rndPriv.Public().(ed25519.PublicKey)
	rawSelf := fullManifest(RecoveryKeyID(otherPub))
	sigSelf := ed25519.Sign(rndPriv, rawSelf)
	if _, _, err := verify([]ed25519.PublicKey{otherPub}, rawSelf, sigSelf, "v0.4.0", "0.3.1", "arm64"); err != nil {
		t.Fatalf("complete manifest fixture must pass format+signature verify with matching key: %v", err)
	}
	// Also VerifyRelease production path rejects R-role/random key manifest.
	if err := VerifyRelease(rawM, forgedSig, "v0.4.0"); err == nil ||
		!strings.Contains(err.Error(), "invalid release signature") {
		t.Fatalf("VerifyRelease production must reject manifest claiming R_KEY_ID with signature error, got %v", err)
	}

	// 3. P public key is NOT inside R trust set.
	for _, rk := range recs {
		if bytes.Equal(rk, prods[0]) {
			t.Fatal("P public key must not be in R trust set")
		}
	}
}

func makeRawCredentialAWithKeyID(t *testing.T, keyID string) []byte {
	t.Helper()
	raw := makeRawCredentialA(t, ed25519.NewKeyFromSeed(make([]byte, 32)))
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["key_id"] = keyID
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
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
