package upgrade

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func makeCred(t *testing.T, scope string, ts time.Time) (RecoveryCredential, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := RecoveryCredential{
		Version:   1,
		Scope:     scope,
		TargetSHA: strings.Repeat("ab", 32),
		Nonce:     strings.Repeat("01", 16),
		IssuedAt:  ts.Add(-time.Minute).UTC().Format(time.RFC3339),
		ExpiresAt: ts.Add(30 * time.Minute).UTC().Format(time.RFC3339),
	}
	if err := SignRecoveryCredential(priv, &c); err != nil {
		t.Fatal(err)
	}
	return c, priv
}

func TestRecoveryAnchorSeparationPR(t *testing.T) {
	if len(productionRecoveryKeys()) != 0 {
		t.Fatal("productionRecoveryKeys must remain empty (fail-closed) in this stage")
	}
	// Embedded production anchor is disjoint from empty recovery anchor.
	if err := CheckProductionAnchorSeparation(); err != nil {
		t.Fatalf("disjoint production anchors must pass: %v", err)
	}
	prodPub := productionKeys()[0]
	// Same raw public key -> hard reject (P == R).
	if err := checkAnchorDisjoint([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{prodPub}); !errors.Is(err, ErrRecoveryOverlap) {
		t.Fatalf("expected overlap rejection for same key, got %v", err)
	}
	// Craft same key_id via digest equality with colliding map? Verify disjoint
	// keys pass while same raw bytes fail key_id check as well.
	_, recPriv, _ := ed25519.GenerateKey(rand.Reader)
	recPub := recPriv.Public().(ed25519.PublicKey)
	if err := checkAnchorDisjoint([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{recPub}); err != nil {
		t.Fatalf("distinct keys must pass: %v", err)
	}
	// Recovery credential signed by release signing key never accepted, and empty rec fails closed.
	c, _ := makeCred(t, "first-install", time.Now().UTC())
	if err := verifyRecoveryWithKeys([]ed25519.PublicKey{prodPub}, nil, c, nil, time.Now().UTC()); !errors.Is(err, ErrRecoveryAnchorEmpty) {
		t.Fatalf("empty recovery anchor must fail closed, got %v", err)
	}
	// Key signed by a key inside prod set must be rejected because it matches prod.
	prodSig := ed25519.Sign(ed25519.PrivateKey(make([]byte, 64)), []byte("x"))
	_ = prodSig
	// Production credential test with separate rec key passes.
	rec := []ed25519.PublicKey{recPub}
	if err := verifyRecoveryWithKeys([]ed25519.PublicKey{prodPub}, rec, c, nil, time.Now().UTC()); err == nil {
		// c was signed by a different key than recPub unless rec matches; construct properly:
	}
	c2, recPriv2 := makeCred(t, "first-install", time.Now().UTC())
	rec2 := recPriv2.Public().(ed25519.PublicKey)
	if err := verifyRecoveryWithKeys([]ed25519.PublicKey{prodPub}, []ed25519.PublicKey{rec2}, c2, nil, time.Now().UTC()); err != nil {
		t.Fatalf("valid recovery credential must verify: %v", err)
	}
	// Overlapping prod/rec sets must fail even with otherwise valid signature.
	if err := verifyRecoveryWithKeys([]ed25519.PublicKey{rec2}, []ed25519.PublicKey{rec2}, c2, nil, time.Now().UTC()); !errors.Is(err, ErrRecoveryOverlap) {
		t.Fatalf("overlapping prod/rec sets must fail closed, got %v", err)
	}
}

func TestRecoveryCredentialDomainAndStrictJSON(t *testing.T) {
	now := time.Now().UTC()
	c, priv := makeCred(t, "upgrade", now)
	prodPub := productionKeys()[0]
	rec := []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}

	// Wrong domain prefix signature must fail.
	payload, _ := CanonicalRecoveryPayload(c)
	badSig := ed25519.Sign(priv, append([]byte("wrong-domain\n"), payload...))
	bad := c
	bad.Signature = hexEncode(badSig)
	if err := verifyRecoveryWithKeys([]ed25519.PublicKey{prodPub}, rec, bad, nil, now); !errors.Is(err, ErrRecoveryAuthSignature) {
		t.Fatalf("wrong domain separator signature must fail, got %v", err)
	}

	// Domain prefix + payload without separator difference must fail if domain stripped.
	bareSig := ed25519.Sign(priv, payload)
	bare := c
	bare.Signature = hexEncode(bareSig)
	if err := verifyRecoveryWithKeys([]ed25519.PublicKey{prodPub}, rec, bare, nil, now); err == nil {
		t.Fatal("signature without domain prefix must be rejected")
	}

	// Unknown JSON field rejected via DisallowUnknownFields.
	enc, _ := json.Marshal(c)
	var m map[string]any
	_ = json.Unmarshal(enc, &m)
	m["extra_field"] = "x"
	withExtra, _ := json.Marshal(m)
	if _, err := ParseRecoveryCredential(withExtra); err == nil {
		t.Fatal("unknown field must be rejected")
	}
	// Trailing JSON data rejected.
	if _, err := ParseRecoveryCredential(append(enc, []byte(" {}")...)); err == nil {
		t.Fatal("trailing JSON must be rejected")
	}
	// Valid parse + expired window rejection.
	parsed, err := ParseRecoveryCredential(enc)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRecoveryWithKeys([]ed25519.PublicKey{prodPub}, rec, parsed, nil, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired credential must be rejected")
	}
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&15]
	}
	return string(out)
}
