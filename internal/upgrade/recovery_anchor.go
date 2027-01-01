package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
)

// Domain separator for signed recovery authorization credentials. Every
// signature covers recoveryAuthDomain followed by the canonical JSON payload
// (with Signature and KeyID fields excluded from the signed payload struct).
const recoveryAuthDomain = "daepulse-recovery-auth-v1\n"

// productionRecoveryKeys returns the independently provisioned recovery trust
// anchor. It is intentionally EMPTY until the offline recovery public key is
// separately approved and embedded: an empty recovery anchor fails closed for
// any recovery authorization that relies on a recovery signature.
func productionRecoveryKeys() []ed25519.PublicKey { return []ed25519.PublicKey{} }

var (
	ErrRecoveryAnchorEmpty   = errors.New("production recovery anchor unconfigured (fail-closed)")
	ErrRecoveryOverlap       = errors.New("production signing and recovery anchors must be disjoint (P != R)")
	ErrRecoveryAuthInvalid   = errors.New("invalid recovery authorization credential")
	ErrRecoveryAuthSignature = errors.New("invalid recovery authorization signature")
)

// RecoveryCredential is an offline-signed authorization credential that binds
// a specific recovery operation scope, target hash and nonce/time window.
type RecoveryCredential struct {
	Version   int    `json:"version"`
	KeyID     string `json:"key_id"`
	Scope     string `json:"scope"`
	TargetSHA string `json:"target_sha256"`
	Nonce     string `json:"nonce"`
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
	Signature string `json:"signature"`
}

type recoveryAuthPayload struct {
	Version   int    `json:"version"`
	Scope     string `json:"scope"`
	TargetSHA string `json:"target_sha256"`
	Nonce     string `json:"nonce"`
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
}

var recoveryScopeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func checkAnchorDisjoint(prod, rec []ed25519.PublicKey) error {
	pubSet := map[string]bool{}
	idSet := map[string]bool{}
	for _, k := range prod {
		if len(k) != ed25519.PublicKeySize {
			return ErrRecoveryOverlap
		}
		pubSet[hex.EncodeToString(k)] = true
		idSet[digest(k)] = true
	}
	for _, k := range rec {
		if len(k) != ed25519.PublicKeySize {
			return ErrRecoveryOverlap
		}
		if pubSet[hex.EncodeToString(k)] || idSet[digest(k)] {
			return ErrRecoveryOverlap
		}
	}
	return nil
}

// CheckProductionAnchorSeparation enforces P != R between the embedded
// production release signing anchor and recovery anchor (raw key and key_id).
func CheckProductionAnchorSeparation() error {
	return checkAnchorDisjoint(productionKeys(), productionRecoveryKeys())
}

// CanonicalRecoveryPayload returns the canonical JSON bytes covered by the
// domain-separated Ed25519 signature.
func CanonicalRecoveryPayload(c RecoveryCredential) ([]byte, error) {
	p := recoveryAuthPayload{c.Version, c.Scope, c.TargetSHA, c.Nonce, c.IssuedAt, c.ExpiresAt}
	return json.Marshal(p)
}

// SignRecoveryCredential signs the domain-separated canonical payload. Used by
// offline tooling/tests; the signing key is never stored by the device.
func SignRecoveryCredential(priv ed25519.PrivateKey, c *RecoveryCredential) error {
	if len(priv) != ed25519.PrivateKeySize {
		return ErrRecoveryAuthInvalid
	}
	pub := priv.Public().(ed25519.PublicKey)
	payload, err := CanonicalRecoveryPayload(*c)
	if err != nil {
		return err
	}
	c.KeyID = digest(pub)
	c.Signature = hex.EncodeToString(ed25519.Sign(priv, append([]byte(recoveryAuthDomain), payload...)))
	return nil
}

// ParseRecoveryCredential decodes JSON strictly with DisallowUnknownFields and
// rejects trailing non-whitespace data.
func ParseRecoveryCredential(raw []byte) (RecoveryCredential, error) {
	var c RecoveryCredential
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, ErrRecoveryAuthInvalid
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return c, ErrRecoveryAuthInvalid
	}
	if err := validateRecoveryFields(c); err != nil {
		return c, err
	}
	return c, nil
}

func validateRecoveryFields(c RecoveryCredential) error {
	if c.Version != 1 || !hex64.MatchString(c.KeyID) || !recoveryScopeRE.MatchString(c.Scope) || !hex64.MatchString(c.TargetSHA) || !identifier.MatchString(c.Nonce) || len(c.Signature) != ed25519.SignatureSize*2 {
		return ErrRecoveryAuthInvalid
	}
	issued, e1 := time.Parse(time.RFC3339, c.IssuedAt)
	expires, e2 := time.Parse(time.RFC3339, c.ExpiresAt)
	if e1 != nil || e2 != nil || !expires.After(issued) || expires.Sub(issued) > 24*time.Hour || strings.Contains(c.Scope, "..") {
		return ErrRecoveryAuthInvalid
	}
	return nil
}

// VerifyRecoveryCredential checks P != R disjointness, requires a non-empty
// recovery anchor, and verifies the domain-separated signature against the
// recovery key identified by key_id (never the release signing keys).
func VerifyRecoveryCredential(c RecoveryCredential, rawPayload []byte, now time.Time) error {
	prod, rec := productionKeys(), productionRecoveryKeys()
	return verifyRecoveryWithKeys(prod, rec, c, rawPayload, now)
}

func verifyRecoveryWithKeys(prod, rec []ed25519.PublicKey, c RecoveryCredential, rawPayload []byte, now time.Time) error {
	if err := checkAnchorDisjoint(prod, rec); err != nil {
		return err
	}
	if len(rec) == 0 {
		return ErrRecoveryAnchorEmpty
	}
	if err := validateRecoveryFields(c); err != nil {
		return err
	}
	// Re-serialize canonical payload if rawPayload is nil, else require exact match.
	payload, err := CanonicalRecoveryPayload(c)
	if err != nil || (rawPayload != nil && !bytes.Equal(rawPayload, payload)) {
		return ErrRecoveryAuthInvalid
	}
	issued, _ := time.Parse(time.RFC3339, c.IssuedAt)
	expires, _ := time.Parse(time.RFC3339, c.ExpiresAt)
	if now.Before(issued) || now.After(expires) {
		return ErrRecoveryAuthInvalid
	}
	sig, err := hex.DecodeString(c.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrRecoveryAuthSignature
	}
	var key ed25519.PublicKey
	for _, k := range rec {
		if digest(k) == c.KeyID {
			if key != nil {
				return ErrRecoveryAuthInvalid
			}
			key = k
		}
	}
	if key == nil {
		return ErrRecoveryAuthSignature
	}
	msg := append([]byte(recoveryAuthDomain), payload...)
	if !ed25519.Verify(key, msg, sig) {
		return ErrRecoveryAuthSignature
	}
	// Double-check release signing keys never verify recovery domain messages.
	for _, pk := range prod {
		if ed25519.Verify(pk, msg, sig) && hex.EncodeToString(pk) == hex.EncodeToString(key) {
			return ErrRecoveryOverlap
		}
	}
	return nil
}

// RecoveryKeyID derives the canonical key_id (SHA-256 hex of raw public key).
func RecoveryKeyID(pub []byte) string { sum := sha256.Sum256(pub); return hex.EncodeToString(sum[:]) }
