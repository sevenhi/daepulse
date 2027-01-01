package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Domain separator for signed recovery authorization credentials. Every
// signature covers the ASCII domain (ending in a single LF 0x0a) concatenated
// with the exact, UNREORDERED raw JSON bytes of credential A. Never re-encode
// JSON before verifying or signing.
const recoveryAuthDomain = "daepulse-recovery-auth-v1\n"

const (
	recoveryProduct   = "daepulse"
	recoveryMaxBytes  = 64 << 10
	recoveryMaxStrLen = 512
	recoveryMaxSize   = binaryLimit
)

// productionRecoveryKeys returns the independently provisioned offline recovery
// trust anchor R (32-byte raw Ed25519 public key ONLY; NO private key or seed is
// ever embedded). Distinct and disjoint from release signing key P.
// KEY_ID (SHA-256 of R_PUB): 49ecc92cabd37040fd95a082d71957250e7497148f708b39d862309a231fd961
func productionRecoveryKeys() []ed25519.PublicKey {
	pub, err := hex.DecodeString("ef1f13bc3bfa1b05e38e8c27776a4a115571ee4450c6efeabc5fc184f61fa52b")
	if err != nil || len(pub) != ed25519.PublicKeySize {
		panic("invalid embedded production recovery public key")
	}
	return []ed25519.PublicKey{ed25519.PublicKey(pub)}
}

var (
	ErrRecoveryAnchorEmpty   = errors.New("production recovery anchor unconfigured (fail-closed)")
	ErrRecoveryOverlap       = errors.New("production signing and recovery anchors must be disjoint (P != R)")
	ErrRecoveryAuthInvalid   = errors.New("invalid recovery authorization credential")
	ErrRecoveryAuthSignature = errors.New("invalid recovery authorization signature")
)

// RecoveryCredential is an offline-signed recovery authorization credential A.
// Signatures cover raw_bytes(A) (external 64-byte .sig), never this struct.
type RecoveryCredential struct {
	Schema                int               `json:"schema"`
	Purpose               string            `json:"purpose"`
	KeyID                 string            `json:"key_id"`
	Product               string            `json:"product"`
	OS                    string            `json:"os"`
	Arch                  string            `json:"arch"`
	Version               string            `json:"version"`
	Commit                string            `json:"commit"`
	ReleaseManifestSHA256 string            `json:"release_manifest_sha256"`
	PanelName             string            `json:"panel_name"`
	PanelSHA256           string            `json:"panel_sha256"`
	PanelSize             int64             `json:"panel_size"`
	WebAssets             map[string]string `json:"web_assets"`
}

const recoveryRequiredFields = "schema purpose key_id product os arch version commit release_manifest_sha256 panel_name panel_sha256 panel_size web_assets"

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

// RecoverySigningMessage builds domain || raw_bytes(A) without touching raw.
func RecoverySigningMessage(raw []byte) []byte {
	msg := make([]byte, 0, len(recoveryAuthDomain)+len(raw))
	msg = append(msg, recoveryAuthDomain...)
	msg = append(msg, raw...)
	return msg
}

// SignRecoveryRaw signs raw_bytes(A) with the domain separator and returns the
// raw 64-byte signature for storage as an external .sig file (test/tool helper).
func SignRecoveryRaw(priv ed25519.PrivateKey, raw []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize || len(raw) == 0 || len(raw) > recoveryMaxBytes {
		return nil, ErrRecoveryAuthInvalid
	}
	return ed25519.Sign(priv, RecoverySigningMessage(raw)), nil
}

// strictPrecheckTokens recursively walks a JSON token stream rejecting:
// exact duplicate keys, ToLower-folded duplicate keys, unknown/case-alias keys
// (when allowedKeys is non-nil), null values, empty arrays, non-string/non-finite
// tokens, non-positive or oversized numeric/string lengths where applicable,
// and any non-whitespace trailing content after the single top-level object.
func strictPrecheckTokens(raw []byte, allowedTop map[string]bool) error {
	if !utf8.Valid(raw) || len(raw) == 0 || len(raw) > recoveryMaxBytes {
		return ErrRecoveryAuthInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return ErrRecoveryAuthInvalid
	}
	if err := walkJSONObject(dec, allowedTop); err != nil {
		return ErrRecoveryAuthInvalid
	}
	// After the single closing brace only whitespace may remain.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ErrRecoveryAuthInvalid
	}
	return nil
}

func walkJSONObject(dec *json.Decoder, allowed map[string]bool) error {
	seenExact := map[string]bool{}
	seenFold := map[string]bool{}
	count := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		k, ok := kt.(string)
		if !ok || k == "" || len(k) > recoveryMaxStrLen || strings.TrimSpace(k) != k {
			return errors.New("bad key")
		}
		fold := strings.ToLower(k)
		if seenExact[k] || seenFold[fold] {
			return errors.New("duplicate or folded key")
		}
		if allowed != nil && !allowed[k] {
			return errors.New("unknown or case-alias key")
		}
		seenExact[k] = true
		seenFold[fold] = true
		if err := walkValue(dec, k); err != nil {
			return err
		}
		count++
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || count == 0 {
		return errors.New("unterminated or empty object")
	}
	return nil
}

func walkValue(dec *json.Decoder, key string) error {
	t, err := dec.Token()
	if err != nil || t == nil { // t == nil is JSON null (reject all nulls)
		return errors.New("null or invalid value")
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			allowed := map[string]bool(nil)
			if key == "web_assets" {
				// web_assets keys are validated by validWeb (exact path set & hex64).
				return walkJSONObjectAnyKeys(dec)
			}
			_ = allowed
			return errors.New("nested object not allowed")
		case '[':
			if !dec.More() {
				return errors.New("empty array")
			}
			for dec.More() {
				if err := walkValue(dec, key); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return errors.New("unexpected delimiter")
	case string:
		if v == "" || len(v) > recoveryMaxStrLen || !utf8.ValidString(v) {
			return errors.New("empty or oversized string")
		}
		return nil
	case bool:
		// Boolean fields are not part of credential A schema.
		return errors.New("boolean not allowed")
	case json.Number, float64:
		var f float64
		switch n := v.(type) {
		case json.Number:
			f64, err := n.Float64()
			if err != nil {
				return err
			}
			f = f64
		case float64:
			f = n
		}
		if f <= 0 || f > float64(recoveryMaxSize) {
			return errors.New("non-positive or over-limit number")
		}
		return nil
	}
	return errors.New("unsupported token type")
}

func walkJSONObjectAnyKeys(dec *json.Decoder) error {
	seenExact := map[string]bool{}
	seenFold := map[string]bool{}
	count := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		k, ok := kt.(string)
		if !ok || k == "" || len(k) > 256 {
			return errors.New("bad web asset key")
		}
		if seenExact[k] || seenFold[strings.ToLower(k)] {
			return errors.New("duplicate web asset key")
		}
		seenExact[k] = true
		seenFold[strings.ToLower(k)] = true
		vt, err := dec.Token()
		if err != nil {
			return err
		}
		vs, ok := vt.(string)
		if !ok || vs == "" || !hex64.MatchString(vs) {
			return errors.New("bad web asset digest")
		}
		count++
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || count == 0 {
		return errors.New("empty or unterminated web_assets")
	}
	return nil
}

// ParseRecoveryCredential strictly validates raw_bytes(A) and returns typed
// fields. The signature is NEVER part of A and is NOT re-encoded.
func ParseRecoveryCredential(raw []byte) (RecoveryCredential, error) {
	var c RecoveryCredential
	allowed := map[string]bool{}
	for _, k := range strings.Fields(recoveryRequiredFields) {
		allowed[k] = true
	}
	if err := strictPrecheckTokens(raw, allowed); err != nil {
		return c, err
	}
	// exactObject additionally enforces the exact key set (manifest helper).
	fields, err := exactObject(raw, recoveryRequiredFields)
	if err != nil || !validWeb(fields["web_assets"]) {
		return c, ErrRecoveryAuthInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return RecoveryCredential{}, ErrRecoveryAuthInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return RecoveryCredential{}, ErrRecoveryAuthInvalid
	}
	if err := validateRecoveryFields(c); err != nil {
		return RecoveryCredential{}, err
	}
	return c, nil
}

func validateRecoveryFields(c RecoveryCredential) error {
	if c.Schema != 1 || c.Purpose != "recovery" ||
		!hex64.MatchString(c.KeyID) ||
		c.Product != recoveryProduct ||
		c.OS != "linux" || c.Arch != "arm64" ||
		c.Version == "" || len(c.Version) > 64 || !safeName.MatchString(c.Version) ||
		!hex40.MatchString(c.Commit) ||
		!hex64.MatchString(c.ReleaseManifestSHA256) ||
		c.PanelName == "" || len(c.PanelName) > 128 || !safeName.MatchString(c.PanelName) || strings.Contains(c.PanelName, "..") ||
		!hex64.MatchString(c.PanelSHA256) ||
		c.PanelSize <= 0 || c.PanelSize > recoveryMaxSize {
		return ErrRecoveryAuthInvalid
	}
	webRaw, err := json.Marshal(c.WebAssets)
	if err != nil || len(webRaw) == 0 || !validWeb(webRaw) {
		return ErrRecoveryAuthInvalid
	}
	return nil
}

// VerifyRecoveryCredential verifies a signed credential A against the embedded
// recovery trust anchor using external raw 64-byte signature sig and the exact
// original raw bytes of A. Fails closed if productionRecoveryKeys() is empty.
func VerifyRecoveryCredential(raw, sig []byte) (RecoveryCredential, error) {
	return verifyRecoveryWithKeys(productionKeys(), productionRecoveryKeys(), raw, sig)
}

func verifyRecoveryWithKeys(prod, rec []ed25519.PublicKey, raw, sig []byte) (RecoveryCredential, error) {
	if err := checkAnchorDisjoint(prod, rec); err != nil {
		return RecoveryCredential{}, err
	}
	if len(rec) == 0 {
		return RecoveryCredential{}, ErrRecoveryAnchorEmpty
	}
	if len(sig) != ed25519.SignatureSize {
		return RecoveryCredential{}, ErrRecoveryAuthSignature
	}
	c, err := ParseRecoveryCredential(raw)
	if err != nil {
		return RecoveryCredential{}, err
	}
	var key ed25519.PublicKey
	for _, k := range rec {
		if len(k) != ed25519.PublicKeySize || digest(k) != c.KeyID {
			continue
		}
		if key != nil {
			return RecoveryCredential{}, ErrRecoveryAuthInvalid
		}
		key = k
	}
	if key == nil {
		return RecoveryCredential{}, ErrRecoveryAuthSignature
	}
	// NEVER re-marshal c: verify directly over domain || raw_bytes(A).
	msg := RecoverySigningMessage(raw)
	if !ed25519.Verify(key, msg, sig) {
		return RecoveryCredential{}, ErrRecoveryAuthSignature
	}
	// Double-check release signing anchor never accepts recovery credentials.
	for _, pk := range prod {
		if bytes.Equal(pk, key) {
			return RecoveryCredential{}, ErrRecoveryOverlap
		}
	}
	return c, nil
}

// RecoveryKeyID derives the canonical key_id (SHA-256 hex of raw public key).
func RecoveryKeyID(pub []byte) string { sum := sha256.Sum256(pub); return hex.EncodeToString(sum[:]) }
