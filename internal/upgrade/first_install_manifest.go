package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// Canonical domain separator for the first-install (mt6000-material) manifest F.
// Signatures cover ASCII FirstInstallDomain (ending in one LF 0x0a) concatenated
// with the exact, unmodified raw JSON bytes of F. Never re-encode JSON before
// verifying or signing.
const FirstInstallDomain = "daepulse-first-install-v1\n"

const (
	FirstInstallManifestName       = "first-install-manifest.json"
	FirstInstallSignatureName      = "first-install-manifest.json.sig"
	FirstInstallReceiptName        = "receipt.json"
	RecoveryAuthName               = "recovery-auth.json"
	RecoveryAuthSignatureName      = "recovery-auth.json.sig"
	ReleaseManifestName            = "release-manifest.json"
	ReleaseManifestSignatureName   = "release-manifest.json.sig"
	ReleaseSHA256SUMSName          = "SHA256SUMS"
	FirstInstallSchema             = 1
	FirstInstallPurpose            = "first-install"
	FirstInstallProduct            = "daepulse"
	FirstInstallOS                 = "linux"
	FirstInstallArch               = "arm64"
	FirstInstallPanelName          = "daepulse-linux-arm64"
	FirstInstallPanelTargetPath    = "/usr/bin/daepulse"
	FirstInstallPanelMode          = "0755"
	FirstInstallScopeDeviceSystem  = "device_system"
	FirstInstallScopeDeviceBatch   = "device_batch"
	FirstInstallScopeOperatorBatch = "operator_batch"
	ReleaseReceiptSchema           = 1
	ReleaseReceiptKind             = "mt6000-material-receipt"
	firstInstallMaxBytes           = recoveryMaxBytes
	firstInstallMaxStringBytes     = 512
	firstInstallFirstInstallPath   = "/etc/daepulse/first-install/<install_id>/daepulse-first-install"
	firstInstallScriptTargetPath   = "ops/mt6000-first-install"
	firstInstallUpgraderTarget     = "/usr/libexec/daepulse-upgrader"
	firstInstallInitTarget         = "/etc/init.d/daepulse-upgrader"
	firstInstallRequiredFields     = "schema purpose key_id product os arch version commit release_manifest_sha256 recovery_auth_sha256 receipt_sha256 files"
	firstInstallFileRequiredField  = "name sha256 size target_path mode scope"
	releaseReceiptRequiredFields   = "schema kind tag commit assets"
	releaseReceiptAssetFields      = "name sha256 size"
)

var (
	ErrFirstInstallInvalid   = errors.New("invalid first-install manifest")
	ErrFirstInstallSignature = errors.New("invalid first-install signature")
)

// FirstInstallFileSpec fixes the exact F.files mapping (name -> target path,
// mode, scope) in exact filename-sorted order. No prefix wildcards are allowed.
type FirstInstallFileSpec struct {
	Name       string
	TargetPath string
	Mode       string
	Scope      string
}

// firstInstallSpecs is sorted by exact filename bytes:
// daepulse-first-install-linux-arm64 < daepulse-linux-arm64
// < daepulse-upgrader-linux-arm64 < daepulse-upgrader.init
// < mt6000-first-install.
var firstInstallSpecs = []FirstInstallFileSpec{
	{Name: "daepulse-first-install-linux-arm64", TargetPath: firstInstallFirstInstallPath, Mode: "0700", Scope: FirstInstallScopeDeviceBatch},
	{Name: "daepulse-linux-arm64", TargetPath: FirstInstallPanelTargetPath, Mode: FirstInstallPanelMode, Scope: FirstInstallScopeDeviceSystem},
	{Name: "daepulse-upgrader-linux-arm64", TargetPath: firstInstallUpgraderTarget, Mode: "0755", Scope: FirstInstallScopeDeviceSystem},
	{Name: "daepulse-upgrader.init", TargetPath: firstInstallInitTarget, Mode: "0755", Scope: FirstInstallScopeDeviceSystem},
	{Name: "mt6000-first-install", TargetPath: firstInstallScriptTargetPath, Mode: "0700", Scope: FirstInstallScopeOperatorBatch},
}

var firstInstallFileNames = func() []string {
	out := make([]string, 0, len(firstInstallSpecs))
	for _, s := range firstInstallSpecs {
		out = append(out, s.Name)
	}
	return out
}()

var (
	legacyBuildNames  = []string{"daepulse-linux-amd64", "daepulse-linux-arm64", ReleaseManifestName, ReleaseSHA256SUMSName}
	firstInstallNames = []string{
		"daepulse-upgrader-linux-arm64",
		"daepulse-upgrader.init",
		"daepulse-first-install-linux-arm64",
		"mt6000-first-install",
	}
	offlineReturnNames = []string{
		ReleaseManifestSignatureName,
		FirstInstallManifestName,
		FirstInstallSignatureName,
		RecoveryAuthName,
		RecoveryAuthSignatureName,
	}
)

// LegacyBuildAssetNames returns the original 4 build names (set B).
func LegacyBuildAssetNames() []string { return slices.Clone(legacyBuildNames) }

// FirstInstallAssetNames returns the exact 4 X asset names.
func FirstInstallAssetNames() []string { return slices.Clone(firstInstallNames) }

// FirstInstallFileSpecs returns the exact 5 F.files target path/mode/scope
// specifications in exact filename-sorted order.
func FirstInstallFileSpecs() []FirstInstallFileSpec { return slices.Clone(firstInstallSpecs) }

// FirstInstallFileNames returns the exact 5 F.files names in required sorted order.
func FirstInstallFileNames() []string { return slices.Clone(firstInstallFileNames) }

// BuildArtifactAssetNames returns the exact 8 build artifact names (B + X).
func BuildArtifactAssetNames() []string {
	out := slices.Clone(legacyBuildNames)
	return append(out, firstInstallNames...)
}

// OfflineReturnAssetNames returns the exact 5 offline-returned names.
func OfflineReturnAssetNames() []string { return slices.Clone(offlineReturnNames) }

// FinalReleaseAssetNames returns the exact 13 published release asset names (B + X + 5).
func FinalReleaseAssetNames() []string {
	out := BuildArtifactAssetNames()
	return append(out, offlineReturnNames...)
}

// FirstInstallFile is one sorted entry recorded in F.files (exact 6 fields).
type FirstInstallFile struct {
	Name       string `json:"name"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	TargetPath string `json:"target_path"`
	Mode       string `json:"mode"`
	Scope      string `json:"scope"`
}

// FirstInstallManifest is the strict schema of first-install-manifest.json (F).
// Signatures cover raw bytes of F, never a re-encoding of this struct.
type FirstInstallManifest struct {
	Schema                int                `json:"schema"`
	Purpose               string             `json:"purpose"`
	KeyID                 string             `json:"key_id"`
	Product               string             `json:"product"`
	OS                    string             `json:"os"`
	Arch                  string             `json:"arch"`
	Version               string             `json:"version"`
	Commit                string             `json:"commit"`
	ReleaseManifestSHA256 string             `json:"release_manifest_sha256"`
	RecoveryAuthSHA256    string             `json:"recovery_auth_sha256"`
	ReceiptSHA256         string             `json:"receipt_sha256"`
	Files                 []FirstInstallFile `json:"files"`
}

// FirstInstallSigningMessage builds FirstInstallDomain || raw_bytes(F) without
// modifying raw.
func FirstInstallSigningMessage(raw []byte) []byte {
	msg := make([]byte, 0, len(FirstInstallDomain)+len(raw))
	msg = append(msg, FirstInstallDomain...)
	msg = append(msg, raw...)
	return msg
}

// SignFirstInstallRaw signs raw_bytes(F) with the domain separator and returns
// the raw 64-byte signature for storage as an external .sig file.
func SignFirstInstallRaw(priv ed25519.PrivateKey, raw []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize || len(raw) == 0 || len(raw) > firstInstallMaxBytes {
		return nil, ErrFirstInstallInvalid
	}
	return ed25519.Sign(priv, FirstInstallSigningMessage(raw)), nil
}

// strictPrecheckFirstInstallTokens walks the JSON token stream before typed
// decoding, mirroring strictPrecheckTokens (recovery_anchor.go) with an explicit
// nested schema for F.files: exact lowercase keys only, exact + ToLower-folded
// duplicate rejection, non-null values, non-empty maximal 4-object files array,
// positive bounded numbers, and only whitespace to io.EOF after the single
// top-level object.
func strictPrecheckFirstInstallTokens(raw []byte) error {
	if !utf8.Valid(raw) || len(raw) == 0 || len(raw) > firstInstallMaxBytes {
		return ErrFirstInstallInvalid
	}
	top := map[string]bool{}
	for _, k := range strings.Fields(firstInstallRequiredFields) {
		top[k] = true
	}
	file := map[string]bool{}
	for _, k := range strings.Fields(firstInstallFileRequiredField) {
		file[k] = true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return ErrFirstInstallInvalid
	}
	if err := walkFirstInstallTop(dec, top, file); err != nil {
		return ErrFirstInstallInvalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ErrFirstInstallInvalid
	}
	return nil
}

func walkFirstInstallTop(dec *json.Decoder, allowed, fileAllowed map[string]bool) error {
	seenExact := map[string]bool{}
	seenFold := map[string]bool{}
	count := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		k, ok := kt.(string)
		if !ok || k == "" || len(k) > firstInstallMaxStringBytes || strings.TrimSpace(k) != k {
			return ErrFirstInstallInvalid
		}
		fold := strings.ToLower(k)
		if seenExact[k] || seenFold[fold] || !allowed[k] {
			return ErrFirstInstallInvalid
		}
		seenExact[k] = true
		seenFold[fold] = true
		if k == "files" {
			if err := walkFirstInstallFiles(dec, fileAllowed); err != nil {
				return err
			}
		} else if err := walkFirstInstallScalar(dec); err != nil {
			return err
		}
		count++
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || count != len(allowed) {
		return ErrFirstInstallInvalid
	}
	return nil
}

func walkFirstInstallFiles(dec *json.Decoder, fileAllowed map[string]bool) error {
	t, err := dec.Token()
	if err != nil || t != json.Delim('[') {
		return ErrFirstInstallInvalid
	}
	count := 0
	for dec.More() {
		t, err := dec.Token()
		if err != nil || t != json.Delim('{') {
			return ErrFirstInstallInvalid
		}
		if err := walkFirstInstallFileObject(dec, fileAllowed); err != nil {
			return err
		}
		count++
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim(']') || count != len(firstInstallSpecs) {
		return ErrFirstInstallInvalid
	}
	return nil
}

func walkFirstInstallFileObject(dec *json.Decoder, allowed map[string]bool) error {
	seenExact := map[string]bool{}
	seenFold := map[string]bool{}
	count := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		k, ok := kt.(string)
		if !ok || k == "" || len(k) > firstInstallMaxStringBytes || strings.TrimSpace(k) != k {
			return ErrFirstInstallInvalid
		}
		fold := strings.ToLower(k)
		if seenExact[k] || seenFold[fold] || !allowed[k] {
			return ErrFirstInstallInvalid
		}
		seenExact[k] = true
		seenFold[fold] = true
		if err := walkFirstInstallScalar(dec); err != nil {
			return err
		}
		count++
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || count != len(allowed) {
		return ErrFirstInstallInvalid
	}
	return nil
}

func walkFirstInstallScalar(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil || t == nil {
		return ErrFirstInstallInvalid
	}
	switch v := t.(type) {
	case json.Delim:
		// Nested objects/arrays are not part of F scalar fields.
		return ErrFirstInstallInvalid
	case string:
		if v == "" || len(v) > firstInstallMaxStringBytes || !utf8.ValidString(v) {
			return ErrFirstInstallInvalid
		}
		return nil
	case bool:
		return ErrFirstInstallInvalid
	case json.Number:
		f, err := v.Float64()
		if err != nil || f <= 0 || f > float64(binaryLimit) {
			return ErrFirstInstallInvalid
		}
		return nil
	case float64:
		if v <= 0 || v > float64(binaryLimit) {
			return ErrFirstInstallInvalid
		}
		return nil
	}
	return ErrFirstInstallInvalid
}

// ParseFirstInstallManifest strictly validates raw_bytes(F) and returns typed
// fields. It never re-encodes the input and is shared by all verifiers.
func ParseFirstInstallManifest(raw []byte) (FirstInstallManifest, error) {
	var f FirstInstallManifest
	if err := strictPrecheckFirstInstallTokens(raw); err != nil {
		return f, err
	}
	fields, err := exactObject(raw, firstInstallRequiredFields)
	if err != nil {
		return f, ErrFirstInstallInvalid
	}
	var entries []json.RawMessage
	if json.Unmarshal(fields["files"], &entries) != nil || len(entries) != len(firstInstallSpecs) {
		return f, ErrFirstInstallInvalid
	}
	for _, entry := range entries {
		ef, err := exactObject(entry, firstInstallFileRequiredField)
		if err != nil {
			return f, ErrFirstInstallInvalid
		}
		var size int64
		if json.Unmarshal(ef["size"], &size) != nil {
			return f, ErrFirstInstallInvalid
		}
		for _, k := range []string{"name", "sha256", "target_path", "mode", "scope"} {
			var s string
			if json.Unmarshal(ef[k], &s) != nil {
				return f, ErrFirstInstallInvalid
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return FirstInstallManifest{}, ErrFirstInstallInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return FirstInstallManifest{}, ErrFirstInstallInvalid
	}
	if err := validateFirstInstallFields(f); err != nil {
		return FirstInstallManifest{}, err
	}
	return f, nil
}

func validateFirstInstallFields(f FirstInstallManifest) error {
	if f.Schema != FirstInstallSchema || f.Purpose != FirstInstallPurpose ||
		!hex64.MatchString(f.KeyID) ||
		f.Product != FirstInstallProduct || f.OS != FirstInstallOS || f.Arch != FirstInstallArch ||
		f.Version == "" || len(f.Version) > 64 || !safeName.MatchString(f.Version) ||
		!hex40.MatchString(f.Commit) ||
		!hex64.MatchString(f.ReleaseManifestSHA256) ||
		!hex64.MatchString(f.RecoveryAuthSHA256) ||
		!hex64.MatchString(f.ReceiptSHA256) {
		return ErrFirstInstallInvalid
	}
	if len(f.Files) != len(firstInstallSpecs) {
		return ErrFirstInstallInvalid
	}
	for i, spec := range firstInstallSpecs {
		x := f.Files[i]
		if x.Name != spec.Name || x.TargetPath != spec.TargetPath || x.Mode != spec.Mode || x.Scope != spec.Scope ||
			!validFirstInstallScope(x.Scope) || !hex64.MatchString(x.SHA256) || x.Size <= 0 || x.Size > binaryLimit {
			return ErrFirstInstallInvalid
		}
	}
	return nil
}

func validFirstInstallScope(s string) bool {
	return s == FirstInstallScopeDeviceSystem || s == FirstInstallScopeDeviceBatch || s == FirstInstallScopeOperatorBatch
}

// VerifyFirstInstallManifestWithKeys verifies F's external raw 64-byte
// signature over FirstInstallDomain || raw_bytes(F) against explicit P/R keys
// (tests) while enforcing P != R disjointness.
func VerifyFirstInstallManifestWithKeys(prod, rec []ed25519.PublicKey, raw, sig []byte) (FirstInstallManifest, error) {
	var f FirstInstallManifest
	if err := checkAnchorDisjoint(prod, rec); err != nil {
		return f, err
	}
	if len(prod) == 0 {
		return f, ErrDisabled
	}
	if len(rec) == 0 {
		return f, ErrRecoveryAnchorEmpty
	}
	if len(sig) != ed25519.SignatureSize {
		return f, ErrFirstInstallSignature
	}
	f, err := ParseFirstInstallManifest(raw)
	if err != nil {
		return f, err
	}
	var key ed25519.PublicKey
	for _, k := range prod {
		if len(k) != ed25519.PublicKeySize || digest(k) != f.KeyID {
			continue
		}
		if key != nil {
			return FirstInstallManifest{}, ErrFirstInstallInvalid
		}
		key = k
	}
	if key == nil {
		return FirstInstallManifest{}, ErrFirstInstallSignature
	}
	for _, rk := range rec {
		if bytes.Equal(rk, key) {
			return FirstInstallManifest{}, ErrRecoveryOverlap
		}
	}
	if !ed25519.Verify(key, FirstInstallSigningMessage(raw), sig) {
		return FirstInstallManifest{}, ErrFirstInstallSignature
	}
	return f, nil
}

// VerifyFirstInstallManifest is the production wrapper using embedded P and R.
func VerifyFirstInstallManifest(raw, sig []byte) (FirstInstallManifest, error) {
	return VerifyFirstInstallManifestWithKeys(productionKeys(), productionRecoveryKeys(), raw, sig)
}

// VerifyRecoveryCredentialWithKeys verifies A with explicit P/R keys (tests)
// while enforcing P != R disjointness.
func VerifyRecoveryCredentialWithKeys(prod, rec []ed25519.PublicKey, raw, sig []byte) (RecoveryCredential, error) {
	return verifyRecoveryWithKeys(prod, rec, raw, sig)
}

// BuildFirstInstallManifestRaw builds deterministic canonical raw_bytes(F) from
// metadata and the exact five F payloads (panel arm64 + X). JSON is marshaled
// exactly once here.
func BuildFirstInstallManifestRaw(keyID, version, commit, releaseManifestSHA256, recoveryAuthSHA256, receiptSHA256 string, payloads map[string][]byte) ([]byte, error) {
	if len(payloads) != len(firstInstallSpecs) {
		return nil, ErrFirstInstallInvalid
	}
	files := make([]FirstInstallFile, 0, len(firstInstallSpecs))
	for _, spec := range firstInstallSpecs {
		b, ok := payloads[spec.Name]
		if !ok || len(b) == 0 || len(b) > binaryLimit {
			return nil, ErrFirstInstallInvalid
		}
		files = append(files, FirstInstallFile{
			Name:       spec.Name,
			SHA256:     digest(b),
			Size:       int64(len(b)),
			TargetPath: spec.TargetPath,
			Mode:       spec.Mode,
			Scope:      spec.Scope,
		})
	}
	f := FirstInstallManifest{
		Schema:                FirstInstallSchema,
		Purpose:               FirstInstallPurpose,
		KeyID:                 keyID,
		Product:               FirstInstallProduct,
		OS:                    FirstInstallOS,
		Arch:                  FirstInstallArch,
		Version:               version,
		Commit:                commit,
		ReleaseManifestSHA256: releaseManifestSHA256,
		RecoveryAuthSHA256:    recoveryAuthSHA256,
		ReceiptSHA256:         receiptSHA256,
		Files:                 files,
	}
	if err := validateFirstInstallFields(f); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if _, err := ParseFirstInstallManifest(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ReleaseReceiptAsset is one deterministic receipt entry for an 8-file build
// artifact. The receipt never contains or hashes itself.
type ReleaseReceiptAsset struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ReleaseReceipt is the strict deterministic receipt.json schema.
type ReleaseReceipt struct {
	Schema int                   `json:"schema"`
	Kind   string                `json:"kind"`
	Tag    string                `json:"tag"`
	Commit string                `json:"commit"`
	Assets []ReleaseReceiptAsset `json:"assets"`
}

// BuildReleaseReceipt builds byte-deterministic receipt.json over the exact 8
// build artifact files (B + X) in canonical BuildArtifactAssetNames order.
// receipt.json is internal: it is never in the Draft or the 13-asset set and
// never hashes itself.
func BuildReleaseReceipt(build map[string][]byte, tag, commit string) ([]byte, error) {
	if len(build) != len(legacyBuildNames)+len(firstInstallNames) || len(tag) > 64 || !safeName.MatchString(tag) || !hex40.MatchString(commit) {
		return nil, ErrFirstInstallInvalid
	}
	r := ReleaseReceipt{Schema: ReleaseReceiptSchema, Kind: ReleaseReceiptKind, Tag: tag, Commit: commit}
	for _, name := range BuildArtifactAssetNames() {
		b, ok := build[name]
		if !ok || len(b) == 0 || len(b) > binaryLimit {
			return nil, ErrFirstInstallInvalid
		}
		r.Assets = append(r.Assets, ReleaseReceiptAsset{Name: name, SHA256: digest(b), Size: int64(len(b))})
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if _, err := ParseReleaseReceipt(raw, tag, commit); err != nil {
		return nil, err
	}
	return raw, nil
}

// ParseReleaseReceipt strictly validates raw receipt.json bytes and returns
// the typed receipt. Signatures/verifiers always compare unmodified raw bytes.
func ParseReleaseReceipt(raw []byte, tag, commit string) (ReleaseReceipt, error) {
	var r ReleaseReceipt
	if !utf8.Valid(raw) || len(raw) == 0 || len(raw) > firstInstallMaxBytes {
		return r, ErrFirstInstallInvalid
	}
	fields, err := exactObject(raw, releaseReceiptRequiredFields)
	if err != nil {
		return r, ErrFirstInstallInvalid
	}
	// Token precheck with exact/re-folded key rejection and strict scalar values.
	tok := json.NewDecoder(bytes.NewReader(raw))
	tok.UseNumber()
	t, err := tok.Token()
	if err != nil || t != json.Delim('{') {
		return r, ErrFirstInstallInvalid
	}
	allowedTop := map[string]bool{}
	for _, k := range strings.Fields(releaseReceiptRequiredFields) {
		allowedTop[k] = true
	}
	allowedAsset := map[string]bool{}
	for _, k := range strings.Fields(releaseReceiptAssetFields) {
		allowedAsset[k] = true
	}
	seenExact := map[string]bool{}
	seenFold := map[string]bool{}
	count := 0
	for tok.More() {
		kt, err := tok.Token()
		if err != nil {
			return r, ErrFirstInstallInvalid
		}
		k, ok := kt.(string)
		if !ok || k == "" || !allowedTop[k] || seenExact[k] || seenFold[strings.ToLower(k)] {
			return r, ErrFirstInstallInvalid
		}
		seenExact[k] = true
		seenFold[strings.ToLower(k)] = true
		if k == "assets" {
			at, err := tok.Token()
			if err != nil || at != json.Delim('[') {
				return r, ErrFirstInstallInvalid
			}
			n := 0
			for tok.More() {
				ot, err := tok.Token()
				if err != nil || ot != json.Delim('{') {
					return r, ErrFirstInstallInvalid
				}
				ae := map[string]bool{}
				af := map[string]bool{}
				ac := 0
				for tok.More() {
					akt, err := tok.Token()
					if err != nil {
						return r, ErrFirstInstallInvalid
					}
					ak, ok := akt.(string)
					if !ok || ak == "" || !allowedAsset[ak] || ae[ak] || af[strings.ToLower(ak)] {
						return r, ErrFirstInstallInvalid
					}
					ae[ak] = true
					af[strings.ToLower(ak)] = true
					if err := walkFirstInstallScalar(tok); err != nil {
						return r, ErrFirstInstallInvalid
					}
					ac++
				}
				end, err := tok.Token()
				if err != nil || end != json.Delim('}') || ac != len(allowedAsset) {
					return r, ErrFirstInstallInvalid
				}
				n++
			}
			end, err := tok.Token()
			if err != nil || end != json.Delim(']') || n != len(legacyBuildNames)+len(firstInstallNames) {
				return r, ErrFirstInstallInvalid
			}
		} else if err := walkFirstInstallScalar(tok); err != nil {
			return r, ErrFirstInstallInvalid
		}
		count++
	}
	end, err := tok.Token()
	if err != nil || end != json.Delim('}') || count != len(allowedTop) {
		return r, ErrFirstInstallInvalid
	}
	if _, err := tok.Token(); !errors.Is(err, io.EOF) {
		return r, ErrFirstInstallInvalid
	}
	if json.Unmarshal(fields["assets"], &r.Assets) != nil || len(r.Assets) != len(legacyBuildNames)+len(firstInstallNames) {
		return r, ErrFirstInstallInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return ReleaseReceipt{}, ErrFirstInstallInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ReleaseReceipt{}, ErrFirstInstallInvalid
	}
	if r.Schema != ReleaseReceiptSchema || r.Kind != ReleaseReceiptKind || r.Tag != tag || r.Commit != commit || len(r.Assets) != len(BuildArtifactAssetNames()) {
		return ReleaseReceipt{}, ErrFirstInstallInvalid
	}
	for i, name := range BuildArtifactAssetNames() {
		x := r.Assets[i]
		if x.Name != name || !hex64.MatchString(x.SHA256) || x.Size <= 0 || x.Size > binaryLimit {
			return ReleaseReceipt{}, ErrFirstInstallInvalid
		}
	}
	return r, nil
}

// VerifyReleaseReceipt requires raw receipt bytes to equal the canonical
// deterministic receipt over the exact 8 build files for tag/commit.
func VerifyReleaseReceipt(raw []byte, build map[string][]byte, tag, commit string) error {
	expected, err := BuildReleaseReceipt(build, tag, commit)
	if err != nil {
		return err
	}
	if _, err := ParseReleaseReceipt(raw, tag, commit); err != nil {
		return err
	}
	if !bytes.Equal(raw, expected) {
		return ErrFirstInstallInvalid
	}
	return nil
}

// BuildRecoveryAuthRaw builds deterministic canonical raw_bytes(A) reusing the
// RecoveryCredential schema. JSON is marshaled exactly once here; signers and
// verifiers operate on these exact raw bytes (or handed-off raw bytes).
func BuildRecoveryAuthRaw(recoveryKeyID, version, commit, releaseManifestSHA256, panelName, panelSHA256 string, panelSize int64, webAssets map[string]string) ([]byte, error) {
	c := RecoveryCredential{
		Schema:                1,
		Purpose:               "recovery",
		KeyID:                 recoveryKeyID,
		Product:               recoveryProduct,
		OS:                    FirstInstallOS,
		Arch:                  FirstInstallArch,
		Version:               version,
		Commit:                commit,
		ReleaseManifestSHA256: releaseManifestSHA256,
		PanelName:             panelName,
		PanelSHA256:           panelSHA256,
		PanelSize:             panelSize,
		WebAssets:             webAssets,
	}
	if err := validateRecoveryFields(c); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if _, err := ParseRecoveryCredential(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func checkRecoveryAgainstManifest(m Manifest, rawM []byte, a RecoveryCredential) error {
	if a.ReleaseManifestSHA256 != digest(rawM) || a.Version != m.Version || a.Commit != m.Commit {
		return ErrRecoveryAuthInvalid
	}
	var arm *Asset
	for i := range m.Assets {
		if m.Assets[i].Arch == FirstInstallArch {
			arm = &m.Assets[i]
			break
		}
	}
	if arm == nil || arm.Name != FirstInstallPanelName || a.PanelName != arm.Name || a.PanelSHA256 != arm.SHA || a.PanelSize != arm.Size {
		return ErrRecoveryAuthInvalid
	}
	if !maps.Equal(a.WebAssets, m.Web) {
		return ErrRecoveryAuthInvalid
	}
	return nil
}

// CheckRecoveryAuthConsistency parses raw A and checks it against the manifest M.
func CheckRecoveryAuthConsistency(m Manifest, rawM, rawA []byte) (RecoveryCredential, error) {
	a, err := ParseRecoveryCredential(rawA)
	if err != nil {
		return RecoveryCredential{}, err
	}
	if err := checkRecoveryAgainstManifest(m, rawM, a); err != nil {
		return RecoveryCredential{}, err
	}
	return a, nil
}

func checkFirstInstallConsistency(m Manifest, rawM, rawA []byte, f FirstInstallManifest, receiptSHA256 string, payloads map[string][]byte) error {
	if _, err := CheckRecoveryAuthConsistency(m, rawM, rawA); err != nil {
		return err
	}
	if !hex64.MatchString(receiptSHA256) ||
		f.ReleaseManifestSHA256 != digest(rawM) || f.RecoveryAuthSHA256 != digest(rawA) ||
		f.ReceiptSHA256 != receiptSHA256 ||
		f.Version != m.Version || f.Commit != m.Commit || f.KeyID != m.KeyID {
		return ErrFirstInstallInvalid
	}
	if len(payloads) != len(firstInstallSpecs) {
		return ErrFirstInstallInvalid
	}
	for i, spec := range firstInstallSpecs {
		x := f.Files[i]
		b, ok := payloads[spec.Name]
		if !ok || len(b) == 0 || len(b) > binaryLimit ||
			x.Name != spec.Name || x.TargetPath != spec.TargetPath || x.Mode != spec.Mode ||
			x.Scope != spec.Scope || !validFirstInstallScope(x.Scope) ||
			x.Size != int64(len(b)) || x.SHA256 != digest(b) {
			return ErrFirstInstallInvalid
		}
	}
	// Payload map must be exactly the five F file names (no unknown extras).
	for name := range payloads {
		if !slices.Contains(firstInstallFileNames, name) {
			return ErrFirstInstallInvalid
		}
	}
	return nil
}

// CheckFirstInstallConsistency parses F and verifies it against M, A, the
// deterministic receipt hash and the exact five F payloads.
func CheckFirstInstallConsistency(m Manifest, rawM, rawA, rawF []byte, receiptSHA256 string, payloads map[string][]byte) (FirstInstallManifest, error) {
	f, err := ParseFirstInstallManifest(rawF)
	if err != nil {
		return FirstInstallManifest{}, err
	}
	if err := checkFirstInstallConsistency(m, rawM, rawA, f, receiptSHA256, payloads); err != nil {
		return FirstInstallManifest{}, err
	}
	return f, nil
}

// BuildAndCheckFirstInstallManifest builds canonical F from M, A, receipt hash
// and the five F payloads and re-validates full cross-consistency.
func BuildAndCheckFirstInstallManifest(m Manifest, rawM, rawA []byte, keyID, receiptSHA256 string, payloads map[string][]byte) (FirstInstallManifest, []byte, error) {
	if _, err := CheckRecoveryAuthConsistency(m, rawM, rawA); err != nil {
		return FirstInstallManifest{}, nil, err
	}
	rawF, err := BuildFirstInstallManifestRaw(keyID, m.Version, m.Commit, digest(rawM), digest(rawA), receiptSHA256, payloads)
	if err != nil {
		return FirstInstallManifest{}, nil, err
	}
	f, err := CheckFirstInstallConsistency(m, rawM, rawA, rawF, receiptSHA256, payloads)
	if err != nil {
		return FirstInstallManifest{}, nil, err
	}
	return f, rawF, nil
}

// VerifiedRelease13 holds the parsed signed documents of a verified 13-asset
// mt6000-material release.
type VerifiedRelease13 struct {
	Manifest     Manifest
	Recovery     RecoveryCredential
	FirstInstall FirstInstallManifest
}

func legacyChecksums13(amd64, arm64, rawM []byte) []byte {
	var s strings.Builder
	for _, item := range []struct {
		name string
		data []byte
	}{
		{"daepulse-linux-amd64", amd64},
		{"daepulse-linux-arm64", arm64},
		{ReleaseManifestName, rawM},
	} {
		fmt.Fprintf(&s, "%s  %s\n", digest(item.data), item.name)
	}
	return []byte(s.String())
}

// VerifyReleaseManifestWithKeys verifies the legacy raw release-manifest
// signature (no domain prefix) with explicit P keys and validates the manifest.
func VerifyReleaseManifestWithKeys(prod []ed25519.PublicKey, rawM, sigM []byte, tag string) (Manifest, error) {
	if len(prod) == 0 {
		return Manifest{}, ErrDisabled
	}
	m, _, err := verify(prod, rawM, sigM, tag, "0.0.0", "amd64")
	if err != nil {
		return Manifest{}, err
	}
	if _, err := ParseRelease(rawM, tag); err != nil {
		return Manifest{}, err
	}
	if len(m.Assets) != 2 {
		return Manifest{}, ErrFirstInstallInvalid
	}
	return m, nil
}

func build8From(files map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for _, name := range BuildArtifactAssetNames() {
		if b := files[name]; b != nil {
			out[name] = b
		}
	}
	return out
}

// VerifyRelease13WithKeys verifies the exact 13-asset mt6000-material release
// set with explicit P/R keys (tests) and checks M/F/A/signature/hash/size/path/
// mode/scope/receipt/SHA256SUMS cross-consistency. No legacy 4/5 fallback is allowed.
func VerifyRelease13WithKeys(prod, rec []ed25519.PublicKey, files map[string][]byte, tag, commit string) (VerifiedRelease13, error) {
	var out VerifiedRelease13
	if err := checkAnchorDisjoint(prod, rec); err != nil {
		return out, err
	}
	if len(prod) == 0 {
		return out, ErrDisabled
	}
	if len(rec) == 0 {
		return out, ErrRecoveryAnchorEmpty
	}
	if !hex40.MatchString(commit) {
		return out, ErrFirstInstallInvalid
	}
	if len(files) != len(offlineReturnNames)+len(legacyBuildNames)+len(firstInstallNames) {
		return out, errors.New("release asset set mismatch")
	}
	for _, name := range FinalReleaseAssetNames() {
		if files[name] == nil {
			return out, errors.New("release asset set mismatch")
		}
	}
	rawM := files[ReleaseManifestName]
	m, err := VerifyReleaseManifestWithKeys(prod, rawM, files[ReleaseManifestSignatureName], tag)
	if err != nil {
		return out, err
	}
	if m.Commit != commit {
		return out, errors.New("manifest commit mismatch")
	}
	rawA := files[RecoveryAuthName]
	a, err := verifyRecoveryWithKeys(prod, rec, rawA, files[RecoveryAuthSignatureName])
	if err != nil {
		return out, err
	}
	rawF := files[FirstInstallManifestName]
	f, err := VerifyFirstInstallManifestWithKeys(prod, rec, rawF, files[FirstInstallSignatureName])
	if err != nil {
		return out, err
	}
	receipt, err := BuildReleaseReceipt(build8From(files), tag, commit)
	if err != nil {
		return out, err
	}
	receiptSHA := digest(receipt)
	if err := checkRecoveryAgainstManifest(m, rawM, a); err != nil {
		return out, err
	}
	if err := checkFirstInstallConsistency(m, rawM, rawA, f, receiptSHA, fPayloads(files)); err != nil {
		return out, err
	}
	// Actual panel bytes must match manifest assets (both architectures).
	for _, asset := range m.Assets {
		b := files[asset.Name]
		if b == nil || int64(len(b)) != asset.Size || digest(b) != asset.SHA {
			return out, errors.New("manifest asset mismatch")
		}
	}
	// Legacy SHA256SUMS rule is preserved exactly: 2 panel ELFs + release manifest.
	if !bytes.Equal(files[ReleaseSHA256SUMSName], legacyChecksums13(files["daepulse-linux-amd64"], files["daepulse-linux-arm64"], rawM)) {
		return out, errors.New("checksums mismatch")
	}
	return VerifiedRelease13{Manifest: m, Recovery: a, FirstInstall: f}, nil
}

// VerifyRelease13 is the production wrapper using embedded P and R.
func VerifyRelease13(files map[string][]byte, tag, commit string) (VerifiedRelease13, error) {
	return VerifyRelease13WithKeys(productionKeys(), productionRecoveryKeys(), files, tag, commit)
}

func fPayloads(files map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for _, name := range firstInstallFileNames {
		if b := files[name]; b != nil {
			out[name] = b
		}
	}
	return out
}
