// Package upgrade verifies signed release artifacts without installing them.
package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	repo           = "sevenhi/daepulse"
	manifestLimit  = 64 << 10
	signatureLimit = 4 << 10
	binaryLimit    = 64 << 20
)

var ErrDisabled = errors.New("upgrade disabled: no production signing keys")

// Only new candidate admission uses this gate. Recovery must remain independent.
// Production release trust anchor.
// key_id (SHA-256 of the public key): cb56dab67cecfd15eb1ffacba37ac6f495d2784083219f506c60730575d3a4fc
func productionKeys() []ed25519.PublicKey {
	pub, err := hex.DecodeString("85d9498dccd18a4418ff51184e4f93ade1cedc2b7dc179619bc82e0f016b463e")
	if err != nil || len(pub) != ed25519.PublicKeySize {
		panic("invalid embedded production release public key")
	}
	return []ed25519.PublicKey{ed25519.PublicKey(pub)}
}

type Manifest = manifest
type Asset = asset
type manifest struct {
	Schema    int               `json:"schema_version"`
	Repo      string            `json:"repo"`
	Tag       string            `json:"tag"`
	Version   string            `json:"version"`
	Commit    string            `json:"commit"`
	Published time.Time         `json:"published_at"`
	Web       map[string]string `json:"web_assets_sha256,omitempty"`
	Assets    []asset           `json:"assets"`
	KeyID     string            `json:"key_id"`
}
type asset struct {
	Name string `json:"name"`
	OS   string `json:"os"`
	Arch string `json:"arch"`
	Size int64  `json:"size"`
	SHA  string `json:"sha256"`
}

// Tokenize each object before typed decoding. encoding/json alone accepts
// duplicate keys and case-insensitive field aliases.
func exactObject(raw []byte, fields string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	bad := errors.New("invalid or ambiguous object")
	if t, e := d.Token(); e != nil || t != json.Delim('{') {
		return nil, bad
	}
	allowed := strings.Fields(fields)
	m := map[string]json.RawMessage{}
	for d.More() {
		k, e := d.Token()
		s, ok := k.(string)
		if e != nil || !ok || m[s] != nil || !slices.Contains(allowed, s) {
			return nil, bad
		}
		var v json.RawMessage
		if d.Decode(&v) != nil || string(v) == "null" {
			return nil, bad
		}
		m[s] = v
	}
	if _, e := d.Token(); e != nil || d.Decode(new(any)) != io.EOF || len(m) != len(allowed) {
		return nil, bad
	}
	return m, nil
}

var (
	timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
	hex40     = regexp.MustCompile("^[0-9a-f]{40}$")
	hex64     = regexp.MustCompile("^[0-9a-f]{64}$")
	safeName  = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
)

func verify(keys []ed25519.PublicKey, raw, sig []byte, tag, current, arch string) (manifest, asset, error) {
	var m manifest
	var a asset
	if len(keys) == 0 {
		return m, a, ErrDisabled
	}
	if len(raw) > manifestLimit || len(sig) != ed25519.SignatureSize {
		return m, a, errors.New("invalid manifest or signature length")
	}
	var hint struct {
		ID string `json:"key_id"`
	}
	if json.Unmarshal(raw, &hint) != nil || !hex64.MatchString(hint.ID) {
		return m, a, errors.New("invalid key id")
	}
	table := map[string]ed25519.PublicKey{}
	for _, k := range keys {
		id := digest(k)
		if len(k) != ed25519.PublicKeySize || table[id] != nil {
			return m, a, errors.New("invalid trust table")
		}
		table[id] = k
	}
	if k := table[hint.ID]; k == nil || !ed25519.Verify(k, raw, sig) {
		return m, a, errors.New("invalid release signature")
	}
	return parse(raw, tag, current, arch)
}

func parse(raw []byte, tag, current, arch string) (manifest, asset, error) {
	var m manifest
	var a asset
	const required = "schema_version repo tag version commit published_at assets key_id"
	fields, e := exactObject(raw, required)
	if e != nil {
		fields, e = exactObject(raw, required+" web_assets_sha256")
		if e == nil && !validWeb(fields["web_assets_sha256"]) {
			return m, a, errors.New("invalid web assets")
		}
	}
	if e != nil {
		return m, a, e
	}
	var published string
	if json.Unmarshal(fields["published_at"], &published) != nil || !timestamp.MatchString(published) {
		return m, a, errors.New("invalid publication time")
	}
	var entries []json.RawMessage
	if e = json.Unmarshal(fields["assets"], &entries); e != nil {
		return m, a, e
	}
	for _, entry := range entries {
		if _, e = exactObject(entry, "name os arch size sha256"); e != nil {
			return m, a, e
		}
	}
	if e = json.Unmarshal(raw, &m); e != nil {
		return m, a, e
	}
	if !hex64.MatchString(m.KeyID) || !((m.Schema == 1 && m.Web == nil) || (m.Schema == 2 && len(m.Web) > 1)) || m.Repo != repo || tag != m.Tag || tag != "v"+m.Version || !newer(m.Version, current) || !hex40.MatchString(m.Commit) || m.Published.IsZero() {
		return m, a, errors.New("invalid release identity or version")
	}
	names := map[string]bool{"release-manifest.json": true, "release-manifest.json.sig": true}
	targets := map[string]bool{}
	for _, x := range m.Assets {
		if x.OS != "linux" || (x.Arch != "arm64" && x.Arch != "amd64") || targets[x.Arch] || names[x.Name] || !safeName.MatchString(x.Name) || strings.Contains(x.Name, "..") || x.Size <= 0 || x.Size > binaryLimit || !hex64.MatchString(x.SHA) {
			return m, a, errors.New("invalid or duplicate asset")
		}
		names[x.Name] = true
		targets[x.Arch] = true
		if x.Arch == arch {
			a = x
		}
	}
	if a.Name == "" {
		return m, a, errors.New("missing target")
	}
	return m, a, nil
}

// TrustAnchorConfigured reports key availability independently of execution policy.
func TrustAnchorConfigured() bool { return len(productionKeys()) != 0 }

// ParseRelease validates unsigned build output only. It never authorizes admission.
func ParseRelease(raw []byte, tag string) (Manifest, error) {
	if len(raw) > manifestLimit {
		return Manifest{}, errors.New("oversized manifest")
	}
	m, _, err := parse(raw, tag, "0.0.0", "amd64")
	if err == nil && (m.Schema != 2 || len(m.Assets) != 2) {
		err = errors.New("incomplete release")
	}
	return m, err
}

func VerifyRelease(raw, sig []byte, tag string) error {
	if _, _, err := verify(productionKeys(), raw, sig, tag, "0.0.0", "amd64"); err != nil {
		return err
	}
	_, err := ParseRelease(raw, tag)
	return err
}

func InspectRelease(data []byte, arch, commit string) error { return inspect(data, arch, commit) }
