package quality

import (
	"net/url"
	"strings"
)

// In-memory certificate mode projections. They are never persisted; provenance
// is only assigned while sampling a FeedNode or scoring its observation.
const (
	CertModeStrict   = "strict"
	CertModePin      = "pin"
	CertModeInsecure = "insecure"
)

const (
	certSourceNotApplicable = "protocol_not_applicable"
	certSourceURICertMode   = "uri_cert_mode"
	certSourceURICertPin    = "uri_cert_pin"
	certSourceURIDefault    = "default_strict"
	certSourceClashSkip     = "clash_skip_cert_verify"
	certSourceClashCertMode = "clash_cert_mode"
	certSourceClashDefault  = "clash_default_strict"
)

// NewNodeObservation builds the initial in-memory observation for a sampled
// node, including identity binding and verifiable certificate-mode provenance.
// It is used by every production probe path.
func NewNodeObservation(node FeedNode, store *Store, checkedAt string) NodeObservation {
	obs := NodeObservation{
		Name:      node.Name,
		Provider:  node.Provider,
		Proto:     node.Proto,
		CheckedAt: checkedAt,
	}
	if store != nil {
		obs.Binding = store.Binding(node)
		obs.HistoryBinding = store.HistoryBinding()
	}
	obs.CertMode, obs.CertModeSource = sampleCertMode(node)
	return obs
}

// sampleCertMode derives the certificate mode from the same node definition
// used to launch the local probe. A non-empty source is the in-memory
// provenance marker proving the mode was stamped by sampling rather than
// inherited from persisted history.
func sampleCertMode(node FeedNode) (string, string) {
	proto := strings.ToLower(strings.TrimSpace(node.Proto))
	if proto != "trojan" {
		if proto == "" {
			return "", ""
		}
		return "", certSourceNotApplicable
	}
	if rawURI := strings.TrimSpace(node.URI); rawURI != "" {
		return certModeFromTrojanURI(rawURI)
	}
	return certModeFromClashRaw(node.Raw)
}

func certModeFromTrojanURI(rawURI string) (string, string) {
	u, err := url.Parse(rawURI)
	if err != nil || !strings.EqualFold(u.Scheme, "trojan") || u.Opaque != "" || u.Path != "" || u.RawPath != "" || u.User == nil {
		return "", ""
	}
	params := map[string]string{}
	if u.RawQuery != "" {
		for _, pair := range strings.Split(u.RawQuery, "&") {
			if pair == "" {
				return "", ""
			}
			keyPart, valPart := pair, ""
			if idx := strings.IndexByte(pair, '='); idx >= 0 {
				keyPart = pair[:idx]
				valPart = pair[idx+1:]
			}
			keyDecoded, err := url.QueryUnescape(keyPart)
			if err != nil {
				return "", ""
			}
			valDecoded, err := url.QueryUnescape(valPart)
			if err != nil {
				return "", ""
			}
			key := strings.ToLower(keyDecoded)
			if key == "" {
				return "", ""
			}
			if _, dup := params[key]; dup {
				return "", ""
			}
			params[key] = valDecoded
		}
	}
	certMode := ""
	certSource := ""
	explicitRaw, hasExplicit := params["cert_mode"]
	skipKeys := []string{"allowinsecure", "skip-cert-verify", "insecure"}
	presentSkip := make([]string, 0, len(skipKeys))
	for _, key := range skipKeys {
		if _, ok := params[key]; ok {
			presentSkip = append(presentSkip, key)
		}
	}
	if hasExplicit && len(presentSkip) > 0 {
		return "", ""
	}
	if len(presentSkip) > 1 {
		return "", ""
	}
	certPin, hasCertPin := params["cert_pin"]
	hasNonEmptyPin := hasCertPin && certPin != ""
	if hasExplicit {
		mode := strings.ToLower(strings.TrimSpace(explicitRaw))
		switch mode {
		case CertModeStrict, CertModePin, CertModeInsecure:
			certMode = mode
		default:
			return "", ""
		}
		certSource = certSourceURICertMode
	} else if len(presentSkip) == 1 {
		key := presentSkip[0]
		val := strings.ToLower(strings.TrimSpace(params[key]))
		switch val {
		case "1", "true":
			certMode = CertModeInsecure
		case "0", "false":
			certMode = CertModeStrict
		default:
			return "", ""
		}
		certSource = "uri_" + key
	} else if hasNonEmptyPin {
		certMode = CertModePin
		certSource = certSourceURICertPin
	} else {
		certMode = CertModeStrict
		certSource = certSourceURIDefault
	}
	if certMode != CertModePin && hasNonEmptyPin {
		return "", ""
	}
	return certMode, certSource
}

func certModeFromClashRaw(raw map[string]any) (string, string) {
	if raw == nil {
		return "", ""
	}
	if v, ok := raw["cert_mode"]; ok {
		mode, ok := v.(string)
		if !ok {
			return "", ""
		}
		mode = strings.ToLower(strings.TrimSpace(mode))
		switch mode {
		case CertModeStrict, CertModePin, CertModeInsecure:
			return mode, certSourceClashCertMode
		default:
			return "", ""
		}
	}
	if v, ok := raw["skip-cert-verify"]; ok {
		b, ok := v.(bool)
		if !ok {
			return "", ""
		}
		if b {
			return CertModeInsecure, certSourceClashSkip
		}
		return CertModeStrict, certSourceClashSkip
	}
	return CertModeStrict, certSourceClashDefault
}
