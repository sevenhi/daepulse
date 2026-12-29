package studio

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// TrojanAdaptMetadata records only non-sensitive adapter provenance and the
// explicit certificate-mode projection. It never contains the raw URI,
// credential, endpoint, SNI, parameter values, pin, or node name.
type TrojanAdaptMetadata struct {
	TLSSource       string `json:"tls_source"`
	TransportSource string `json:"transport_source"`
	CertModeSource  string `json:"cert_mode_source"`
	CertMode        string `json:"cert_mode"`
	InsecureTLS     bool   `json:"insecure_tls"`
}

// TrojanAdaptResult holds the normalized fields handed to the core plus
// non-sensitive provenance metadata. Formatting and JSON expose metadata only.
type TrojanAdaptResult struct {
	Fields   []TrojanField
	Metadata TrojanAdaptMetadata
}

func (r TrojanAdaptResult) safeText() string {
	return fmt.Sprintf(
		"TrojanAdaptResult{tls_source=%s,transport_source=%s,cert_mode_source=%s,cert_mode=%s,insecure_tls=%t}",
		r.Metadata.TLSSource,
		r.Metadata.TransportSource,
		r.Metadata.CertModeSource,
		r.Metadata.CertMode,
		r.Metadata.InsecureTLS,
	)
}

func (r TrojanAdaptResult) String() string {
	return r.safeText()
}

func (r TrojanAdaptResult) GoString() string {
	return r.safeText()
}

func (r TrojanAdaptResult) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, r.safeText())
}

func (r TrojanAdaptResult) MarshalText() ([]byte, error) {
	return []byte(r.safeText()), nil
}

func (r TrojanAdaptResult) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Metadata TrojanAdaptMetadata `json:"metadata"`
	}{Metadata: r.Metadata})
}

// TrojanAdaptError reports a fail-closed adapter rejection with a fixed code.
// It never stores or formats any raw URI component or parameter value.
type TrojanAdaptError struct {
	Reason string
}

func (e *TrojanAdaptError) Error() string {
	if e == nil {
		return ""
	}
	return e.Reason
}

func (e *TrojanAdaptError) String() string {
	return e.Error()
}

func (e *TrojanAdaptError) GoString() string {
	return "TrojanAdaptError{" + e.Error() + "}"
}

func (e *TrojanAdaptError) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, e.Error())
}

func (e *TrojanAdaptError) MarshalText() ([]byte, error) {
	return []byte(e.Error()), nil
}

func (e *TrojanAdaptError) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}{Status: "ERROR", Reason: e.Error()})
}

func adaptFail(reason string) (TrojanAdaptResult, *TrojanAdaptError) {
	return TrojanAdaptResult{}, &TrojanAdaptError{Reason: reason}
}

func adaptPercentValid(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) || !adaptHex(s[i+1]) || !adaptHex(s[i+2]) {
			return false
		}
		i += 2
	}
	return true
}

func adaptHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func adaptRawCharsValid(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func adaptStrictBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true":
		return true, true
	case "0", "false":
		return false, true
	default:
		return false, false
	}
}

func adaptNormalizeTransport(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func adaptAllowedKey(k string) bool {
	switch k {
	case "sni", "alpn", "tls", "security", "type", "network",
		"allowinsecure", "skip-cert-verify", "insecure",
		"cert_mode", "cert_pin", "path", "host", "servicename", "mode":
		return true
	default:
		return false
	}
}

func adaptPortDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// AdaptTrojanRawURI adapts one raw trojan:// URI into explicit core fields.
// Defaults are applied only here, never in the core: omitted TLS maps to true,
// omitted transport maps to tcp, and omitted certificate mode maps to strict.
// Legacy skip-certificate keys map through the strict boolean vocabulary.
// Any malformed or unknown input fails closed with a fixed error code.
func AdaptTrojanRawURI(rawURI string) (TrojanAdaptResult, *TrojanAdaptError) {
	if !utf8.ValidString(rawURI) || !adaptRawCharsValid(rawURI) {
		return adaptFail("INVALID:URI:format")
	}
	if !adaptPercentValid(rawURI) {
		return adaptFail("INVALID:percent_encoding")
	}
	u, err := url.Parse(rawURI)
	if err != nil || !strings.EqualFold(u.Scheme, "trojan") || u.Opaque != "" || u.Path != "" || u.RawPath != "" {
		return adaptFail("INVALID:URI:format")
	}
	if u.User == nil {
		return adaptFail("INVALID:credential:empty")
	}
	if _, hasPassword := u.User.Password(); hasPassword {
		return adaptFail("INVALID:credential:format")
	}
	credential := u.User.Username()
	if credential == "" {
		return adaptFail("INVALID:credential:empty")
	}

	host := u.Hostname()
	if host == "" {
		return adaptFail("MISSING:host")
	}
	portText := u.Port()
	if !adaptPortDigits(portText) {
		return adaptFail("INVALID:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return adaptFail("INVALID:port")
	}

	params := make(map[string]string)
	if u.RawQuery != "" {
		for _, pair := range strings.Split(u.RawQuery, "&") {
			if pair == "" {
				return adaptFail("UNKNOWN_PARAM")
			}
			keyPart, valPart := pair, ""
			if idx := strings.IndexByte(pair, '='); idx >= 0 {
				keyPart = pair[:idx]
				valPart = pair[idx+1:]
			}
			keyDecoded, err := url.QueryUnescape(keyPart)
			if err != nil {
				return adaptFail("INVALID:percent_encoding")
			}
			valDecoded, err := url.QueryUnescape(valPart)
			if err != nil {
				return adaptFail("INVALID:percent_encoding")
			}
			key := strings.ToLower(keyDecoded)
			if key == "" {
				return adaptFail("UNKNOWN_PARAM")
			}
			if _, dup := params[key]; dup {
				return adaptFail("DUPLICATE_PARAM")
			}
			if !adaptAllowedKey(key) {
				return adaptFail("UNKNOWN_PARAM")
			}
			params[key] = valDecoded
		}
	}

	tlsValue := true
	tlsSource := "protocol_default"
	tlsRaw, hasTLS := params["tls"]
	secRaw, hasSecurity := params["security"]
	switch {
	case !hasTLS && !hasSecurity:
		tlsValue = true
		tlsSource = "protocol_default"
	case hasTLS && !hasSecurity:
		v, ok := adaptStrictBool(tlsRaw)
		if !ok {
			return adaptFail("INVALID:tls:value")
		}
		tlsValue = v
		tlsSource = "uri_tls"
	case !hasTLS && hasSecurity:
		tlsValue = strings.EqualFold(strings.TrimSpace(secRaw), "tls")
		tlsSource = "uri_security"
	default:
		v, ok := adaptStrictBool(tlsRaw)
		if !ok {
			return adaptFail("INVALID:tls:value")
		}
		secValue := strings.EqualFold(strings.TrimSpace(secRaw), "tls")
		if v != secValue {
			return adaptFail("CONFLICT:tls")
		}
		tlsValue = v
		tlsSource = "uri_tls+security"
	}

	transport := "tcp"
	transportSource := "protocol_default"
	typeRaw, hasType := params["type"]
	networkRaw, hasNetwork := params["network"]
	switch {
	case !hasType && !hasNetwork:
		transport = "tcp"
		transportSource = "protocol_default"
	case hasType && !hasNetwork:
		transport = adaptNormalizeTransport(typeRaw)
		transportSource = "uri_type"
	case !hasType && hasNetwork:
		transport = adaptNormalizeTransport(networkRaw)
		transportSource = "uri_network"
	default:
		tv := adaptNormalizeTransport(typeRaw)
		nv := adaptNormalizeTransport(networkRaw)
		if tv != nv {
			return adaptFail("CONFLICT:transport")
		}
		transport = tv
		transportSource = "uri_type+network"
	}

	certMode := ""
	certModeSource := ""
	explicitModeRaw, hasExplicitMode := params["cert_mode"]
	skipKeys := []string{"allowinsecure", "skip-cert-verify", "insecure"}
	presentSkip := make([]string, 0, len(skipKeys))
	for _, key := range skipKeys {
		if _, ok := params[key]; ok {
			presentSkip = append(presentSkip, key)
		}
	}
	if hasExplicitMode && len(presentSkip) > 0 {
		return adaptFail("CONFLICT:cert_mode")
	}
	if len(presentSkip) > 1 {
		return adaptFail("CONFLICT:cert_mode")
	}
	certPinRaw, hasCertPin := params["cert_pin"]
	hasNonEmptyPin := hasCertPin && certPinRaw != ""

	if hasExplicitMode {
		mode := strings.ToLower(strings.TrimSpace(explicitModeRaw))
		switch mode {
		case TrojanCertModeStrict, TrojanCertModePin, TrojanCertModeInsecure:
			certMode = mode
		default:
			return adaptFail("UNSUPPORTED:CERT_MODE")
		}
		certModeSource = "uri_cert_mode"
	} else if len(presentSkip) == 1 {
		key := presentSkip[0]
		v, ok := adaptStrictBool(params[key])
		if !ok {
			return adaptFail("INVALID:" + key + ":value")
		}
		if v {
			certMode = TrojanCertModeInsecure
		} else {
			certMode = TrojanCertModeStrict
		}
		certModeSource = "uri_" + key
	} else if hasNonEmptyPin {
		certMode = TrojanCertModePin
		certModeSource = "uri_cert_pin"
	} else {
		certMode = TrojanCertModeStrict
		certModeSource = "default_strict"
	}
	if certMode != TrojanCertModePin && hasNonEmptyPin {
		return adaptFail("INVALID:cert_pin:unexpected")
	}

	transportParams := make(map[string]any)
	for _, key := range []string{"path", "host", "servicename", "mode"} {
		if v, ok := params[key]; ok {
			transportParams[key] = v
		}
	}

	fields := []TrojanField{
		{Key: "name", Value: u.Fragment},
		{Key: "proto", Value: "trojan"},
		{Key: "password", Value: credential},
		{Key: "host", Value: host},
		{Key: "port", Value: port},
		{Key: "tls", Value: tlsValue},
	}
	if sni, ok := params["sni"]; ok {
		fields = append(fields, TrojanField{Key: "sni", Value: sni})
	}
	if alpnRaw, ok := params["alpn"]; ok {
		fields = append(fields, TrojanField{Key: "alpn", Value: strings.Split(alpnRaw, ",")})
	}
	fields = append(fields, TrojanField{Key: "cert_mode", Value: certMode})
	if certMode == TrojanCertModePin && hasCertPin {
		fields = append(fields, TrojanField{Key: "cert_pin", Value: certPinRaw})
	}
	fields = append(fields,
		TrojanField{Key: "transport", Value: transport},
		TrojanField{Key: "transport_params", Value: transportParams},
	)

	metadata := TrojanAdaptMetadata{
		TLSSource:       tlsSource,
		TransportSource: transportSource,
		CertModeSource:  certModeSource,
		CertMode:        certMode,
		InsecureTLS:     certMode == TrojanCertModeInsecure,
	}
	return TrojanAdaptResult{Fields: fields, Metadata: metadata}, nil
}
