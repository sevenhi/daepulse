package studio

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"unicode/utf8"
)

// Trojan matching categories used by snapshot reports, in the stable order:
// match, ambiguous, missing/invalid, cross-protocol, unsupported, no candidate.
const (
	TrojanCategoryMatch       = "MATCH"
	TrojanCategoryAmbig       = "AMBIG"
	TrojanCategoryMissing     = "MISSING"
	TrojanCategoryCrossProto  = "CROSS_PROTO"
	TrojanCategoryUnsupported = "UNSUPPORTED"
	TrojanCategoryNoMatch     = "NO_MATCH"
)

const trojanRedactedIdentity = "<redacted-trojan-identity>"

// TrojanField is one raw parameter supplied for a candidate node. A slice is
// used instead of a map so that duplicate keys can be detected and rejected.
type TrojanField struct {
	Key   string
	Value any
}

// TrojanNodeInput identifies one candidate on either side of a snapshot.
// The caller's ID is validated and kept only in memory for binding checks;
// it is never included in reports or errors.
type TrojanNodeInput struct {
	ID     string
	Fields []TrojanField
}

// trojanIdentity is the private, lossless canonical identity of an explicit
// Trojan TCP+TLS node. All formatting and serialization methods redact it.
type trojanIdentity struct {
	proto      string
	password   string
	host       string
	port       int
	tls        bool
	sni        string
	alpn       []string
	certMode   string
	certPin    string
	transport  string
	normalized bool
}

func (i trojanIdentity) String() string {
	return trojanRedactedIdentity
}

func (i trojanIdentity) GoString() string {
	return trojanRedactedIdentity
}

func (i trojanIdentity) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, trojanRedactedIdentity)
}

func (i trojanIdentity) MarshalText() ([]byte, error) {
	return []byte(trojanRedactedIdentity), nil
}

func (i trojanIdentity) MarshalJSON() ([]byte, error) {
	return []byte("\"" + trojanRedactedIdentity + "\""), nil
}

func cloneTrojanIdentity(i trojanIdentity) trojanIdentity {
	out := i
	if i.alpn != nil {
		out.alpn = make([]string, len(i.alpn))
		copy(out.alpn, i.alpn)
	}
	return out
}

func equalTrojanIdentity(a, b trojanIdentity) bool {
	return a.proto == b.proto &&
		a.password == b.password &&
		a.host == b.host &&
		a.port == b.port &&
		a.tls == b.tls &&
		a.sni == b.sni &&
		equalTrojanALPN(a.alpn, b.alpn) &&
		a.certMode == b.certMode &&
		a.certPin == b.certPin &&
		a.transport == b.transport
}

func validTrojanIdentity(i trojanIdentity) bool {
	if i.proto != "trojan" || i.password == "" || i.host == "" || i.sni == "" {
		return false
	}
	if i.port < 1 || i.port > 65535 || !i.tls || i.transport != "tcp" {
		return false
	}
	if i.certMode == "strict" || i.certMode == "insecure" {
		return i.certPin == ""
	}
	if i.certMode == "pin" {
		return i.certPin != ""
	}
	return false
}

// TrojanIssue describes a fixed rejection reason. It never stores caller
// identifiers, endpoints, or input values.
type TrojanIssue struct {
	Category string
	Field    string
	Detail   string
}

// Reason returns the stable machine-readable reason without a MATCH/REJECT
// prefix.
func (i *TrojanIssue) Reason() string {
	if i == nil {
		return ""
	}
	switch i.Category {
	case TrojanCategoryCrossProto:
		return "CROSS_PROTO"
	case TrojanCategoryMissing:
		return "MISSING:" + i.Field
	case TrojanCategoryUnsupported:
		return "UNSUPPORTED:" + i.Field
	default:
		if i.Detail != "" {
			return "INVALID:" + i.Field + ":" + i.Detail
		}
		return "INVALID:" + i.Field
	}
}

// Outcome returns the pairwise result string for this issue.
func (i *TrojanIssue) Outcome() string {
	if i == nil {
		return ""
	}
	switch i.Category {
	case TrojanCategoryCrossProto:
		return "REJECT:CROSS_PROTO"
	case TrojanCategoryMissing:
		return "REJECT:MISSING:" + i.Field
	case TrojanCategoryUnsupported:
		return "UNSUPPORTED:" + i.Field
	default:
		return "REJECT:" + i.Reason()
	}
}

func (i *TrojanIssue) String() string {
	if i == nil {
		return ""
	}
	return "ERROR:" + i.Reason()
}

func (i *TrojanIssue) GoString() string {
	return i.String()
}

func (i *TrojanIssue) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, i.String())
}

func (i *TrojanIssue) MarshalText() ([]byte, error) {
	return []byte(i.String()), nil
}

func (i *TrojanIssue) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}{Status: "ERROR", Reason: i.Reason()})
}

// TrojanCompareResult is the result of comparing one A candidate and one B
// candidate. Match is true only for MATCH:EXACT and MATCH:EQUIV.
type TrojanCompareResult struct {
	Match   bool
	Outcome string
	Reason  string
}

// TrojanNodeReport classifies one node in a snapshot using only its anonymous
// 1-based ordinal, fixed category, fixed reason, and optional peer ordinal.
type TrojanNodeReport struct {
	Ordinal     int
	Category    string
	Reason      string
	PeerOrdinal int
}

// TrojanBinding is a one-to-one match between two candidate positions.
// Only the anonymous ordinals are reportable; the original IDs and identity
// are kept privately in memory to validate later old bindings.
type TrojanBinding struct {
	AOrdinal int
	BOrdinal int
	aID      string
	bID      string
	identity trojanIdentity
}

func (b TrojanBinding) safeText() string {
	return fmt.Sprintf("TrojanBinding{A:%d,B:%d}", b.AOrdinal, b.BOrdinal)
}

func (b TrojanBinding) String() string {
	return b.safeText()
}

func (b TrojanBinding) GoString() string {
	return b.safeText()
}

func (b TrojanBinding) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, b.safeText())
}

func (b TrojanBinding) MarshalText() ([]byte, error) {
	return []byte(b.safeText()), nil
}

func (b TrojanBinding) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		AOrdinal int `json:"a_ordinal"`
		BOrdinal int `json:"b_ordinal"`
	}{AOrdinal: b.AOrdinal, BOrdinal: b.BOrdinal})
}

// TrojanCategoryCounts holds the six snapshot classes in stable order.
type TrojanCategoryCounts struct {
	Match       int
	Ambig       int
	Missing     int
	CrossProto  int
	Unsupported int
	NoMatch     int
}

// Values returns the counts ordered match, ambiguous, missing, cross-protocol,
// unsupported, no-match.
func (c TrojanCategoryCounts) Values() [6]int {
	return [6]int{c.Match, c.Ambig, c.Missing, c.CrossProto, c.Unsupported, c.NoMatch}
}

type trojanFrozenNode struct {
	id       string
	ordinal  int
	identity trojanIdentity
	valid    bool
	category string
	reason   string
}

// TrojanSnapshot is the deterministic result of bilateral matching. It also
// privately freezes the lossless node state needed to validate old bindings.
type TrojanSnapshot struct {
	ReportsA []TrojanNodeReport
	ReportsB []TrojanNodeReport
	Pairs    []TrojanBinding
	CountsA  TrojanCategoryCounts
	CountsB  TrojanCategoryCounts
	stateA   []trojanFrozenNode
	stateB   []trojanFrozenNode
}

type trojanSnapshotReport struct {
	ReportsA []TrojanNodeReport   `json:"reports_a"`
	ReportsB []TrojanNodeReport   `json:"reports_b"`
	Pairs    []TrojanBinding      `json:"pairs"`
	CountsA  TrojanCategoryCounts `json:"counts_a"`
	CountsB  TrojanCategoryCounts `json:"counts_b"`
}

func (s TrojanSnapshot) reportOnly() trojanSnapshotReport {
	return trojanSnapshotReport{
		ReportsA: s.ReportsA,
		ReportsB: s.ReportsB,
		Pairs:    s.Pairs,
		CountsA:  s.CountsA,
		CountsB:  s.CountsB,
	}
}

func (s TrojanSnapshot) String() string {
	raw, err := json.Marshal(s.reportOnly())
	if err != nil {
		return "ERROR:ENCODE"
	}
	return string(raw)
}

func (s TrojanSnapshot) GoString() string {
	return s.String()
}

func (s TrojanSnapshot) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, s.String())
}

func (s TrojanSnapshot) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

func (s TrojanSnapshot) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.reportOnly())
}

// TrojanStaleBinding records an old binding that is no longer active. It
// contains only the old anonymous ordinal pair and a fixed reason code.
type TrojanStaleBinding struct {
	AOrdinal int
	BOrdinal int
	Reason   string
}

func (s TrojanStaleBinding) safeText() string {
	return fmt.Sprintf("TrojanStaleBinding{A:%d,B:%d,Reason:%s}", s.AOrdinal, s.BOrdinal, s.Reason)
}

func (s TrojanStaleBinding) String() string {
	return s.safeText()
}

func (s TrojanStaleBinding) GoString() string {
	return s.safeText()
}

func (s TrojanStaleBinding) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, s.safeText())
}

func (s TrojanStaleBinding) MarshalText() ([]byte, error) {
	return []byte(s.safeText()), nil
}

func (s TrojanStaleBinding) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		AOrdinal int    `json:"a_ordinal"`
		BOrdinal int    `json:"b_ordinal"`
		Reason   string `json:"reason"`
	}{AOrdinal: s.AOrdinal, BOrdinal: s.BOrdinal, Reason: s.Reason})
}

// TrojanSnapshotError reports a fail-closed snapshot input error using only
// side, anonymous 1-based ordinal, fixed status, and fixed reason code.
type TrojanSnapshotError struct {
	Side    string
	Ordinal int
	Status  string
	Reason  string
}

func (e *TrojanSnapshotError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s:%s:%d:%s", e.Status, e.Side, e.Ordinal, e.Reason)
}

func (e *TrojanSnapshotError) String() string {
	return e.Error()
}

func (e *TrojanSnapshotError) GoString() string {
	return "TrojanSnapshotError{" + e.Error() + "}"
}

func (e *TrojanSnapshotError) Format(f fmt.State, verb rune) {
	_, _ = io.WriteString(f, e.Error())
}

func (e *TrojanSnapshotError) MarshalText() ([]byte, error) {
	return []byte(e.Error()), nil
}

func (e *TrojanSnapshotError) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Status  string `json:"status"`
		Side    string `json:"side"`
		Ordinal int    `json:"ordinal"`
		Reason  string `json:"reason"`
	}{Status: e.Status, Side: e.Side, Ordinal: e.Ordinal, Reason: e.Reason})
}

// normalizeTrojanIdentity validates and canonicalizes one candidate. Only
// explicit Trojan over TCP with TLS is accepted. Missing required fields are
// rejected; SNI is never inferred from host; unknown and duplicate keys are
// rejected; name is ignored for identity purposes.
func normalizeTrojanIdentity(fields []TrojanField) (trojanIdentity, *TrojanIssue) {
	values := make(map[string]any, len(fields))
	for _, f := range fields {
		if _, exists := values[f.Key]; exists {
			return trojanIdentity{}, &TrojanIssue{Field: "duplicate"}
		}
		values[f.Key] = f.Value
	}

	allowed := map[string]bool{
		"name": true, "proto": true, "password": true, "host": true,
		"port": true, "tls": true, "sni": true, "alpn": true,
		"cert_mode": true, "cert_pin": true, "transport": true,
		"transport_params": true,
	}
	for _, f := range fields {
		if !allowed[f.Key] {
			return trojanIdentity{}, &TrojanIssue{Field: "unknown"}
		}
	}

	if issue := checkTrojanProto(values); issue != nil {
		return trojanIdentity{}, issue
	}

	password, issue := requiredString(values, "password")
	if issue != nil {
		return trojanIdentity{}, issue
	}
	rawHost, issue := requiredString(values, "host")
	if issue != nil {
		return trojanIdentity{}, issue
	}
	port, issue := requiredPort(values)
	if issue != nil {
		return trojanIdentity{}, issue
	}
	tlsValue, issue := requiredBool(values, "tls")
	if issue != nil {
		return trojanIdentity{}, issue
	}

	var rawSNI string
	var certMode string
	var certPin string
	if tlsValue {
		rawSNI, issue = requiredString(values, "sni")
		if issue != nil {
			return trojanIdentity{}, issue
		}
		certMode, issue = requiredString(values, "cert_mode")
		if issue != nil {
			return trojanIdentity{}, issue
		}
		if certMode == "pin" {
			certPin, issue = requiredString(values, "cert_pin")
			if issue != nil {
				return trojanIdentity{}, issue
			}
		}
	}

	transport, issue := requiredString(values, "transport")
	if issue != nil {
		return trojanIdentity{}, issue
	}

	// Unsupported combinations are rejected before value canonicalization.
	if !tlsValue {
		return trojanIdentity{}, &TrojanIssue{Category: TrojanCategoryUnsupported, Field: "TLS"}
	}
	if transport != "tcp" {
		return trojanIdentity{}, &TrojanIssue{Category: TrojanCategoryUnsupported, Field: "TRANSPORT"}
	}
	if certMode != "strict" && certMode != "pin" && certMode != "insecure" {
		return trojanIdentity{}, &TrojanIssue{Category: TrojanCategoryUnsupported, Field: "CERT_MODE"}
	}

	host, hostNormalized, issue := canonicalTrojanHost(rawHost)
	if issue != nil {
		return trojanIdentity{}, issue
	}
	sni, sniNormalized, issue := canonicalTrojanSNI(rawSNI)
	if issue != nil {
		return trojanIdentity{}, issue
	}
	alpn, issue := parseTrojanALPN(values)
	if issue != nil {
		return trojanIdentity{}, issue
	}
	if certMode == "strict" {
		if v, ok := values["cert_pin"]; ok && v != nil {
			return trojanIdentity{}, &TrojanIssue{Field: "cert_pin", Detail: "unexpected"}
		}
		certPin = ""
	}
	if certMode == "insecure" {
		if v, ok := values["cert_pin"]; ok && v != nil {
			s, ok := v.(string)
			if !ok {
				return trojanIdentity{}, &TrojanIssue{Field: "cert_pin", Detail: "type"}
			}
			if s != "" {
				return trojanIdentity{}, &TrojanIssue{Field: "cert_pin", Detail: "unexpected"}
			}
		}
		certPin = ""
	}
	if issue := validateTrojanTransportParams(values); issue != nil {
		return trojanIdentity{}, issue
	}

	return trojanIdentity{
		proto:      "trojan",
		password:   password,
		host:       host,
		port:       port,
		tls:        true,
		sni:        sni,
		alpn:       alpn,
		certMode:   certMode,
		certPin:    certPin,
		transport:  "tcp",
		normalized: hostNormalized || sniNormalized,
	}, nil
}

func checkTrojanProto(values map[string]any) *TrojanIssue {
	v, ok := values["proto"]
	if !ok || v == nil {
		return &TrojanIssue{Category: TrojanCategoryMissing, Field: "proto"}
	}
	s, ok := v.(string)
	if !ok {
		return &TrojanIssue{Field: "proto", Detail: "type"}
	}
	if s == "" {
		return &TrojanIssue{Category: TrojanCategoryMissing, Field: "proto"}
	}
	if s != "trojan" {
		return &TrojanIssue{Category: TrojanCategoryCrossProto, Field: "proto"}
	}
	return nil
}

func requiredString(values map[string]any, key string) (string, *TrojanIssue) {
	v, ok := values[key]
	if !ok || v == nil {
		return "", &TrojanIssue{Category: TrojanCategoryMissing, Field: key}
	}
	s, ok := v.(string)
	if !ok {
		return "", &TrojanIssue{Field: key, Detail: "type"}
	}
	if s == "" {
		return "", &TrojanIssue{Category: TrojanCategoryMissing, Field: key}
	}
	return s, nil
}

func requiredBool(values map[string]any, key string) (bool, *TrojanIssue) {
	v, ok := values[key]
	if !ok || v == nil {
		return false, &TrojanIssue{Category: TrojanCategoryMissing, Field: key}
	}
	b, ok := v.(bool)
	if !ok {
		return false, &TrojanIssue{Field: key, Detail: "type"}
	}
	return b, nil
}

func requiredPort(values map[string]any) (int, *TrojanIssue) {
	v, ok := values["port"]
	if !ok || v == nil {
		return 0, &TrojanIssue{Category: TrojanCategoryMissing, Field: "port"}
	}
	var port int
	switch n := v.(type) {
	case int:
		port = n
	case int64:
		port = int(n)
	case int32:
		port = int(n)
	case float64:
		if n < 1 || n > 65535 || n != float64(int(n)) {
			return 0, &TrojanIssue{Field: "port", Detail: "type"}
		}
		port = int(n)
	case json.Number:
		parsed, err := n.Int64()
		if err != nil {
			return 0, &TrojanIssue{Field: "port", Detail: "type"}
		}
		if parsed < 1 || parsed > 65535 {
			return 0, &TrojanIssue{Field: "port", Detail: "range"}
		}
		port = int(parsed)
	default:
		return 0, &TrojanIssue{Field: "port", Detail: "type"}
	}
	if port < 1 || port > 65535 {
		return 0, &TrojanIssue{Field: "port", Detail: "range"}
	}
	return port, nil
}

func canonicalTrojanHost(raw string) (string, bool, *TrojanIssue) {
	if !utf8.ValidString(raw) {
		return "", false, &TrojanIssue{Field: "host", Detail: "format"}
	}
	if strings.Contains(raw, ":") {
		addr, err := netip.ParseAddr(strings.ToLower(raw))
		if err != nil || addr.Zone() != "" {
			return "", false, &TrojanIssue{Field: "host", Detail: "format"}
		}
		canonical := strings.ToLower(addr.String())
		return canonical, canonical != raw, nil
	}
	lower := strings.ToLower(raw)
	trimmed := strings.TrimSuffix(lower, ".")
	if !validTrojanHostname(trimmed) {
		return "", false, &TrojanIssue{Field: "host", Detail: "format"}
	}
	return trimmed, trimmed != raw, nil
}

func canonicalTrojanSNI(raw string) (string, bool, *TrojanIssue) {
	if !utf8.ValidString(raw) {
		return "", false, &TrojanIssue{Field: "sni", Detail: "format"}
	}
	if strings.Contains(raw, "*") {
		return "", false, &TrojanIssue{Field: "sni", Detail: "wildcard"}
	}
	lower := strings.ToLower(raw)
	trimmed := strings.TrimSuffix(lower, ".")
	if !validTrojanHostname(trimmed) {
		return "", false, &TrojanIssue{Field: "sni", Detail: "format"}
	}
	return trimmed, trimmed != raw, nil
}

func validTrojanHostname(s string) bool {
	if s == "" || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == '/' || r == '\\' || r == '@' || r == '[' || r == ']' || r == '*' {
			return false
		}
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

func parseTrojanALPN(values map[string]any) ([]string, *TrojanIssue) {
	v, ok := values["alpn"]
	if !ok || v == nil {
		return nil, nil
	}
	var out []string
	switch a := v.(type) {
	case []string:
		out = make([]string, len(a))
		copy(out, a)
	case []any:
		out = make([]string, 0, len(a))
		for _, item := range a {
			s, ok := item.(string)
			if !ok {
				return nil, &TrojanIssue{Field: "alpn", Detail: "type"}
			}
			out = append(out, s)
		}
	default:
		return nil, &TrojanIssue{Field: "alpn", Detail: "type"}
	}
	for _, item := range out {
		if item == "" || !utf8.ValidString(item) {
			return nil, &TrojanIssue{Field: "alpn", Detail: "format"}
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func validateTrojanTransportParams(values map[string]any) *TrojanIssue {
	v, ok := values["transport_params"]
	if !ok || v == nil {
		return nil
	}
	switch p := v.(type) {
	case map[string]any:
		if len(p) != 0 {
			return &TrojanIssue{Field: "transport_params", Detail: "nonempty"}
		}
	case map[string]string:
		if len(p) != 0 {
			return &TrojanIssue{Field: "transport_params", Detail: "nonempty"}
		}
	default:
		return &TrojanIssue{Field: "transport_params", Detail: "type"}
	}
	return nil
}

// CompareTrojanNodes compares two candidates using the published reason order:
// cross-protocol, missing required fields, then password, host, port, TLS,
// SNI, ALPN (ordered with duplicates), certificate, transport. Display names
// are ignored. Unsupported TLS/transport combinations are rejected.
func CompareTrojanNodes(aFields, bFields []TrojanField) TrojanCompareResult {
	if issue := precheckTrojanProto(aFields); issue != nil {
		return issueResult(issue)
	}
	if issue := precheckTrojanProto(bFields); issue != nil {
		return issueResult(issue)
	}
	a, aIssue := normalizeTrojanIdentity(aFields)
	b, bIssue := normalizeTrojanIdentity(bFields)
	if issue := chooseTrojanIssue(aIssue, bIssue); issue != nil {
		return issueResult(issue)
	}

	switch {
	case a.password != b.password:
		return rejectResult("REJECT:CRED", "CRED")
	case a.host != b.host:
		return rejectResult("REJECT:HOST", "HOST")
	case a.port != b.port:
		return rejectResult("REJECT:PORT", "PORT")
	case a.tls != b.tls:
		return rejectResult("REJECT:TLS", "TLS")
	case a.sni != b.sni:
		return rejectResult("REJECT:SNI", "SNI")
	case !equalTrojanALPN(a.alpn, b.alpn):
		return rejectResult("REJECT:ALPN", "ALPN")
	case a.certMode != b.certMode || a.certPin != b.certPin:
		return rejectResult("REJECT:CERT", "CERT")
	case a.transport != b.transport:
		return rejectResult("REJECT:TRANSPORT", "TRANSPORT")
	}
	if a.normalized || b.normalized {
		return TrojanCompareResult{Match: true, Outcome: "MATCH:EQUIV", Reason: "EQUIV"}
	}
	return TrojanCompareResult{Match: true, Outcome: "MATCH:EXACT", Reason: "EXACT"}
}

func precheckTrojanProto(fields []TrojanField) *TrojanIssue {
	count := 0
	var value any
	for _, f := range fields {
		if f.Key == "proto" {
			count++
			value = f.Value
		}
	}
	if count > 1 {
		return &TrojanIssue{Field: "duplicate"}
	}
	if count == 0 || value == nil {
		return &TrojanIssue{Category: TrojanCategoryMissing, Field: "proto"}
	}
	s, ok := value.(string)
	if !ok {
		return &TrojanIssue{Field: "proto", Detail: "type"}
	}
	if s == "" {
		return &TrojanIssue{Category: TrojanCategoryMissing, Field: "proto"}
	}
	if s != "trojan" {
		return &TrojanIssue{Category: TrojanCategoryCrossProto, Field: "proto"}
	}
	return nil
}

func chooseTrojanIssue(a, b *TrojanIssue) *TrojanIssue {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	rank := func(i *TrojanIssue) int {
		switch i.Category {
		case TrojanCategoryCrossProto:
			return 0
		case TrojanCategoryMissing:
			return 1
		case TrojanCategoryUnsupported:
			return 2
		default:
			return 3
		}
	}
	if rank(b) < rank(a) {
		return b
	}
	return a
}

func issueResult(issue *TrojanIssue) TrojanCompareResult {
	return TrojanCompareResult{Outcome: issue.Outcome(), Reason: issue.Reason()}
}

func rejectResult(outcome, reason string) TrojanCompareResult {
	return TrojanCompareResult{Outcome: outcome, Reason: reason}
}

func equalTrojanALPN(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func validTrojanID(id string) bool {
	return id != "" && utf8.ValidString(id) && strings.TrimSpace(id) == id
}

func validateTrojanIDs(nodes []TrojanNodeInput, side string) *TrojanSnapshotError {
	seen := make(map[string]struct{}, len(nodes))
	for i, node := range nodes {
		ordinal := i + 1
		id := node.ID
		switch {
		case id == "":
			return &TrojanSnapshotError{Side: side, Ordinal: ordinal, Status: "ERROR", Reason: "ID_EMPTY"}
		case !utf8.ValidString(id):
			return &TrojanSnapshotError{Side: side, Ordinal: ordinal, Status: "ERROR", Reason: "ID_INVALID"}
		case strings.TrimSpace(id) != id:
			return &TrojanSnapshotError{Side: side, Ordinal: ordinal, Status: "ERROR", Reason: "ID_WHITESPACE"}
		}
		if _, dup := seen[id]; dup {
			return &TrojanSnapshotError{Side: side, Ordinal: ordinal, Status: "ERROR", Reason: "ID_DUPLICATE"}
		}
		seen[id] = struct{}{}
	}
	return nil
}

type trojanIdentityGroup struct {
	identity trojanIdentity
	a        []int
	b        []int
}

func findTrojanGroup(groups []*trojanIdentityGroup, id trojanIdentity) *trojanIdentityGroup {
	for _, group := range groups {
		if equalTrojanIdentity(group.identity, id) {
			return group
		}
	}
	return nil
}

// BuildTrojanSnapshot validates both sides' IDs fail-closed, normalizes both
// sides, groups identity-equivalent nodes by lossless field comparison, and
// binds only when both sides have exactly one candidate for that identity.
func BuildTrojanSnapshot(aNodes, bNodes []TrojanNodeInput) (TrojanSnapshot, *TrojanSnapshotError) {
	if err := validateTrojanIDs(aNodes, "A"); err != nil {
		return TrojanSnapshot{}, err
	}
	if err := validateTrojanIDs(bNodes, "B"); err != nil {
		return TrojanSnapshot{}, err
	}

	snap := TrojanSnapshot{
		ReportsA: make([]TrojanNodeReport, len(aNodes)),
		ReportsB: make([]TrojanNodeReport, len(bNodes)),
		stateA:   make([]trojanFrozenNode, len(aNodes)),
		stateB:   make([]trojanFrozenNode, len(bNodes)),
	}
	groups := make([]*trojanIdentityGroup, 0, len(aNodes)+len(bNodes))

	for i, node := range aNodes {
		ordinal := i + 1
		state := trojanFrozenNode{id: node.ID, ordinal: ordinal}
		id, issue := normalizeTrojanIdentity(node.Fields)
		if issue != nil {
			report := TrojanNodeReport{
				Ordinal:  ordinal,
				Category: reportCategory(issue),
				Reason:   issue.Reason(),
			}
			snap.ReportsA[i] = report
			state.category = report.Category
			state.reason = report.Reason
			snap.stateA[i] = state
			continue
		}
		id = cloneTrojanIdentity(id)
		state.identity = id
		state.valid = true
		snap.ReportsA[i] = TrojanNodeReport{Ordinal: ordinal}
		snap.stateA[i] = state
		group := findTrojanGroup(groups, id)
		if group == nil {
			group = &trojanIdentityGroup{identity: cloneTrojanIdentity(id)}
			groups = append(groups, group)
		}
		group.a = append(group.a, i)
	}

	for i, node := range bNodes {
		ordinal := i + 1
		state := trojanFrozenNode{id: node.ID, ordinal: ordinal}
		id, issue := normalizeTrojanIdentity(node.Fields)
		if issue != nil {
			report := TrojanNodeReport{
				Ordinal:  ordinal,
				Category: reportCategory(issue),
				Reason:   issue.Reason(),
			}
			snap.ReportsB[i] = report
			state.category = report.Category
			state.reason = report.Reason
			snap.stateB[i] = state
			continue
		}
		id = cloneTrojanIdentity(id)
		state.identity = id
		state.valid = true
		snap.ReportsB[i] = TrojanNodeReport{Ordinal: ordinal}
		snap.stateB[i] = state
		group := findTrojanGroup(groups, id)
		if group == nil {
			group = &trojanIdentityGroup{identity: cloneTrojanIdentity(id)}
			groups = append(groups, group)
		}
		group.b = append(group.b, i)
	}

	for _, group := range groups {
		switch {
		case len(group.a) > 1 || len(group.b) > 1:
			for _, ai := range group.a {
				snap.ReportsA[ai].Category = TrojanCategoryAmbig
				snap.ReportsA[ai].Reason = "AMBIG"
				snap.stateA[ai].category = TrojanCategoryAmbig
				snap.stateA[ai].reason = "AMBIG"
			}
			for _, bi := range group.b {
				snap.ReportsB[bi].Category = TrojanCategoryAmbig
				snap.ReportsB[bi].Reason = "AMBIG"
				snap.stateB[bi].category = TrojanCategoryAmbig
				snap.stateB[bi].reason = "AMBIG"
			}
		case len(group.a) == 1 && len(group.b) == 1:
			ai, bi := group.a[0], group.b[0]
			snap.ReportsA[ai].Category = TrojanCategoryMatch
			snap.ReportsA[ai].Reason = "MATCH"
			snap.ReportsA[ai].PeerOrdinal = bi + 1
			snap.ReportsB[bi].Category = TrojanCategoryMatch
			snap.ReportsB[bi].Reason = "MATCH"
			snap.ReportsB[bi].PeerOrdinal = ai + 1
			snap.stateA[ai].category = TrojanCategoryMatch
			snap.stateA[ai].reason = "MATCH"
			snap.stateB[bi].category = TrojanCategoryMatch
			snap.stateB[bi].reason = "MATCH"
			snap.Pairs = append(snap.Pairs, TrojanBinding{
				AOrdinal: ai + 1,
				BOrdinal: bi + 1,
				aID:      snap.stateA[ai].id,
				bID:      snap.stateB[bi].id,
				identity: cloneTrojanIdentity(group.identity),
			})
		case len(group.a) == 1:
			ai := group.a[0]
			snap.ReportsA[ai].Category = TrojanCategoryNoMatch
			snap.ReportsA[ai].Reason = "NO_MATCH"
			snap.stateA[ai].category = TrojanCategoryNoMatch
			snap.stateA[ai].reason = "NO_MATCH"
		case len(group.b) == 1:
			bi := group.b[0]
			snap.ReportsB[bi].Category = TrojanCategoryNoMatch
			snap.ReportsB[bi].Reason = "NO_MATCH"
			snap.stateB[bi].category = TrojanCategoryNoMatch
			snap.stateB[bi].reason = "NO_MATCH"
		}
	}

	sort.Slice(snap.Pairs, func(i, j int) bool {
		if snap.Pairs[i].AOrdinal != snap.Pairs[j].AOrdinal {
			return snap.Pairs[i].AOrdinal < snap.Pairs[j].AOrdinal
		}
		return snap.Pairs[i].BOrdinal < snap.Pairs[j].BOrdinal
	})
	snap.CountsA = countTrojanReports(snap.ReportsA)
	snap.CountsB = countTrojanReports(snap.ReportsB)
	return snap, nil
}

func reportCategory(issue *TrojanIssue) string {
	switch issue.Category {
	case TrojanCategoryCrossProto:
		return TrojanCategoryCrossProto
	case TrojanCategoryUnsupported:
		return TrojanCategoryUnsupported
	default:
		return TrojanCategoryMissing
	}
}

func countTrojanReports(reports []TrojanNodeReport) TrojanCategoryCounts {
	var c TrojanCategoryCounts
	for _, r := range reports {
		switch r.Category {
		case TrojanCategoryMatch:
			c.Match++
		case TrojanCategoryAmbig:
			c.Ambig++
		case TrojanCategoryMissing:
			c.Missing++
		case TrojanCategoryCrossProto:
			c.CrossProto++
		case TrojanCategoryUnsupported:
			c.Unsupported++
		case TrojanCategoryNoMatch:
			c.NoMatch++
		}
	}
	return c
}

func trojanStateByID(states []trojanFrozenNode) map[string]int {
	out := make(map[string]int, len(states))
	for i := range states {
		out[states[i].id] = i
	}
	return out
}

func trojanPairSet(snap TrojanSnapshot) map[[2]int]bool {
	out := make(map[[2]int]bool, len(snap.Pairs))
	for _, p := range snap.Pairs {
		out[[2]int{p.AOrdinal, p.BOrdinal}] = true
	}
	return out
}

func staleTrojanReason(prev TrojanBinding, next TrojanSnapshot, aByID, bByID map[string]int, paired map[[2]int]bool) string {
	if !validTrojanID(prev.aID) || !validTrojanID(prev.bID) || !validTrojanIdentity(prev.identity) {
		return "STALE:INVALID"
	}
	ai, okA := aByID[prev.aID]
	bi, okB := bByID[prev.bID]
	if !okA || !okB {
		return "STALE:REMOVED"
	}
	a := next.stateA[ai]
	b := next.stateB[bi]
	if a.category == TrojanCategoryAmbig || b.category == TrojanCategoryAmbig {
		return "STALE:AMBIG"
	}
	if !a.valid {
		return "STALE:" + a.reason
	}
	if !b.valid {
		return "STALE:" + b.reason
	}
	if paired[[2]int{a.ordinal, b.ordinal}] {
		if equalTrojanIdentity(prev.identity, a.identity) && equalTrojanIdentity(prev.identity, b.identity) {
			return ""
		}
		if field := firstTrojanDifference(prev.identity, a.identity); field != "" {
			return "STALE:" + field
		}
		if field := firstTrojanDifference(prev.identity, b.identity); field != "" {
			return "STALE:" + field
		}
		return "STALE:NO_MATCH"
	}
	if field := firstTrojanDifference(a.identity, b.identity); field != "" {
		return "STALE:" + field
	}
	if field := firstTrojanDifference(prev.identity, a.identity); field != "" {
		return "STALE:" + field
	}
	if field := firstTrojanDifference(prev.identity, b.identity); field != "" {
		return "STALE:" + field
	}
	return "STALE:NO_MATCH"
}

// InvalidateTrojanBindings returns old bindings that are not retained. An
// old binding is retained only when its exact ID pair still exists, both
// sides are valid and uniquely paired, and both current lossless identities
// are unchanged from the original identity frozen in the old binding.
func InvalidateTrojanBindings(prev []TrojanBinding, next TrojanSnapshot) []TrojanStaleBinding {
	aByID := trojanStateByID(next.stateA)
	bByID := trojanStateByID(next.stateB)
	paired := trojanPairSet(next)
	var stale []TrojanStaleBinding
	for _, p := range prev {
		reason := staleTrojanReason(p, next, aByID, bByID, paired)
		if reason == "" {
			continue
		}
		stale = append(stale, TrojanStaleBinding{
			AOrdinal: p.AOrdinal,
			BOrdinal: p.BOrdinal,
			Reason:   reason,
		})
	}
	sort.Slice(stale, func(i, j int) bool {
		if stale[i].AOrdinal != stale[j].AOrdinal {
			return stale[i].AOrdinal < stale[j].AOrdinal
		}
		return stale[i].BOrdinal < stale[j].BOrdinal
	})
	return stale
}

func firstTrojanDifference(a, b trojanIdentity) string {
	switch {
	case a.password != b.password:
		return "CRED"
	case a.host != b.host:
		return "HOST"
	case a.port != b.port:
		return "PORT"
	case a.tls != b.tls:
		return "TLS"
	case a.sni != b.sni:
		return "SNI"
	case !equalTrojanALPN(a.alpn, b.alpn):
		return "ALPN"
	case a.certMode != b.certMode || a.certPin != b.certPin:
		return "CERT"
	case a.transport != b.transport:
		return "TRANSPORT"
	}
	return ""
}

// String gives concise diagnostics for a compare result.
func (r TrojanCompareResult) String() string {
	return fmt.Sprintf("%s(match=%t)", r.Outcome, r.Match)
}
