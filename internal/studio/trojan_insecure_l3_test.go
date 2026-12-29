package studio

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func l3CredKey() string { return "password" }

func l3CloneValue(v any) any {
	switch x := v.(type) {
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out
	case []any:
		out := make([]any, len(x))
		copy(out, x)
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = val
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			out[k] = val
		}
		return out
	default:
		return v
	}
}

func l3CloneFields(fields []TrojanField) []TrojanField {
	out := make([]TrojanField, len(fields))
	for i, f := range fields {
		out[i] = TrojanField{Key: f.Key, Value: l3CloneValue(f.Value)}
	}
	return out
}

func l3BaseFields() []TrojanField {
	return []TrojanField{
		{Key: "name", Value: "edge-one"},
		{Key: "proto", Value: "trojan"},
		{Key: l3CredKey(), Value: "pw-one"},
		{Key: "host", Value: "node1.example.invalid"},
		{Key: "port", Value: 443},
		{Key: "tls", Value: true},
		{Key: "sni", Value: "front.example.invalid"},
		{Key: "alpn", Value: []string{"h2", "http/1.1"}},
		{Key: "cert_mode", Value: "strict"},
		{Key: "cert_pin", Value: nil},
		{Key: "transport", Value: "tcp"},
		{Key: "transport_params", Value: map[string]any{}},
	}
}

func l3With(base []TrojanField, delta ...TrojanField) []TrojanField {
	out := l3CloneFields(base)
	for _, d := range delta {
		found := false
		for i := range out {
			if out[i].Key == d.Key {
				out[i].Value = l3CloneValue(d.Value)
				found = true
				break
			}
		}
		if !found {
			out = append(out, TrojanField{Key: d.Key, Value: l3CloneValue(d.Value)})
		}
	}
	return out
}

func l3Without(base []TrojanField, key string) []TrojanField {
	out := make([]TrojanField, 0, len(base))
	for _, f := range base {
		if f.Key != key {
			out = append(out, TrojanField{Key: f.Key, Value: l3CloneValue(f.Value)})
		}
	}
	return out
}

func l3IssueReason(fields []TrojanField) string {
	_, issue := normalizeTrojanIdentity(fields)
	if issue == nil {
		return ""
	}
	return issue.Reason()
}

func l3MustBuild(t *testing.T, a, b []TrojanNodeInput) TrojanSnapshot {
	t.Helper()
	snap, err := BuildTrojanSnapshot(a, b)
	if err != nil {
		t.Fatalf("unexpected snapshot error: %s", err.Error())
	}
	return snap
}

func l3PairStrings(pairs []TrojanBinding) []string {
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = fmt.Sprintf("%d-%d", p.AOrdinal, p.BOrdinal)
	}
	return out
}

func l3FieldValue(fields []TrojanField, key string) (any, bool) {
	for _, f := range fields {
		if f.Key == key {
			return f.Value, true
		}
	}
	return nil, false
}

func l3RawURI(query string) string {
	u := "trojan://l3-pass-one@node.example.invalid:443"
	if query != "" {
		u += "?" + query
	}
	return u
}

func l3AdaptOK(t *testing.T, raw string) TrojanAdaptResult {
	t.Helper()
	res, err := AdaptTrojanRawURI(raw)
	if err != nil {
		t.Fatalf("unexpected adapt error: %s", err.Error())
	}
	return res
}

func l3AdaptReject(t *testing.T, raw string, want string) {
	t.Helper()
	res, err := AdaptTrojanRawURI(raw)
	if err == nil {
		t.Fatalf("expected adapt rejection %q for raw case, got result %s", want, res.String())
	}
	if err.Error() != want {
		t.Fatalf("adapt error got %q, want %q", err.Error(), want)
	}
}

func l3FormatAll(v any) string {
	var b strings.Builder
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		b.WriteString(fmt.Sprintf(format, v))
		b.WriteByte('\n')
	}
	j, err := json.Marshal(v)
	if err != nil {
		b.WriteString("JSON_ERROR\n")
	} else {
		b.Write(j)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestL3CoreCertModeInsecureMatrix(t *testing.T) {
	base := l3BaseFields()
	strict := base
	insecure := l3With(base, TrojanField{Key: "cert_mode", Value: "insecure"})
	pinA := l3With(base,
		TrojanField{Key: "cert_mode", Value: "pin"},
		TrojanField{Key: "cert_pin", Value: "pin-a"},
	)
	pinB := l3With(base,
		TrojanField{Key: "cert_mode", Value: "pin"},
		TrojanField{Key: "cert_pin", Value: "pin-b"},
	)

	cases := []struct {
		name    string
		a, b    []TrojanField
		outcome string
		reason  string
		match   bool
	}{
		{"insecure-vs-strict", insecure, strict, "REJECT:CERT", "CERT", false},
		{"strict-vs-insecure", strict, insecure, "REJECT:CERT", "CERT", false},
		{"insecure-vs-pin", insecure, pinA, "REJECT:CERT", "CERT", false},
		{"pin-vs-insecure", pinA, insecure, "REJECT:CERT", "CERT", false},
		{"strict-vs-pin", strict, pinA, "REJECT:CERT", "CERT", false},
		{"pin-vs-pin-different", pinA, pinB, "REJECT:CERT", "CERT", false},
		{"insecure-vs-insecure-exact", insecure, insecure, "MATCH:EXACT", "EXACT", true},
	}
	for _, tc := range cases {
		got := CompareTrojanNodes(tc.a, tc.b)
		if got.Outcome != tc.outcome || got.Reason != tc.reason || got.Match != tc.match {
			t.Errorf("%s: got outcome=%q reason=%q match=%t, want %q/%q/%t",
				tc.name, got.Outcome, got.Reason, got.Match, tc.outcome, tc.reason, tc.match)
		}
	}

	equiv := l3With(insecure,
		TrojanField{Key: "host", Value: "NODE1.EXAMPLE.INVALID."},
		TrojanField{Key: "sni", Value: "FRONT.EXAMPLE.INVALID."},
	)
	if got := CompareTrojanNodes(insecure, equiv); got.Outcome != "MATCH:EQUIV" || got.Reason != "EQUIV" || !got.Match {
		t.Errorf("insecure equivalence: got %+v, want MATCH:EQUIV/EQUIV", got)
	}
	ipv6A := l3With(insecure, TrojanField{Key: "host", Value: "2001:0DB8:0000:0000:0000:0000:0000:0001"})
	ipv6B := l3With(insecure, TrojanField{Key: "host", Value: "2001:db8::1"})
	if got := CompareTrojanNodes(ipv6A, ipv6B); got.Outcome != "MATCH:EQUIV" {
		t.Errorf("insecure IPv6 equivalence: got %q, want MATCH:EQUIV", got.Outcome)
	}

	badInsecurePin := l3With(insecure, TrojanField{Key: "cert_pin", Value: "pin-not-allowed"})
	if got := CompareTrojanNodes(base, badInsecurePin); got.Outcome != "REJECT:INVALID:cert_pin:unexpected" || got.Reason != "INVALID:cert_pin:unexpected" {
		t.Errorf("insecure + non-empty cert_pin: got %+v, want INVALID:cert_pin:unexpected", got)
	}
	if got := CompareTrojanNodes(badInsecurePin, badInsecurePin); got.Outcome != "REJECT:INVALID:cert_pin:unexpected" {
		t.Errorf("insecure + non-empty cert_pin both sides: got %q, want REJECT:INVALID:cert_pin:unexpected", got.Outcome)
	}
	explicitNilPin := l3With(insecure, TrojanField{Key: "cert_pin", Value: nil})
	if got := CompareTrojanNodes(insecure, explicitNilPin); got.Outcome != "MATCH:EXACT" {
		t.Errorf("insecure + nil cert_pin: got %q, want MATCH:EXACT", got.Outcome)
	}

	errorCases := []struct {
		name   string
		fields []TrojanField
		want   string
	}{
		{"missing-cert-mode", l3Without(base, "cert_mode"), "MISSING:cert_mode"},
		{"nil-cert-mode", l3With(base, TrojanField{Key: "cert_mode", Value: nil}), "MISSING:cert_mode"},
		{"cert-mode-bad-type", l3With(base, TrojanField{Key: "cert_mode", Value: 123}), "INVALID:cert_mode:type"},
		{"cert-mode-bad-value", l3With(base, TrojanField{Key: "cert_mode", Value: "off"}), "UNSUPPORTED:CERT_MODE"},
		{"missing-tls", l3Without(base, "tls"), "MISSING:tls"},
		{"missing-transport", l3Without(base, "transport"), "MISSING:transport"},
	}
	for _, tc := range errorCases {
		if got := l3IssueReason(tc.fields); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestL3CoreInsecureDoesNotExemptValidation(t *testing.T) {
	base := l3BaseFields()
	insecure := l3With(base, TrojanField{Key: "cert_mode", Value: "insecure"})

	cases := []struct {
		name   string
		fields []TrojanField
		want   string
	}{
		{"missing-sni", l3Without(insecure, "sni"), "MISSING:sni"},
		{"nil-sni", l3With(insecure, TrojanField{Key: "sni", Value: nil}), "MISSING:sni"},
		{"empty-sni", l3With(insecure, TrojanField{Key: "sni", Value: ""}), "MISSING:sni"},
		{"wildcard-sni", l3With(insecure, TrojanField{Key: "sni", Value: "*.example.invalid"}), "INVALID:sni:wildcard"},
		{"tls-false", l3With(insecure, TrojanField{Key: "tls", Value: false}), "UNSUPPORTED:TLS"},
		{"transport-ws", l3With(insecure, TrojanField{Key: "transport", Value: "ws"}), "UNSUPPORTED:TRANSPORT"},
		{"empty-credential", l3With(insecure, TrojanField{Key: l3CredKey(), Value: ""}), "MISSING:" + l3CredKey()},
		{"bad-host", l3With(insecure, TrojanField{Key: "host", Value: "bad..host"}), "INVALID:host:format"},
		{"port-zero", l3With(insecure, TrojanField{Key: "port", Value: 0}), "INVALID:port:range"},
		{"port-high", l3With(insecure, TrojanField{Key: "port", Value: 65536}), "INVALID:port:range"},
		{"port-wrong-type", l3With(insecure, TrojanField{Key: "port", Value: "443"}), "INVALID:port:type"},
		{"tcp-transport-params", l3With(insecure, TrojanField{Key: "transport_params", Value: map[string]any{"path": "/ws"}}), "INVALID:transport_params:nonempty"},
	}
	for _, tc := range cases {
		if got := l3IssueReason(tc.fields); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestL3CoreInsecureSnapshotInvalidation(t *testing.T) {
	strict := l3BaseFields()
	insecure := l3With(strict, TrojanField{Key: "cert_mode", Value: "insecure"})
	pin := l3With(strict,
		TrojanField{Key: "cert_mode", Value: "pin"},
		TrojanField{Key: "cert_pin", Value: "pin-a"},
	)

	sStrict := l3MustBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: strict}},
		[]TrojanNodeInput{{ID: "B1", Fields: strict}},
	)
	sInsecure := l3MustBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: insecure}},
		[]TrojanNodeInput{{ID: "B1", Fields: insecure}},
	)
	if got := l3PairStrings(sStrict.Pairs); !reflect.DeepEqual(got, []string{"1-1"}) {
		t.Fatalf("strict snapshot pairs got %v", got)
	}
	if got := l3PairStrings(sInsecure.Pairs); !reflect.DeepEqual(got, []string{"1-1"}) {
		t.Fatalf("insecure snapshot pairs got %v", got)
	}
	wantStale := []TrojanStaleBinding{{AOrdinal: 1, BOrdinal: 1, Reason: "STALE:CERT"}}
	if got := InvalidateTrojanBindings(sStrict.Pairs, sInsecure); !reflect.DeepEqual(got, wantStale) {
		t.Errorf("strict->insecure stale got %+v, want %+v", got, wantStale)
	}
	if got := InvalidateTrojanBindings(sInsecure.Pairs, sStrict); !reflect.DeepEqual(got, wantStale) {
		t.Errorf("insecure->strict stale got %+v, want %+v", got, wantStale)
	}

	sOneSided := l3MustBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: strict}},
		[]TrojanNodeInput{{ID: "B1", Fields: insecure}},
	)
	if len(sOneSided.Pairs) != 0 {
		t.Fatalf("strict vs insecure must not bind, got %v", l3PairStrings(sOneSided.Pairs))
	}
	if got := InvalidateTrojanBindings(sStrict.Pairs, sOneSided); !reflect.DeepEqual(got, wantStale) {
		t.Errorf("one-sided strict/insecure stale got %+v, want %+v", got, wantStale)
	}

	sCross := l3MustBuild(t,
		[]TrojanNodeInput{
			{ID: "A1", Fields: strict},
			{ID: "A2", Fields: insecure},
			{ID: "A3", Fields: pin},
		},
		[]TrojanNodeInput{
			{ID: "B1", Fields: insecure},
			{ID: "B2", Fields: strict},
			{ID: "B3", Fields: pin},
		},
	)
	if got := l3PairStrings(sCross.Pairs); !reflect.DeepEqual(got, []string{"1-2", "2-1", "3-3"}) {
		t.Errorf("cross-mode snapshot pairs got %v, want [1-2 2-1 3-3]", got)
	}
}

func TestL3CertModeReportDTOAndRedaction(t *testing.T) {
	strict := l3With(l3BaseFields(),
		TrojanField{Key: "name", Value: "l3-name-marker"},
		TrojanField{Key: l3CredKey(), Value: "l3-cred-marker"},
		TrojanField{Key: "host", Value: "l3-host-marker.example.invalid"},
		TrojanField{Key: "sni", Value: "l3-sni-marker.example.invalid"},
		TrojanField{Key: "alpn", Value: []string{"l3-alpn-marker"}},
	)
	insecure := l3With(strict, TrojanField{Key: "cert_mode", Value: "insecure"})
	pin := l3With(strict,
		TrojanField{Key: "cert_mode", Value: "pin"},
		TrojanField{Key: "cert_pin", Value: "l3-pin-marker"},
	)
	invalid := l3Without(strict, "cert_mode")

	snap := l3MustBuild(t,
		[]TrojanNodeInput{
			{ID: "id-name-marker-A1", Fields: strict},
			{ID: "id-name-marker-A2", Fields: insecure},
			{ID: "id-name-marker-A3", Fields: pin},
			{ID: "id-name-marker-A4", Fields: invalid},
		},
		[]TrojanNodeInput{
			{ID: "id-name-marker-B1", Fields: strict},
			{ID: "id-name-marker-B2", Fields: insecure},
			{ID: "id-name-marker-B3", Fields: pin},
			{ID: "id-name-marker-B4", Fields: invalid},
		},
	)
	want := []TrojanCertModeReport{
		{Ordinal: 1, CertMode: "strict", InsecureTLS: false},
		{Ordinal: 2, CertMode: "insecure", InsecureTLS: true},
		{Ordinal: 3, CertMode: "pin", InsecureTLS: false},
		{Ordinal: 4, CertMode: "", InsecureTLS: false},
	}
	if got := snap.CertModeReportsA(); !reflect.DeepEqual(got, want) {
		t.Errorf("CertModeReportsA got %+v, want %+v", got, want)
	}
	if got := snap.CertModeReportsB(); !reflect.DeepEqual(got, want) {
		t.Errorf("CertModeReportsB got %+v, want %+v", got, want)
	}
	if got, ok := snap.CertModeReport("A", 2); !ok || got != want[1] {
		t.Errorf("CertModeReport(A,2) got %+v ok=%t, want %+v", got, ok, want[1])
	}
	if got, ok := snap.CertModeReport("B", 1); !ok || got != want[0] {
		t.Errorf("CertModeReport(B,1) got %+v ok=%t, want %+v", got, ok, want[0])
	}
	if _, ok := snap.CertModeReport("A", 0); ok {
		t.Errorf("CertModeReport ordinal 0 must fail closed")
	}
	if _, ok := snap.CertModeReport("A", 5); ok {
		t.Errorf("CertModeReport out-of-range ordinal must fail closed")
	}
	if _, ok := snap.CertModeReport("C", 1); ok {
		t.Errorf("CertModeReport invalid side must fail closed")
	}

	markers := []string{
		"id-name-marker", "l3-name-marker", "l3-cred-marker",
		"l3-host-marker.example.invalid", "l3-sni-marker.example.invalid",
		"l3-alpn-marker", "l3-pin-marker",
	}
	formatted := l3FormatAll(snap.CertModeReportsA()) + l3FormatAll(snap.CertModeReportsB()) + l3FormatAll(snap)
	for _, marker := range markers {
		if strings.Contains(formatted, marker) {
			t.Errorf("cert-mode report/redacted snapshot leaked marker %q", marker)
		}
	}

	rawSnap, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("snapshot JSON error: %v", err)
	}
	var snapMap map[string]any
	if err := json.Unmarshal(rawSnap, &snapMap); err != nil {
		t.Fatalf("snapshot JSON decode error: %v", err)
	}
	if len(snapMap) != 5 {
		t.Errorf("snapshot JSON top-level fields got %d (%v), want 5", len(snapMap), snapMap)
	}
	for _, key := range []string{"reports_a", "reports_b", "pairs", "counts_a", "counts_b"} {
		if _, ok := snapMap[key]; !ok {
			t.Errorf("snapshot JSON missing existing field %q", key)
		}
	}
	reportsRaw, _ := snapMap["reports_a"].([]any)
	if len(reportsRaw) == 0 {
		t.Errorf("snapshot JSON reports_a must be non-empty")
	} else if reportObj, ok := reportsRaw[0].(map[string]any); !ok || len(reportObj) != 4 {
		t.Errorf("snapshot report JSON shape changed: %v", reportsRaw[0])
	} else {
		for _, key := range []string{"Ordinal", "Category", "Reason", "PeerOrdinal"} {
			if _, ok := reportObj[key]; !ok {
				t.Errorf("snapshot report JSON missing existing field %q", key)
			}
		}
	}
	if len(snap.Pairs) == 0 {
		t.Fatalf("expected pairs for binding JSON check")
	}
	rawBinding, _ := json.Marshal(snap.Pairs[0])
	var bindingMap map[string]any
	_ = json.Unmarshal(rawBinding, &bindingMap)
	if len(bindingMap) != 2 {
		t.Errorf("binding JSON fields got %v, want only a_ordinal/b_ordinal", bindingMap)
	}

	rawDTO, _ := json.Marshal(snap.CertModeReportsA()[1])
	var dtoMap map[string]any
	_ = json.Unmarshal(rawDTO, &dtoMap)
	if dtoMap["cert_mode"] != "insecure" || dtoMap["insecure_tls"] != true || dtoMap["ordinal"] != float64(2) {
		t.Errorf("cert-mode DTO JSON got %v, want ordinal=2 cert_mode=insecure insecure_tls=true", dtoMap)
	}
}

func TestL3AdaptDefaultsAndNameSeparation(t *testing.T) {
	res := l3AdaptOK(t, "trojan://l3-pass-one@node.example.invalid:443?sni=front.example.invalid#display-node-one")
	wantMeta := TrojanAdaptMetadata{
		TLSSource:       "protocol_default",
		TransportSource: "protocol_default",
		CertModeSource:  "default_strict",
		CertMode:        "strict",
		InsecureTLS:     false,
	}
	if res.Metadata != wantMeta {
		t.Errorf("metadata got %+v, want %+v", res.Metadata, wantMeta)
	}
	if v, _ := l3FieldValue(res.Fields, "tls"); v != true {
		t.Errorf("default tls got %v, want true", v)
	}
	if v, _ := l3FieldValue(res.Fields, "transport"); v != "tcp" {
		t.Errorf("default transport got %v, want tcp", v)
	}
	if v, _ := l3FieldValue(res.Fields, "cert_mode"); v != "strict" {
		t.Errorf("default cert_mode got %v, want strict", v)
	}
	if _, ok := l3FieldValue(res.Fields, "cert_pin"); ok {
		t.Errorf("default strict must not include cert_pin field")
	}
	if v, _ := l3FieldValue(res.Fields, "name"); v != "display-node-one" {
		t.Errorf("fragment name got %v, want display-node-one", v)
	}
	id, issue := normalizeTrojanIdentity(res.Fields)
	if issue != nil {
		t.Fatalf("default adapted fields rejected: %s", issue.Reason())
	}
	if id.tls != true || id.transport != "tcp" || id.certMode != "strict" || id.certPin != "" {
		t.Errorf("normalized default identity got tls=%t transport=%q cert=%q pin=%q", id.tls, id.transport, id.certMode, id.certPin)
	}
	if id.normalized {
		t.Errorf("already-canonical default identity should not be marked normalized")
	}

	resOtherName := l3AdaptOK(t, "trojan://l3-pass-one@node.example.invalid:443?sni=front.example.invalid#display-node-two")
	if got := CompareTrojanNodes(res.Fields, resOtherName.Fields); got.Outcome != "MATCH:EXACT" || got.Reason != "EXACT" {
		t.Errorf("name separation compare got %+v, want MATCH:EXACT", got)
	}
}

func TestL3AdaptTLSMatrix(t *testing.T) {
	truthy := []struct {
		query string
	}{
		{"tls=1"}, {"tls=true"}, {"tls=%20TrUe%20"},
	}
	for _, tc := range truthy {
		res := l3AdaptOK(t, l3RawURI(tc.query+"&sni=front.example.invalid"))
		if v, _ := l3FieldValue(res.Fields, "tls"); v != true {
			t.Errorf("%s: tls field got %v, want true", tc.query, v)
		}
		if got := l3IssueReason(res.Fields); got != "" {
			t.Errorf("%s: normalized issue got %q, want valid", tc.query, got)
		}
		if res.Metadata.TLSSource != "uri_tls" {
			t.Errorf("%s: tls_source got %q, want uri_tls", tc.query, res.Metadata.TLSSource)
		}
	}
	falsy := []string{"tls=0", "tls=false", "tls=%20FALSE%20"}
	for _, q := range falsy {
		res := l3AdaptOK(t, l3RawURI(q+"&sni=front.example.invalid"))
		if v, _ := l3FieldValue(res.Fields, "tls"); v != false {
			t.Errorf("%s: tls field got %v, want false", q, v)
		}
		if got := l3IssueReason(res.Fields); got != "UNSUPPORTED:TLS" {
			t.Errorf("%s: core issue got %q, want UNSUPPORTED:TLS", q, got)
		}
		if res.Metadata.TLSSource != "uri_tls" {
			t.Errorf("%s: tls_source got %q, want uri_tls", q, res.Metadata.TLSSource)
		}
	}
	invalidBools := []string{"tls=yes", "tls=no", "tls=on", "tls=off", "tls=", "tls=2"}
	for _, q := range invalidBools {
		l3AdaptReject(t, l3RawURI(q+"&sni=front.example.invalid"), "INVALID:tls:value")
	}

	resSecTLS := l3AdaptOK(t, l3RawURI("security=tls&sni=front.example.invalid"))
	if v, _ := l3FieldValue(resSecTLS.Fields, "tls"); v != true {
		t.Errorf("security=tls field got %v, want true", v)
	}
	if resSecTLS.Metadata.TLSSource != "uri_security" {
		t.Errorf("security=tls source got %q, want uri_security", resSecTLS.Metadata.TLSSource)
	}
	if got := l3IssueReason(resSecTLS.Fields); got != "" {
		t.Errorf("security=tls core issue got %q, want valid", got)
	}
	for _, q := range []string{"security=none", "security=reality"} {
		res := l3AdaptOK(t, l3RawURI(q+"&sni=front.example.invalid"))
		if v, _ := l3FieldValue(res.Fields, "tls"); v != false {
			t.Errorf("%s field got %v, want false pass-through", q, v)
		}
		if got := l3IssueReason(res.Fields); got != "UNSUPPORTED:TLS" {
			t.Errorf("%s core issue got %q, want UNSUPPORTED:TLS", q, got)
		}
	}

	bothOK := l3AdaptOK(t, l3RawURI("tls=1&security=tls&sni=front.example.invalid"))
	if v, _ := l3FieldValue(bothOK.Fields, "tls"); v != true || bothOK.Metadata.TLSSource != "uri_tls+security" {
		t.Errorf("tls+security consistent true got tls=%v source=%q", v, bothOK.Metadata.TLSSource)
	}
	bothFalse := l3AdaptOK(t, l3RawURI("tls=0&security=none&sni=front.example.invalid"))
	if v, _ := l3FieldValue(bothFalse.Fields, "tls"); v != false || l3IssueReason(bothFalse.Fields) != "UNSUPPORTED:TLS" {
		t.Errorf("tls+security consistent false got tls=%v issue=%q", v, l3IssueReason(bothFalse.Fields))
	}
	for _, q := range []string{"tls=1&security=none", "tls=0&security=tls"} {
		l3AdaptReject(t, l3RawURI(q+"&sni=front.example.invalid"), "CONFLICT:tls")
	}
}

func TestL3AdaptTransportMatrixAndBoundary(t *testing.T) {
	resDefault := l3AdaptOK(t, l3RawURI("sni=front.example.invalid"))
	if v, _ := l3FieldValue(resDefault.Fields, "transport"); v != "tcp" || resDefault.Metadata.TransportSource != "protocol_default" {
		t.Errorf("default transport got %v source=%q", v, resDefault.Metadata.TransportSource)
	}
	if got := l3IssueReason(resDefault.Fields); got != "" {
		t.Errorf("default transport core issue got %q", got)
	}

	explicit := []struct {
		query string
		want  string
		src   string
	}{
		{"type=ws", "ws", "uri_type"},
		{"type=grpc", "grpc", "uri_type"},
		{"network=ws", "ws", "uri_network"},
		{"type=ws&network=ws", "ws", "uri_type+network"},
	}
	for _, tc := range explicit {
		res := l3AdaptOK(t, l3RawURI(tc.query+"&sni=front.example.invalid"))
		if v, _ := l3FieldValue(res.Fields, "transport"); v != tc.want {
			t.Errorf("%s: transport field got %v, want %s", tc.query, v, tc.want)
		}
		if res.Metadata.TransportSource != tc.src {
			t.Errorf("%s: transport_source got %q, want %q", tc.query, res.Metadata.TransportSource, tc.src)
		}
		if got := l3IssueReason(res.Fields); got != "UNSUPPORTED:TRANSPORT" {
			t.Errorf("%s: core issue got %q, want UNSUPPORTED:TRANSPORT", tc.query, got)
		}
	}
	for _, q := range []string{"type=ws&network=grpc", "type=tcp&network=ws", "type=&network=tcp"} {
		l3AdaptReject(t, l3RawURI(q+"&sni=front.example.invalid"), "CONFLICT:transport")
	}
	resEmptyType := l3AdaptOK(t, l3RawURI("type=&sni=front.example.invalid"))
	if got := l3IssueReason(resEmptyType.Fields); got != "MISSING:transport" {
		t.Errorf("explicit empty type must not default to tcp; core issue got %q, want MISSING:transport", got)
	}

	for _, key := range []string{"path", "host", "servicename", "mode"} {
		res := l3AdaptOK(t, l3RawURI("type=tcp&"+key+"=non-tcp-value&sni=front.example.invalid"))
		if v, _ := l3FieldValue(res.Fields, "transport_params"); v == nil {
			t.Errorf("tcp %s: transport_params missing", key)
		}
		if got := l3IssueReason(res.Fields); got != "INVALID:transport_params:nonempty" {
			t.Errorf("tcp with %s: core issue got %q, want INVALID:transport_params:nonempty", key, got)
		}
		resInsecure := l3AdaptOK(t, l3RawURI("allowinsecure=1&type=tcp&"+key+"=non-tcp-value&sni=front.example.invalid"))
		if got := l3IssueReason(resInsecure.Fields); got != "INVALID:transport_params:nonempty" {
			t.Errorf("insecure tcp with %s must not ignore param: got %q", key, got)
		}
		resWS := l3AdaptOK(t, l3RawURI("type=ws&"+key+"=non-tcp-value&sni=front.example.invalid"))
		if v, _ := l3FieldValue(resWS.Fields, "transport"); v != "ws" {
			t.Errorf("ws with %s: transport got %v, want ws (never disguised as tcp)", key, v)
		}
		if got := l3IssueReason(resWS.Fields); got != "UNSUPPORTED:TRANSPORT" {
			t.Errorf("ws with %s: core issue got %q, want UNSUPPORTED:TRANSPORT", key, got)
		}
	}

	for _, q := range []string{"peer=value", "fp=chrome", "udp=1", "name=query-name", "x-extra=1"} {
		l3AdaptReject(t, l3RawURI(q+"&sni=front.example.invalid"), "UNKNOWN_PARAM")
	}
}

func TestL3AdaptCertModeAndPinMatrix(t *testing.T) {
	for _, key := range []string{"allowinsecure", "skip-cert-verify", "insecure"} {
		for _, rawVal := range []string{"1", "true", "%20TRUE%20"} {
			res := l3AdaptOK(t, l3RawURI("sni=front.example.invalid&"+key+"="+rawVal))
			if res.Metadata.CertMode != "insecure" || !res.Metadata.InsecureTLS || res.Metadata.CertModeSource != "uri_"+key {
				t.Errorf("%s=%s metadata got %+v", key, rawVal, res.Metadata)
			}
			id, issue := normalizeTrojanIdentity(res.Fields)
			if issue != nil || id.certMode != "insecure" {
				t.Errorf("%s=%s normalized got mode=%q issue=%v", key, rawVal, id.certMode, issue)
			}
		}
		for _, rawVal := range []string{"0", "false", "%20False%20"} {
			res := l3AdaptOK(t, l3RawURI("sni=front.example.invalid&"+key+"="+rawVal))
			if res.Metadata.CertMode != "strict" || res.Metadata.InsecureTLS || res.Metadata.CertModeSource != "uri_"+key {
				t.Errorf("%s=%s metadata got %+v", key, rawVal, res.Metadata)
			}
			id, issue := normalizeTrojanIdentity(res.Fields)
			if issue != nil || id.certMode != "strict" {
				t.Errorf("%s=%s normalized got mode=%q issue=%v", key, rawVal, id.certMode, issue)
			}
		}
		for _, rawVal := range []string{"yes", "no", "on", "off", "", "2", "-1"} {
			l3AdaptReject(t, l3RawURI("sni=front.example.invalid&"+key+"="+rawVal), "INVALID:"+key+":value")
		}
	}

	explicitCases := []struct {
		query     string
		mode      string
		src       string
		insecure  bool
		coreValid bool
	}{
		{"cert_mode=strict", "strict", "uri_cert_mode", false, true},
		{"cert_mode=insecure", "insecure", "uri_cert_mode", true, true},
		{"cert_mode=STRICT", "strict", "uri_cert_mode", false, true},
	}
	for _, tc := range explicitCases {
		res := l3AdaptOK(t, l3RawURI(tc.query+"&sni=front.example.invalid"))
		if res.Metadata.CertMode != tc.mode || res.Metadata.CertModeSource != tc.src || res.Metadata.InsecureTLS != tc.insecure {
			t.Errorf("%s metadata got %+v", tc.query, res.Metadata)
		}
		if got := l3IssueReason(res.Fields); (got == "") != tc.coreValid {
			t.Errorf("%s core issue got %q, want valid=%t", tc.query, got, tc.coreValid)
		}
	}
	resExplicitPin := l3AdaptOK(t, l3RawURI("cert_mode=pin&cert_pin=l3-pin-value&sni=front.example.invalid"))
	if resExplicitPin.Metadata.CertMode != "pin" || resExplicitPin.Metadata.InsecureTLS || resExplicitPin.Metadata.CertModeSource != "uri_cert_mode" {
		t.Errorf("cert_mode=pin metadata got %+v", resExplicitPin.Metadata)
	}
	id, issue := normalizeTrojanIdentity(resExplicitPin.Fields)
	if issue != nil || id.certMode != "pin" || id.certPin != "l3-pin-value" {
		t.Errorf("cert_mode=pin normalized got mode=%q pin-present=%t issue=%v", id.certMode, id.certPin != "", issue)
	}
	resPinMissing := l3AdaptOK(t, l3RawURI("cert_mode=pin&sni=front.example.invalid"))
	if got := l3IssueReason(resPinMissing.Fields); got != "MISSING:cert_pin" {
		t.Errorf("cert_mode=pin without pin core issue got %q, want MISSING:cert_pin", got)
	}
	for _, q := range []string{"cert_mode=off", "cert_mode=", "cert_mode=bogus"} {
		l3AdaptReject(t, l3RawURI(q+"&sni=front.example.invalid"), "UNSUPPORTED:CERT_MODE")
	}

	conflictQueries := []string{
		"allowinsecure=1&skip-cert-verify=1",
		"allowinsecure=0&insecure=false",
		"allowinsecure=1&insecure=1",
		"cert_mode=insecure&allowinsecure=1",
		"cert_mode=strict&insecure=0",
		"cert_mode=pin&skip-cert-verify=false&cert_pin=l3-pin-value",
	}
	for _, q := range conflictQueries {
		l3AdaptReject(t, l3RawURI("sni=front.example.invalid&"+q), "CONFLICT:cert_mode")
	}

	resPin := l3AdaptOK(t, l3RawURI("sni=front.example.invalid&cert_pin=l3-pin-value"))
	if resPin.Metadata.CertMode != "pin" || resPin.Metadata.InsecureTLS || resPin.Metadata.CertModeSource != "uri_cert_pin" {
		t.Errorf("pin via cert_pin metadata got %+v", resPin.Metadata)
	}
	id, issue = normalizeTrojanIdentity(resPin.Fields)
	if issue != nil || id.certMode != "pin" || id.certPin != "l3-pin-value" {
		t.Errorf("pin via cert_pin normalized got mode=%q pin-present=%t issue=%v", id.certMode, id.certPin != "", issue)
	}
	pinRejectQueries := []string{
		"allowinsecure=1&cert_pin=l3-pin-value",
		"skip-cert-verify=true&cert_pin=l3-pin-value",
		"insecure=1&cert_pin=l3-pin-value",
		"allowinsecure=0&cert_pin=l3-pin-value",
		"cert_mode=insecure&cert_pin=l3-pin-value",
		"cert_mode=strict&cert_pin=l3-pin-value",
	}
	for _, q := range pinRejectQueries {
		l3AdaptReject(t, l3RawURI("sni=front.example.invalid&"+q), "INVALID:cert_pin:unexpected")
	}
	resEmptyPin := l3AdaptOK(t, l3RawURI("sni=front.example.invalid&cert_pin="))
	if resEmptyPin.Metadata.CertMode != "strict" || resEmptyPin.Metadata.CertModeSource != "default_strict" {
		t.Errorf("empty cert_pin should behave as undeclared strict default, got %+v", resEmptyPin.Metadata)
	}
	if got := l3IssueReason(resEmptyPin.Fields); got != "" {
		t.Errorf("empty cert_pin strict default core issue got %q", got)
	}
	resEmptyPinExplicit := l3AdaptOK(t, l3RawURI("sni=front.example.invalid&cert_mode=pin&cert_pin="))
	if got := l3IssueReason(resEmptyPinExplicit.Fields); got != "MISSING:cert_pin" {
		t.Errorf("explicit pin with empty cert_pin core issue got %q, want MISSING:cert_pin", got)
	}
}

func TestL3AdaptInsecureDoesNotExemptValidation(t *testing.T) {
	coreReject := []struct {
		query string
		want  string
	}{
		{"allowinsecure=1", "MISSING:sni"},
		{"allowinsecure=1&sni=", "MISSING:sni"},
		{"allowinsecure=1&sni=*.example.invalid", "INVALID:sni:wildcard"},
		{"allowinsecure=1&tls=false&sni=front.example.invalid", "UNSUPPORTED:TLS"},
		{"allowinsecure=1&type=ws&sni=front.example.invalid", "UNSUPPORTED:TRANSPORT"},
		{"allowinsecure=1&sni=front.example.invalid&sni=other.example.invalid", "DUPLICATE_PARAM"},
	}
	for _, tc := range coreReject {
		if tc.want == "DUPLICATE_PARAM" {
			l3AdaptReject(t, l3RawURI(tc.query), tc.want)
			continue
		}
		res := l3AdaptOK(t, l3RawURI(tc.query))
		if got := l3IssueReason(res.Fields); got != tc.want {
			t.Errorf("%s: core issue got %q, want %q", tc.query, got, tc.want)
		}
	}

	for _, raw := range []string{
		"trojan://@node.example:443?sni=front.example.invalid&allowinsecure=1",
		"trojan://node.example:443?sni=front.example.invalid&allowinsecure=1",
	} {
		l3AdaptReject(t, raw, "INVALID:credential:empty")
	}
	for _, raw := range []string{
		"trojan://pw@node.example:0?sni=front.example.invalid&allowinsecure=1",
		"trojan://pw@node.example:65536?sni=front.example.invalid&allowinsecure=1",
		"trojan://pw@node.example?sni=front.example.invalid&allowinsecure=1",
	} {
		l3AdaptReject(t, raw, "INVALID:port")
	}
	for _, raw := range []string{
		"trojan://pw@node.example:abc?sni=front.example.invalid",
		"trojan://pw@node.example:-1?sni=front.example.invalid",
	} {
		if _, err := AdaptTrojanRawURI(raw); err == nil {
			t.Errorf("invalid port URI must be rejected: %s", raw)
		}
	}
	resBadHost := l3AdaptOK(t, "trojan://pw@bad..host:443?sni=front.example.invalid&allowinsecure=1")
	if got := l3IssueReason(resBadHost.Fields); got != "INVALID:host:format" {
		t.Errorf("bad host under insecure: old issue got %q, want INVALID:host:format", got)
	}
}

func TestL3AdaptDuplicatesPercentALPNAndRedaction(t *testing.T) {
	dupQueries := []string{
		"sni=a&SNI=b",
		"sni=a&sni=b",
		"%73ni=a&sni=b",
		"allow%49nsecure=1&allowinsecure=0",
		"type=tcp&TYPE=tcp",
	}
	for _, q := range dupQueries {
		l3AdaptReject(t, l3RawURI(q), "DUPLICATE_PARAM")
	}
	badPercent := []string{
		l3RawURI("sni=%zz"),
		l3RawURI("%zz=1"),
		"trojan://p%w@node.example.invalid:443?sni=front.example.invalid",
		l3RawURI("sni=front.example.invalid#bad%zz"),
	}
	for _, raw := range badPercent {
		l3AdaptReject(t, raw, "INVALID:percent_encoding")
	}

	resPercent := l3AdaptOK(t, l3RawURI("%73ni=%66ront.example.invalid&allow%69nsecure=1"))
	if v, _ := l3FieldValue(resPercent.Fields, "sni"); v != "front.example.invalid" {
		t.Errorf("percent-decoded sni got %v, want front.example.invalid", v)
	}
	if resPercent.Metadata.CertMode != "insecure" || !resPercent.Metadata.InsecureTLS {
		t.Errorf("percent-decoded key cert_mode metadata got %+v", resPercent.Metadata)
	}
	if got := l3IssueReason(resPercent.Fields); got != "" {
		t.Errorf("percent-decoded key core issue got %q", got)
	}

	resALPN := l3AdaptOK(t, l3RawURI("sni=front.example.invalid&alpn=h2,http/1.1,h2"))
	alpn, _ := l3FieldValue(resALPN.Fields, "alpn")
	if !reflect.DeepEqual(alpn, []string{"h2", "http/1.1", "h2"}) {
		t.Errorf("alpn got %#v, want ordered duplicates [h2 http/1.1 h2]", alpn)
	}
	alpnExact := l3With(resALPN.Fields, TrojanField{Key: "alpn", Value: []string{"h2", "http/1.1", "h2"}})
	if got := CompareTrojanNodes(resALPN.Fields, alpnExact); got.Outcome != "MATCH:EXACT" {
		t.Errorf("alpn adapter/core exact got %q, want MATCH:EXACT", got.Outcome)
	}
	alpnReordered := l3With(resALPN.Fields, TrojanField{Key: "alpn", Value: []string{"http/1.1", "h2", "h2"}})
	if got := CompareTrojanNodes(resALPN.Fields, alpnReordered); got.Outcome != "REJECT:ALPN" {
		t.Errorf("alpn order difference got %q, want REJECT:ALPN", got.Outcome)
	}
	alpnDedup := l3With(resALPN.Fields, TrojanField{Key: "alpn", Value: []string{"h2", "http/1.1"}})
	if got := CompareTrojanNodes(resALPN.Fields, alpnDedup); got.Outcome != "REJECT:ALPN" {
		t.Errorf("alpn duplicate difference got %q, want REJECT:ALPN", got.Outcome)
	}

	badRaw := "trojan://cred-marker@host-marker.example.invalid:443?sni=sni-marker.example.invalid&alpn=alpn-marker&cert_pin=pin-marker&allowinsecure=1#name-marker"
	l3AdaptReject(t, badRaw, "INVALID:cert_pin:unexpected")
	_, badErr := AdaptTrojanRawURI(badRaw)
	errText := l3FormatAll(badErr)
	unknownRaw := "trojan://cred-marker@host-marker.example.invalid:443?sni=sni-marker.example.invalid&peer=param-value-marker#name-marker"
	l3AdaptReject(t, unknownRaw, "UNKNOWN_PARAM")
	_, unknownErr := AdaptTrojanRawURI(unknownRaw)
	errText += l3FormatAll(unknownErr)

	safeRaw := "trojan://cred-marker@host-marker.example.invalid:443?sni=sni-marker.example.invalid&alpn=alpn-marker&cert_pin=pin-marker#name-marker"
	res, err := AdaptTrojanRawURI(safeRaw)
	if err != nil {
		t.Fatalf("expected safe adapter result, got %s", err.Error())
	}
	metaText := l3FormatAll(res.Metadata) + l3FormatAll(res)
	var metaJSON map[string]any
	rawResultJSON, _ := json.Marshal(res)
	_ = json.Unmarshal(rawResultJSON, &metaJSON)
	metaObj, _ := metaJSON["metadata"].(map[string]any)
	if len(metaJSON) != 1 || len(metaObj) != 5 {
		t.Errorf("result JSON should expose metadata only with 5 fixed keys, got %v", metaJSON)
	}
	markers := []string{
		"cred-marker", "host-marker.example.invalid", "sni-marker.example.invalid",
		"alpn-marker", "pin-marker", "name-marker", "param-value-marker",
		safeRaw, unknownRaw, badRaw,
	}
	combined := errText + metaText
	for _, marker := range markers {
		if strings.Contains(combined, marker) {
			t.Errorf("adapter error/result formatting leaked sensitive marker %q", marker)
		}
	}
	if strings.Contains(combined, "sha256") || strings.Contains(combined, "digest") {
		t.Errorf("adapter error/result must not introduce credential-derived digests")
	}
}

func TestL3AdaptInsecureEndToEnd(t *testing.T) {
	strictRaw := l3RawURI("sni=front.example.invalid&alpn=h2#name-strict")
	insecureRaw := l3RawURI("sni=front.example.invalid&alpn=h2&allowinsecure=1#name-insecure")
	resStrict := l3AdaptOK(t, strictRaw)
	resInsecure := l3AdaptOK(t, insecureRaw)
	if resInsecure.Metadata.CertMode != "insecure" || !resInsecure.Metadata.InsecureTLS {
		t.Fatalf("insecure URI metadata got %+v", resInsecure.Metadata)
	}
	idS, issueS := normalizeTrojanIdentity(resStrict.Fields)
	idI, issueI := normalizeTrojanIdentity(resInsecure.Fields)
	if issueS != nil || issueI != nil || idS.certMode != "strict" || idI.certMode != "insecure" {
		t.Fatalf("normalized strict/insecure got issues %v/%v modes %q/%q", issueS, issueI, idS.certMode, idI.certMode)
	}
	if got := CompareTrojanNodes(resStrict.Fields, resInsecure.Fields); got.Outcome != "REJECT:CERT" || got.Reason != "CERT" {
		t.Errorf("strict vs insecure adapted compare got %+v, want REJECT:CERT", got)
	}
	equivInsecureRaw := "trojan://l3-pass-one@NODE.EXAMPLE.INVALID.:443?sni=FRONT.EXAMPLE.INVALID.&alpn=h2&skip-cert-verify=true#name-other"
	resEquiv := l3AdaptOK(t, equivInsecureRaw)
	if got := CompareTrojanNodes(resInsecure.Fields, resEquiv.Fields); got.Outcome != "MATCH:EQUIV" {
		t.Errorf("insecure adapted equivalence got %q, want MATCH:EQUIV", got.Outcome)
	}

	s0 := l3MustBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: resStrict.Fields}},
		[]TrojanNodeInput{{ID: "B1", Fields: resStrict.Fields}},
	)
	s1 := l3MustBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: resInsecure.Fields}},
		[]TrojanNodeInput{{ID: "B1", Fields: resInsecure.Fields}},
	)
	if got := l3PairStrings(s0.Pairs); !reflect.DeepEqual(got, []string{"1-1"}) {
		t.Fatalf("strict adapted snapshot pairs got %v", got)
	}
	if got := l3PairStrings(s1.Pairs); !reflect.DeepEqual(got, []string{"1-1"}) {
		t.Fatalf("insecure adapted snapshot pairs got %v", got)
	}
	wantStale := []TrojanStaleBinding{{AOrdinal: 1, BOrdinal: 1, Reason: "STALE:CERT"}}
	if got := InvalidateTrojanBindings(s0.Pairs, s1); !reflect.DeepEqual(got, wantStale) {
		t.Errorf("adapted strict->insecure stale got %+v, want %+v", got, wantStale)
	}
	sOneSided := l3MustBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: resStrict.Fields}},
		[]TrojanNodeInput{{ID: "B1", Fields: resInsecure.Fields}},
	)
	if len(sOneSided.Pairs) != 0 {
		t.Fatalf("adapted strict/insecure one-sided must not bind, got %v", l3PairStrings(sOneSided.Pairs))
	}
	if got := InvalidateTrojanBindings(s0.Pairs, sOneSided); !reflect.DeepEqual(got, wantStale) {
		t.Errorf("adapted one-sided stale got %+v, want %+v", got, wantStale)
	}
}
