package studio

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func trojanTestPIN(lower string) string {
	return strings.Repeat(lower, 64)
}

func cloneTrojanValue(v any) any {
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
		for k, v := range x {
			out[k] = v
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, v := range x {
			out[k] = v
		}
		return out
	default:
		return v
	}
}

func cloneTrojanFields(fields []TrojanField) []TrojanField {
	out := make([]TrojanField, len(fields))
	for i, f := range fields {
		out[i] = TrojanField{Key: f.Key, Value: cloneTrojanValue(f.Value)}
	}
	return out
}

func trojanBaseFields() []TrojanField {
	return []TrojanField{
		{Key: "name", Value: "edge-one"},
		{Key: "proto", Value: "trojan"},
		{Key: "password", Value: "pw-one"},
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

func withTrojanDelta(base []TrojanField, delta ...TrojanField) []TrojanField {
	out := cloneTrojanFields(base)
	for _, d := range delta {
		found := false
		for i := range out {
			if out[i].Key == d.Key {
				out[i].Value = cloneTrojanValue(d.Value)
				found = true
				break
			}
		}
		if !found {
			out = append(out, TrojanField{Key: d.Key, Value: cloneTrojanValue(d.Value)})
		}
	}
	return out
}

func withoutTrojanField(base []TrojanField, key string) []TrojanField {
	out := make([]TrojanField, 0, len(base))
	for _, f := range base {
		if f.Key != key {
			out = append(out, TrojanField{Key: f.Key, Value: cloneTrojanValue(f.Value)})
		}
	}
	return out
}

func TestTrojanApprovedVectorsStrictTCPTLS(t *testing.T) {
	pinA := trojanTestPIN("a")
	pinB := trojanTestPIN("b")
	base := trojanBaseFields()

	t21Delta := []TrojanField{
		{Key: "port", Value: 80},
		{Key: "tls", Value: false},
		{Key: "sni", Value: nil},
		{Key: "alpn", Value: nil},
		{Key: "cert_mode", Value: nil},
		{Key: "cert_pin", Value: nil},
	}

	cases := []struct {
		id        string
		a, b      []TrojanField
		want      string
		wantMatch bool
	}{
		{
			id: "T01", a: base, b: base,
			want: "MATCH:EXACT", wantMatch: true,
		},
		{
			id: "T02",
			a: withTrojanDelta(base,
				TrojanField{Key: "host", Value: "NODE1.EXAMPLE.INVALID."},
				TrojanField{Key: "sni", Value: "FRONT.EXAMPLE.INVALID."},
				TrojanField{Key: "alpn", Value: []string{"http/1.1", "h2"}},
			),
			b:    base,
			want: "REJECT:ALPN",
		},
		{
			id:   "T03",
			a:    withTrojanDelta(base, TrojanField{Key: "host", Value: "2001:0DB8:0000:0000:0000:0000:0000:0001"}),
			b:    withTrojanDelta(base, TrojanField{Key: "host", Value: "2001:db8::1"}),
			want: "MATCH:EQUIV", wantMatch: true,
		},
		{
			id: "T04", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "password", Value: "pw-one2"}),
			want: "REJECT:CRED",
		},
		{
			id: "T05", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "host", Value: "node2.example.invalid"}),
			want: "REJECT:HOST",
		},
		{
			id: "T06", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "port", Value: 8443}),
			want: "REJECT:PORT",
		},
		{
			id: "T07", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "tls", Value: false}),
			want: "UNSUPPORTED:TLS",
		},
		{
			id: "T08", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "sni", Value: "edge-sni.example.invalid"}),
			want: "REJECT:SNI",
		},
		{
			id: "T09", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2"}}),
			want: "REJECT:ALPN",
		},
		{
			id: "T10", a: base,
			b: withTrojanDelta(base,
				TrojanField{Key: "cert_mode", Value: "pin"},
				TrojanField{Key: "cert_pin", Value: pinA},
			),
			want: "REJECT:CERT",
		},
		{
			id:   "T11",
			a:    withTrojanDelta(base, TrojanField{Key: "cert_mode", Value: "pin"}, TrojanField{Key: "cert_pin", Value: pinA}),
			b:    withTrojanDelta(base, TrojanField{Key: "cert_mode", Value: "pin"}, TrojanField{Key: "cert_pin", Value: pinB}),
			want: "REJECT:CERT",
		},
		{
			id: "T12", a: base,
			b: withTrojanDelta(base,
				TrojanField{Key: "transport", Value: "ws"},
				TrojanField{Key: "transport_params", Value: map[string]any{"path": "/ws", "host": "ws.example.invalid"}},
			),
			want: "UNSUPPORTED:TRANSPORT",
		},
		{
			id: "T13",
			a: withTrojanDelta(base,
				TrojanField{Key: "transport", Value: "ws"},
				TrojanField{Key: "transport_params", Value: map[string]any{"path": "/ws", "host": "ws.example.invalid"}},
			),
			b: withTrojanDelta(base,
				TrojanField{Key: "transport", Value: "ws"},
				TrojanField{Key: "transport_params", Value: map[string]any{"path": "/ws2", "host": "ws.example.invalid"}},
			),
			want: "UNSUPPORTED:TRANSPORT",
		},
		{
			id: "T14",
			a: withTrojanDelta(base,
				TrojanField{Key: "transport", Value: "ws"},
				TrojanField{Key: "transport_params", Value: map[string]any{"path": "/ws", "host": "WS.Example.INVALID."}},
			),
			b: withTrojanDelta(base,
				TrojanField{Key: "transport", Value: "ws"},
				TrojanField{Key: "transport_params", Value: map[string]any{"path": "/ws", "host": "ws.example.invalid"}},
			),
			want: "UNSUPPORTED:TRANSPORT",
		},
		{
			id: "T15", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "password", Value: nil}),
			want: "REJECT:MISSING:password",
		},
		{
			id: "T16", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "port", Value: nil}),
			want: "REJECT:MISSING:port",
		},
		{
			id: "T17", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "sni", Value: nil}),
			want: "REJECT:MISSING:sni",
		},
		{
			id: "T18", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "transport", Value: nil}),
			want: "REJECT:MISSING:transport",
		},
		{
			id: "T19", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "proto", Value: "vless"}),
			want: "REJECT:CROSS_PROTO",
		},
		{
			id: "T20", a: base,
			b: withTrojanDelta(base,
				TrojanField{Key: "name", Value: "edge-one"},
				TrojanField{Key: "password", Value: "PW-ONE"},
			),
			want: "REJECT:CRED",
		},
		{
			id:   "T21",
			a:    withTrojanDelta(base, t21Delta...),
			b:    withTrojanDelta(base, t21Delta...),
			want: "UNSUPPORTED:TLS",
		},
		{
			id: "T22", a: base,
			b:    withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2", "http/1.1", "h3"}}),
			want: "REJECT:ALPN",
		},
		{
			id:   "T23",
			a:    withTrojanDelta(base, TrojanField{Key: "cert_mode", Value: "pin"}, TrojanField{Key: "cert_pin", Value: pinA}),
			b:    withTrojanDelta(base, TrojanField{Key: "cert_mode", Value: "pin"}, TrojanField{Key: "cert_pin", Value: nil}),
			want: "REJECT:MISSING:cert_pin",
		},
	}

	matchCount, rejectCount := 0, 0
	for _, tc := range cases {
		res := CompareTrojanNodes(tc.a, tc.b)
		if res.Outcome != tc.want || res.Match != tc.wantMatch {
			t.Errorf("%s: got %q match=%t, want %q match=%t", tc.id, res.Outcome, res.Match, tc.want, tc.wantMatch)
		}
		if res.Match {
			matchCount++
		} else {
			rejectCount++
		}
	}
	if len(cases) != 23 || matchCount != 2 || rejectCount != 21 {
		t.Fatalf("vector totals got %d cases, %d match, %d reject; want 23/2/21", len(cases), matchCount, rejectCount)
	}
}

func TestTrojanDomainALPNAndParameterRules(t *testing.T) {
	base := trojanBaseFields()

	cases := []struct {
		name string
		a, b []TrojanField
		want string
	}{
		{
			name: "host-case-and-single-trailing-dot",
			a:    withTrojanDelta(base, TrojanField{Key: "host", Value: "NODE1.EXAMPLE.INVALID."}),
			b:    base,
			want: "MATCH:EQUIV",
		},
		{
			name: "sni-case-and-single-trailing-dot",
			a:    withTrojanDelta(base, TrojanField{Key: "sni", Value: "FRONT.EXAMPLE.INVALID."}),
			b:    base,
			want: "MATCH:EQUIV",
		},
		{
			name: "alpn-order-differs",
			a:    withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"http/1.1", "h2"}}),
			b:    base,
			want: "REJECT:ALPN",
		},
		{
			name: "alpn-duplicate-not-ignored",
			a:    withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2", "h2"}}),
			b:    withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2"}}),
			want: "REJECT:ALPN",
		},
		{
			name: "alpn-duplicate-preserved-when-equal",
			a:    withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2", "h2"}}),
			b:    withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2", "h2"}}),
			want: "MATCH:EXACT",
		},
		{
			name: "parameter-order-ignored",
			a:    reverseTrojanFields(base),
			b:    base,
			want: "MATCH:EXACT",
		},
		{
			name: "name-not-veto-when-identity-equal",
			a:    withTrojanDelta(base, TrojanField{Key: "name", Value: "shared"}),
			b:    withTrojanDelta(base, TrojanField{Key: "name", Value: "shared"}),
			want: "MATCH:EXACT",
		},
		{
			name: "name-not-veto-when-credential-differs",
			a: withTrojanDelta(base,
				TrojanField{Key: "name", Value: "shared"},
				TrojanField{Key: "password", Value: "pw-four"},
			),
			b: withTrojanDelta(base,
				TrojanField{Key: "name", Value: "shared"},
				TrojanField{Key: "password", Value: "pw-five"},
			),
			want: "REJECT:CRED",
		},
		{
			name: "unknown-parameter-rejected",
			a:    base,
			b:    withTrojanDelta(base, TrojanField{Key: "x-extra", Value: "1"}),
			want: "REJECT:INVALID:unknown",
		},
		{
			name: "duplicate-parameter-rejected",
			a:    base,
			b:    append(cloneTrojanFields(base), TrojanField{Key: "password", Value: "pw-one"}),
			want: "REJECT:INVALID:duplicate",
		},
		{
			name: "empty-credential-rejected",
			a:    base,
			b:    withTrojanDelta(base, TrojanField{Key: "password", Value: ""}),
			want: "REJECT:MISSING:password",
		},
		{
			name: "missing-tls-rejected",
			a:    base,
			b:    withoutTrojanField(base, "tls"),
			want: "REJECT:MISSING:tls",
		},
		{
			name: "missing-cert-mode-rejected",
			a:    base,
			b:    withoutTrojanField(base, "cert_mode"),
			want: "REJECT:MISSING:cert_mode",
		},
		{
			name: "nonempty-tcp-transport-params-rejected",
			a:    base,
			b:    withTrojanDelta(base, TrojanField{Key: "transport_params", Value: map[string]any{"path": "/ws"}}),
			want: "REJECT:INVALID:transport_params:nonempty",
		},
		{
			name: "sni-wildcard-rejected",
			a:    base,
			b:    withTrojanDelta(base, TrojanField{Key: "sni", Value: "*.example.invalid"}),
			want: "REJECT:INVALID:sni:wildcard",
		},
		{
			name: "cert-pin-is-case-sensitive",
			a:    withTrojanDelta(base, TrojanField{Key: "cert_mode", Value: "pin"}, TrojanField{Key: "cert_pin", Value: trojanTestPIN("a")}),
			b:    withTrojanDelta(base, TrojanField{Key: "cert_mode", Value: "pin"}, TrojanField{Key: "cert_pin", Value: trojanTestPIN("A")}),
			want: "REJECT:CERT",
		},
	}

	for _, tc := range cases {
		res := CompareTrojanNodes(tc.a, tc.b)
		if res.Outcome != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, res.Outcome, tc.want)
		}
	}
}

func reverseTrojanFields(fields []TrojanField) []TrojanField {
	out := cloneTrojanFields(fields)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func trojanK1Fields() []TrojanField { return trojanBaseFields() }

func trojanK2Fields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(), TrojanField{Key: "password", Value: "pw-two"})
}

func trojanK3Fields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(), TrojanField{Key: "host", Value: "node3.example.invalid"})
}

func trojanK4Fields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(), TrojanField{Key: "password", Value: "pw-four"})
}

func trojanK5Fields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(), TrojanField{Key: "password", Value: "pw-five"})
}

func trojanK6Fields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "password", Value: "pw-six"},
		TrojanField{Key: "host", Value: "node6.example.invalid"},
	)
}

func trojanK7Fields(proto string) []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "proto", Value: proto},
		TrojanField{Key: "password", Value: "pw-seven"},
		TrojanField{Key: "host", Value: "node7.example.invalid"},
	)
}

func trojanK8Fields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "password", Value: "pw-eight"},
		TrojanField{Key: "host", Value: "node8.example.invalid"},
		TrojanField{Key: "port", Value: 80},
		TrojanField{Key: "tls", Value: false},
		TrojanField{Key: "sni", Value: nil},
		TrojanField{Key: "alpn", Value: nil},
		TrojanField{Key: "cert_mode", Value: nil},
		TrojanField{Key: "cert_pin", Value: nil},
		TrojanField{Key: "transport", Value: "tcp"},
	)
}

func trojanK9Fields(path string) []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "password", Value: "pw-nine"},
		TrojanField{Key: "host", Value: "node9.example.invalid"},
		TrojanField{Key: "port", Value: 443},
		TrojanField{Key: "tls", Value: true},
		TrojanField{Key: "sni", Value: "front.example.invalid"},
		TrojanField{Key: "alpn", Value: []string{"h2"}},
		TrojanField{Key: "cert_mode", Value: "strict"},
		TrojanField{Key: "cert_pin", Value: nil},
		TrojanField{Key: "transport", Value: "ws"},
		TrojanField{Key: "transport_params", Value: map[string]any{"path": path, "host": "ws.example.invalid"}},
	)
}

func trojanK10Fields(sni string) []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "password", Value: "pw-sni"},
		TrojanField{Key: "host", Value: "sni.example.invalid"},
		TrojanField{Key: "port", Value: 443},
		TrojanField{Key: "tls", Value: true},
		TrojanField{Key: "sni", Value: sni},
		TrojanField{Key: "alpn", Value: []string{"h2"}},
		TrojanField{Key: "cert_mode", Value: "strict"},
		TrojanField{Key: "cert_pin", Value: nil},
		TrojanField{Key: "transport", Value: "tcp"},
		TrojanField{Key: "transport_params", Value: map[string]any{}},
	)
}

func trojanK11Fields(port int) []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "password", Value: "pw-port"},
		TrojanField{Key: "host", Value: "port.example.invalid"},
		TrojanField{Key: "port", Value: port},
		TrojanField{Key: "tls", Value: true},
		TrojanField{Key: "sni", Value: "front.example.invalid"},
		TrojanField{Key: "alpn", Value: []string{"h2"}},
		TrojanField{Key: "cert_mode", Value: "strict"},
		TrojanField{Key: "cert_pin", Value: nil},
		TrojanField{Key: "transport", Value: "tcp"},
		TrojanField{Key: "transport_params", Value: map[string]any{}},
	)
}

func trojanK13Fields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "password", Value: "pw-bd"},
		TrojanField{Key: "host", Value: "bd.example.invalid"},
		TrojanField{Key: "port", Value: 443},
		TrojanField{Key: "tls", Value: true},
		TrojanField{Key: "sni", Value: "front.example.invalid"},
		TrojanField{Key: "alpn", Value: []string{"h2"}},
		TrojanField{Key: "cert_mode", Value: "strict"},
		TrojanField{Key: "cert_pin", Value: nil},
		TrojanField{Key: "transport", Value: "tcp"},
		TrojanField{Key: "transport_params", Value: map[string]any{}},
	)
}

func trojanK14Fields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "password", Value: "pw-orphan"},
		TrojanField{Key: "host", Value: "orphan.example.invalid"},
		TrojanField{Key: "port", Value: 443},
		TrojanField{Key: "tls", Value: true},
		TrojanField{Key: "sni", Value: "front.example.invalid"},
		TrojanField{Key: "alpn", Value: []string{"h2"}},
		TrojanField{Key: "cert_mode", Value: "strict"},
		TrojanField{Key: "cert_pin", Value: nil},
		TrojanField{Key: "transport", Value: "tcp"},
		TrojanField{Key: "transport_params", Value: map[string]any{}},
	)
}

func trojanNode(id, name string, fields []TrojanField) TrojanNodeInput {
	return TrojanNodeInput{ID: id, Fields: withTrojanDelta(fields, TrojanField{Key: "name", Value: name})}
}

func trojanS0Nodes() ([]TrojanNodeInput, []TrojanNodeInput) {
	a := []TrojanNodeInput{
		trojanNode("A1", "edge-one", trojanK1Fields()),
		trojanNode("A2", "edge-one", trojanK1Fields()),
		trojanNode("A3", "edge-two", trojanK2Fields()),
		trojanNode("A4", "edge-three", trojanK3Fields()),
		trojanNode("A5", "shared", trojanK4Fields()),
		trojanNode("A6", "shared", trojanK5Fields()),
		trojanNode("A7", "missing-port", withoutTrojanField(trojanK6Fields(), "port")),
		trojanNode("A8", "x-proto", trojanK7Fields("vless")),
		trojanNode("A9", "plain", trojanK8Fields()),
		trojanNode("A10", "ws", trojanK9Fields("/ws")),
		trojanNode("A11", "sni", trojanK10Fields("sni-a.example.invalid")),
		trojanNode("A12", "port", trojanK11Fields(443)),
		trojanNode("A13", "bd", trojanK13Fields()),
	}
	b := []TrojanNodeInput{
		trojanNode("B1", "edge-one", trojanK1Fields()),
		trojanNode("B2", "edge-two", trojanK2Fields()),
		trojanNode("B3", "edge-three", trojanK3Fields()),
		trojanNode("B4", "shared", trojanK4Fields()),
		trojanNode("B5", "shared", trojanK5Fields()),
		trojanNode("B6", "missing-port", trojanK6Fields()),
		trojanNode("B7", "x-proto", trojanK7Fields("trojan")),
		trojanNode("B8", "plain", trojanK8Fields()),
		trojanNode("B9", "ws", trojanK9Fields("/ws2")),
		trojanNode("B10", "sni", trojanK10Fields("sni-b.example.invalid")),
		trojanNode("B11", "port", trojanK11Fields(8443)),
		trojanNode("B12", "bd", trojanK13Fields()),
		trojanNode("B13", "bd", trojanK13Fields()),
		trojanNode("B14", "orphan", trojanK14Fields()),
	}
	return a, b
}

func trojanReportsByOrdinal(reports []TrojanNodeReport) map[int]TrojanNodeReport {
	out := make(map[int]TrojanNodeReport, len(reports))
	for _, r := range reports {
		out[r.Ordinal] = r
	}
	return out
}

func trojanPairStrings(pairs []TrojanBinding) []string {
	if len(pairs) == 0 {
		return nil
	}
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = fmt.Sprintf("%d-%d", p.AOrdinal, p.BOrdinal)
	}
	return out
}

func assertTrojanPairs(t *testing.T, got []TrojanBinding, want []string) {
	t.Helper()
	if gotStrings := trojanPairStrings(got); !reflect.DeepEqual(gotStrings, want) {
		t.Fatalf("pairs got %v, want %v", gotStrings, want)
	}
}

func assertTrojanCounts(t *testing.T, side string, got TrojanCategoryCounts, want [6]int) {
	t.Helper()
	if got.Values() != want {
		t.Fatalf("%s counts got %v, want %v", side, got.Values(), want)
	}
}

func assertTrojanStale(t *testing.T, got, want []TrojanStaleBinding) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stale got %+v, want %+v", got, want)
	}
}

func mustTrojanBuild(t *testing.T, aNodes, bNodes []TrojanNodeInput) TrojanSnapshot {
	t.Helper()
	snap, err := BuildTrojanSnapshot(aNodes, bNodes)
	if err != nil {
		t.Fatalf("unexpected snapshot error: %s", err.Error())
	}
	return snap
}

func TestTrojanS0AndS1SnapshotsAndStaleBindings(t *testing.T) {
	aS0, bS0 := trojanS0Nodes()
	s0 := mustTrojanBuild(t, aS0, bS0)
	assertTrojanCounts(t, "S0 A", s0.CountsA, [6]int{4, 3, 1, 1, 2, 2})
	assertTrojanCounts(t, "S0 B", s0.CountsB, [6]int{4, 3, 0, 0, 2, 5})
	assertTrojanPairs(t, s0.Pairs, []string{"3-2", "4-3", "5-4", "6-5"})

	aReports := trojanReportsByOrdinal(s0.ReportsA)
	bReports := trojanReportsByOrdinal(s0.ReportsB)
	for _, ordinal := range []int{1, 2, 13} {
		if aReports[ordinal].Category != TrojanCategoryAmbig {
			t.Errorf("S0 A ordinal %d category got %q, want AMBIG", ordinal, aReports[ordinal].Category)
		}
	}
	for _, ordinal := range []int{1, 12, 13} {
		if bReports[ordinal].Category != TrojanCategoryAmbig {
			t.Errorf("S0 B ordinal %d category got %q, want AMBIG", ordinal, bReports[ordinal].Category)
		}
	}
	if aReports[7].Category != TrojanCategoryMissing || aReports[7].Reason != "MISSING:port" {
		t.Errorf("S0 A ordinal 7 got category=%q reason=%q, want MISSING/MISSING:port", aReports[7].Category, aReports[7].Reason)
	}
	if aReports[8].Category != TrojanCategoryCrossProto {
		t.Errorf("S0 A ordinal 8 category got %q, want CROSS_PROTO", aReports[8].Category)
	}
	if aReports[9].Category != TrojanCategoryUnsupported || aReports[9].Reason != "UNSUPPORTED:TLS" {
		t.Errorf("S0 A ordinal 9 got category=%q reason=%q, want UNSUPPORTED/UNSUPPORTED:TLS", aReports[9].Category, aReports[9].Reason)
	}
	if aReports[10].Category != TrojanCategoryUnsupported || aReports[10].Reason != "UNSUPPORTED:TRANSPORT" {
		t.Errorf("S0 A ordinal 10 got category=%q reason=%q, want UNSUPPORTED/UNSUPPORTED:TRANSPORT", aReports[10].Category, aReports[10].Reason)
	}
	if bReports[8].Category != TrojanCategoryUnsupported || bReports[9].Category != TrojanCategoryUnsupported {
		t.Errorf("S0 B ordinals 8/9 got %q/%q, want UNSUPPORTED", bReports[8].Category, bReports[9].Category)
	}
	for _, ordinal := range []int{6, 7, 10, 11, 14} {
		if bReports[ordinal].Category != TrojanCategoryNoMatch {
			t.Errorf("S0 B ordinal %d category got %q, want NO_MATCH", ordinal, bReports[ordinal].Category)
		}
	}

	// S1: change B2 password, delete B8, all else unchanged.
	aS1 := cloneTrojanNodeInputs(aS0)
	bS1 := make([]TrojanNodeInput, 0, len(bS0)-1)
	for _, node := range cloneTrojanNodeInputs(bS0) {
		if node.ID == "B8" {
			continue
		}
		if node.ID == "B2" {
			node = trojanNode("B2", "edge-two", withTrojanDelta(trojanK2Fields(), TrojanField{Key: "password", Value: "pw-two-changed"}))
		}
		bS1 = append(bS1, node)
	}
	s1 := mustTrojanBuild(t, aS1, bS1)
	assertTrojanCounts(t, "S1 A", s1.CountsA, [6]int{3, 3, 1, 1, 2, 3})
	assertTrojanCounts(t, "S1 B", s1.CountsB, [6]int{3, 3, 0, 0, 1, 6})
	assertTrojanPairs(t, s1.Pairs, []string{"4-3", "5-4", "6-5"})

	stale := InvalidateTrojanBindings(s0.Pairs, s1)
	wantStale := []TrojanStaleBinding{{AOrdinal: 3, BOrdinal: 2, Reason: "STALE:CRED"}}
	assertTrojanStale(t, stale, wantStale)
	for _, p := range s0.Pairs {
		if p.AOrdinal == 9 || p.BOrdinal == 8 {
			t.Fatalf("unsupported pair must never bind in S0: %s", p.String())
		}
	}
	bS1Reports := trojanReportsByOrdinal(s1.ReportsB)
	if len(s1.ReportsB) != 13 {
		t.Fatalf("S1 B report count got %d, want 13 after removal", len(s1.ReportsB))
	}
	if bS1Reports[8].Category != TrojanCategoryUnsupported {
		t.Fatalf("S1 shifted B ordinal 8 category got %q, want UNSUPPORTED", bS1Reports[8].Category)
	}
	aS1Reports := trojanReportsByOrdinal(s1.ReportsA)
	if aS1Reports[3].Category != TrojanCategoryNoMatch || aS1Reports[9].Category != TrojanCategoryUnsupported {
		t.Fatalf("S1 A ordinals 3/9 got %q/%q, want NO_MATCH/UNSUPPORTED", aS1Reports[3].Category, aS1Reports[9].Category)
	}
}

func cloneTrojanNodeInputs(nodes []TrojanNodeInput) []TrojanNodeInput {
	out := make([]TrojanNodeInput, len(nodes))
	for i, n := range nodes {
		out[i] = TrojanNodeInput{ID: n.ID, Fields: cloneTrojanFields(n.Fields)}
	}
	return out
}

func TestTrojanS0ThreeIndependentVariants(t *testing.T) {
	aS0, bS0 := trojanS0Nodes()
	s0 := mustTrojanBuild(t, aS0, bS0)

	// Variant 1: delete third B node -> old A4-B3 binding is stale/removed; pairs 4 -> 3.
	aV1 := cloneTrojanNodeInputs(aS0)
	bV1 := make([]TrojanNodeInput, 0, len(bS0)-1)
	for _, node := range cloneTrojanNodeInputs(bS0) {
		if node.ID != "B3" {
			bV1 = append(bV1, node)
		}
	}
	sV1 := mustTrojanBuild(t, aV1, bV1)
	assertTrojanPairs(t, sV1.Pairs, []string{"3-2", "5-3", "6-4"})
	if len(sV1.Pairs) != 3 {
		t.Fatalf("variant delete B3 pairs got %d, want 3", len(sV1.Pairs))
	}
	staleV1 := InvalidateTrojanBindings(s0.Pairs, sV1)
	wantStaleV1 := []TrojanStaleBinding{{AOrdinal: 4, BOrdinal: 3, Reason: "STALE:REMOVED"}}
	assertTrojanStale(t, staleV1, wantStaleV1)

	// Variant 2: add one unique pair C1/C2 -> pairs 4 -> 5.
	aV2 := append(cloneTrojanNodeInputs(aS0),
		trojanNode("C1", "extra-one", withTrojanDelta(trojanBaseFields(),
			TrojanField{Key: "password", Value: "pw-extra"},
			TrojanField{Key: "host", Value: "extra.example.invalid"},
		)),
	)
	bV2 := append(cloneTrojanNodeInputs(bS0),
		trojanNode("C2", "extra-two", withTrojanDelta(trojanBaseFields(),
			TrojanField{Key: "password", Value: "pw-extra"},
			TrojanField{Key: "host", Value: "extra.example.invalid"},
		)),
	)
	sV2 := mustTrojanBuild(t, aV2, bV2)
	assertTrojanPairs(t, sV2.Pairs, []string{"3-2", "4-3", "5-4", "6-5", "14-15"})
	if len(sV2.Pairs) != 5 {
		t.Fatalf("variant add unique pair pairs got %d, want 5", len(sV2.Pairs))
	}
	if staleV2 := InvalidateTrojanBindings(s0.Pairs, sV2); len(staleV2) != 0 {
		t.Fatalf("variant add unique pair stale got %+v, want none", staleV2)
	}

	// Variant 3: add duplicate of the third B identity -> ambiguous block and
	// old A4-B3 binding becomes stale; valid pairs remain 3.
	aV3 := cloneTrojanNodeInputs(aS0)
	bV3 := append(cloneTrojanNodeInputs(bS0),
		trojanNode("B15", "edge-three-dup", trojanK3Fields()),
	)
	sV3 := mustTrojanBuild(t, aV3, bV3)
	assertTrojanPairs(t, sV3.Pairs, []string{"3-2", "5-4", "6-5"})
	if len(sV3.Pairs) != 3 {
		t.Fatalf("variant add duplicate pair got %d, want 3", len(sV3.Pairs))
	}
	reportsAV3 := trojanReportsByOrdinal(sV3.ReportsA)
	reportsBV3 := trojanReportsByOrdinal(sV3.ReportsB)
	if reportsAV3[4].Category != TrojanCategoryAmbig ||
		reportsBV3[3].Category != TrojanCategoryAmbig ||
		reportsBV3[15].Category != TrojanCategoryAmbig {
		t.Fatalf("variant duplicate categories got A ordinal 4=%q B ordinal 3=%q B ordinal 15=%q, want AMBIG/AMBIG/AMBIG",
			reportsAV3[4].Category, reportsBV3[3].Category, reportsBV3[15].Category)
	}
	staleV3 := InvalidateTrojanBindings(s0.Pairs, sV3)
	wantStaleV3 := []TrojanStaleBinding{{AOrdinal: 4, BOrdinal: 3, Reason: "STALE:AMBIG"}}
	assertTrojanStale(t, staleV3, wantStaleV3)
}

func trojanRedactionFields() []TrojanField {
	return withTrojanDelta(trojanBaseFields(),
		TrojanField{Key: "name", Value: "display-marker-one"},
		TrojanField{Key: "password", Value: "pw-marker-one"},
		TrojanField{Key: "host", Value: "host-marker-one.example.invalid"},
		TrojanField{Key: "sni", Value: "sni-marker-one.example.invalid"},
		TrojanField{Key: "alpn", Value: []string{"alpn-marker-one", "alpn-marker-two"}},
		TrojanField{Key: "cert_mode", Value: "pin"},
		TrojanField{Key: "cert_pin", Value: "pin-marker-one"},
	)
}

func trojanFormatAll(v any) string {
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

func TestTrojanReportsAndErrorsRedactSensitiveValues(t *testing.T) {
	fields := trojanRedactionFields()
	s0 := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "id-marker-A", Fields: fields}},
		[]TrojanNodeInput{{ID: "id-marker-B", Fields: fields}},
	)
	assertTrojanPairs(t, s0.Pairs, []string{"1-1"})
	nextFields := withTrojanDelta(fields, TrojanField{Key: "password", Value: "pw-marker-next"})
	sNext := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "id-marker-A", Fields: nextFields}},
		[]TrojanNodeInput{{ID: "id-marker-B", Fields: nextFields}},
	)
	stale := InvalidateTrojanBindings(s0.Pairs, sNext)
	assertTrojanStale(t, stale, []TrojanStaleBinding{{AOrdinal: 1, BOrdinal: 1, Reason: "STALE:CRED"}})

	cmp := CompareTrojanNodes(fields, fields)
	_, issue := normalizeTrojanIdentity(append(cloneTrojanFields(fields),
		TrojanField{Key: "input-key-marker", Value: "input-value-marker"},
	))
	if issue == nil {
		t.Fatalf("expected unknown-field issue")
	}
	_, crossIssue := normalizeTrojanIdentity(withTrojanDelta(fields,
		TrojanField{Key: "proto", Value: "proto-marker-one"},
	))
	if crossIssue == nil {
		t.Fatalf("expected cross-protocol issue")
	}
	_, snapErr := BuildTrojanSnapshot([]TrojanNodeInput{
		{ID: "id-marker-A", Fields: fields},
		{ID: "id-marker-A", Fields: fields},
	}, nil)
	if snapErr == nil {
		t.Fatalf("expected duplicate-ID snapshot error")
	}

	objects := []any{
		s0.stateA[0].identity,
		s0,
		s0.ReportsA[0],
		s0.Pairs[0],
		s0.Pairs,
		stale[0],
		stale,
		cmp,
		issue,
		crossIssue,
		snapErr,
	}
	combined := strings.Builder{}
	for _, obj := range objects {
		combined.WriteString(trojanFormatAll(obj))
	}
	text := combined.String()
	sensitive := []string{
		"id-marker-A", "id-marker-B",
		"display-marker-one",
		"pw-marker-one", "pw-marker-next",
		"host-marker-one.example.invalid",
		"sni-marker-one.example.invalid",
		"alpn-marker-one", "alpn-marker-two",
		"pin-marker-one",
		"input-key-marker", "input-value-marker",
		"proto-marker-one",
	}
	for _, marker := range sensitive {
		if strings.Contains(text, marker) {
			t.Errorf("formatted report/error leaked sensitive marker %q", marker)
		}
	}
	if !strings.Contains(trojanFormatAll(issue), "INVALID:unknown") {
		t.Errorf("issue formatting should expose fixed reason code only")
	}
	if !strings.Contains(trojanFormatAll(snapErr), "ERROR:A:2:ID_DUPLICATE") {
		t.Errorf("snapshot error formatting should expose fixed status/reason only")
	}
}

func TestTrojanInvalidUTF8BytesLossless(t *testing.T) {
	base := trojanBaseFields()
	raw80 := withTrojanDelta(base, TrojanField{Key: "password", Value: "pw-one-\x80"})
	raw81 := withTrojanDelta(base, TrojanField{Key: "password", Value: "pw-one-\x81"})
	repl := withTrojanDelta(base, TrojanField{Key: "password", Value: "pw-one-\xef\xbf\xbd"})

	cases := []struct {
		name string
		a, b []TrojanField
		want string
	}{
		{"raw80-vs-raw81", raw80, raw81, "REJECT:CRED"},
		{"raw80-vs-replacement-char", raw80, repl, "REJECT:CRED"},
		{"raw81-vs-replacement-char", raw81, repl, "REJECT:CRED"},
		{"raw80-vs-same-raw80", raw80, raw80, "MATCH:EXACT"},
		{"replacement-vs-same-replacement", repl, repl, "MATCH:EXACT"},
	}
	for _, tc := range cases {
		res := CompareTrojanNodes(tc.a, tc.b)
		if res.Outcome != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, res.Outcome, tc.want)
		}
	}

	snap := mustTrojanBuild(t,
		[]TrojanNodeInput{
			{ID: "A1", Fields: raw80},
			{ID: "A2", Fields: raw81},
		},
		[]TrojanNodeInput{
			{ID: "B1", Fields: raw80},
		},
	)
	assertTrojanPairs(t, snap.Pairs, []string{"1-1"})
	assertTrojanCounts(t, "invalid-utf8 A", snap.CountsA, [6]int{1, 0, 0, 0, 0, 1})
	assertTrojanCounts(t, "invalid-utf8 B", snap.CountsB, [6]int{1, 0, 0, 0, 0, 0})

	snapRepl := mustTrojanBuild(t,
		[]TrojanNodeInput{
			{ID: "A1", Fields: raw80},
			{ID: "A2", Fields: repl},
		},
		[]TrojanNodeInput{
			{ID: "B1", Fields: raw80},
		},
	)
	assertTrojanPairs(t, snapRepl.Pairs, []string{"1-1"})
	assertTrojanCounts(t, "invalid-utf8-repl A", snapRepl.CountsA, [6]int{1, 0, 0, 0, 0, 1})

	invalidFieldCases := []struct {
		name   string
		fields []TrojanField
		want   string
	}{
		{"host", withTrojanDelta(base, TrojanField{Key: "host", Value: "node\x80.example.invalid"}), "REJECT:INVALID:host:format"},
		{"sni", withTrojanDelta(base, TrojanField{Key: "sni", Value: "front\x81.example.invalid"}), "REJECT:INVALID:sni:format"},
		{"alpn", withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2\x80"}}), "REJECT:INVALID:alpn:format"},
	}
	for _, tc := range invalidFieldCases {
		res := CompareTrojanNodes(base, tc.fields)
		if res.Outcome != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, res.Outcome, tc.want)
		}
	}
}

func TestTrojanStructuralComparisonNoSeparatorCollision(t *testing.T) {
	base := trojanBaseFields()
	delimiters := []string{"|", ":", "/", "?", "#", "\x00"}
	for _, d := range delimiters {
		a := withTrojanDelta(base,
			TrojanField{Key: "password", Value: "head" + d + "tail"},
			TrojanField{Key: "cert_mode", Value: "pin"},
			TrojanField{Key: "cert_pin", Value: "pin"},
		)
		b := withTrojanDelta(base,
			TrojanField{Key: "password", Value: "head"},
			TrojanField{Key: "cert_mode", Value: "pin"},
			TrojanField{Key: "cert_pin", Value: "tail" + d + "pin"},
		)
		if res := CompareTrojanNodes(a, b); res.Outcome != "REJECT:CRED" {
			t.Errorf("delimiter %q field-boundary: got %q, want REJECT:CRED", d, res.Outcome)
		}
		snap := mustTrojanBuild(t,
			[]TrojanNodeInput{{ID: "A1", Fields: a}},
			[]TrojanNodeInput{{ID: "B1", Fields: b}},
		)
		assertTrojanPairs(t, snap.Pairs, nil)
		assertTrojanCounts(t, "separator A", snap.CountsA, [6]int{0, 0, 0, 0, 0, 1})
		assertTrojanCounts(t, "separator B", snap.CountsB, [6]int{0, 0, 0, 0, 0, 1})

		aALPN := withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2" + d + "http/1.1"}})
		bALPN := withTrojanDelta(base, TrojanField{Key: "alpn", Value: []string{"h2", "http/1.1"}})
		if res := CompareTrojanNodes(aALPN, bALPN); res.Outcome != "REJECT:ALPN" {
			t.Errorf("delimiter %q ALPN item-boundary: got %q, want REJECT:ALPN", d, res.Outcome)
		}
	}
}

func TestTrojanIDValidationFailClosed(t *testing.T) {
	fields := trojanBaseFields()
	node := func(id string) TrojanNodeInput {
		return TrojanNodeInput{ID: id, Fields: fields}
	}
	cases := []struct {
		name      string
		a, b      []TrojanNodeInput
		side      string
		ordinal   int
		reason    string
		rawMarker string
	}{
		{
			name: "empty-a", a: []TrojanNodeInput{node("")}, b: []TrojanNodeInput{node("B1")},
			side: "A", ordinal: 1, reason: "ID_EMPTY",
		},
		{
			name: "empty-b", a: []TrojanNodeInput{node("A1")}, b: []TrojanNodeInput{node("B1"), node("")},
			side: "B", ordinal: 2, reason: "ID_EMPTY",
		},
		{
			name: "whitespace-only-a", a: []TrojanNodeInput{node("   ")}, b: []TrojanNodeInput{node("B1")},
			side: "A", ordinal: 1, reason: "ID_WHITESPACE", rawMarker: "   ",
		},
		{
			name: "leading-space-marker", a: []TrojanNodeInput{node(" id-lead-marker")}, b: []TrojanNodeInput{node("B1")},
			side: "A", ordinal: 1, reason: "ID_WHITESPACE", rawMarker: "id-lead-marker",
		},
		{
			name: "trailing-tab-b", a: []TrojanNodeInput{node("A1")}, b: []TrojanNodeInput{node("B1\t")},
			side: "B", ordinal: 1, reason: "ID_WHITESPACE", rawMarker: "B1",
		},
		{
			name: "invalid-utf8-a", a: []TrojanNodeInput{node("id-\x80-marker")}, b: []TrojanNodeInput{node("B1")},
			side: "A", ordinal: 1, reason: "ID_INVALID", rawMarker: "\x80",
		},
		{
			name: "duplicate-a", a: []TrojanNodeInput{node("dup-a-marker"), node("dup-a-marker")}, b: []TrojanNodeInput{node("B1")},
			side: "A", ordinal: 2, reason: "ID_DUPLICATE", rawMarker: "dup-a-marker",
		},
		{
			name: "duplicate-b", a: []TrojanNodeInput{node("A1")}, b: []TrojanNodeInput{node("dup-b-marker"), node("dup-b-marker")},
			side: "B", ordinal: 2, reason: "ID_DUPLICATE", rawMarker: "dup-b-marker",
		},
	}
	for _, tc := range cases {
		snap, err := BuildTrojanSnapshot(tc.a, tc.b)
		if err == nil {
			t.Errorf("%s: expected error", tc.name)
			continue
		}
		if err.Side != tc.side || err.Ordinal != tc.ordinal || err.Status != "ERROR" || err.Reason != tc.reason {
			t.Errorf("%s: got side=%q ordinal=%d status=%q reason=%q, want %q/%d/ERROR/%q",
				tc.name, err.Side, err.Ordinal, err.Status, err.Reason, tc.side, tc.ordinal, tc.reason)
		}
		wantText := fmt.Sprintf("ERROR:%s:%d:%s", tc.side, tc.ordinal, tc.reason)
		if err.Error() != wantText {
			t.Errorf("%s: error text got %q, want %q", tc.name, err.Error(), wantText)
		}
		formatted := trojanFormatAll(err)
		if tc.rawMarker != "" && strings.Contains(formatted, tc.rawMarker) {
			t.Errorf("%s: formatted error leaked raw ID marker", tc.name)
		}
		if len(snap.ReportsA) != 0 || len(snap.ReportsB) != 0 || len(snap.Pairs) != 0 {
			t.Errorf("%s: failed snapshot must stay empty", tc.name)
		}
	}

	sameID := mustTrojanBuild(t,
		[]TrojanNodeInput{node("shared-id")},
		[]TrojanNodeInput{node("shared-id")},
	)
	assertTrojanPairs(t, sameID.Pairs, []string{"1-1"})

	ambiguous := mustTrojanBuild(t,
		[]TrojanNodeInput{node("A1"), node("A2")},
		[]TrojanNodeInput{node("B1")},
	)
	assertTrojanPairs(t, ambiguous.Pairs, nil)
	assertTrojanCounts(t, "same-identity A", ambiguous.CountsA, [6]int{0, 2, 0, 0, 0, 0})
	assertTrojanCounts(t, "same-identity B", ambiguous.CountsB, [6]int{0, 1, 0, 0, 0, 0})
}

func TestTrojanSyncedIdentityChangeInvalidatesOldBinding(t *testing.T) {
	base := trojanBaseFields()
	s0 := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: base}},
		[]TrojanNodeInput{{ID: "B1", Fields: base}},
	)
	assertTrojanPairs(t, s0.Pairs, []string{"1-1"})

	eqA := withTrojanDelta(reverseTrojanFields(base),
		TrojanField{Key: "name", Value: "renamed-display"},
		TrojanField{Key: "host", Value: "NODE1.EXAMPLE.INVALID."},
		TrojanField{Key: "sni", Value: "FRONT.EXAMPLE.INVALID."},
	)
	eqB := withTrojanDelta(base, TrojanField{Key: "name", Value: "another-display"})
	sEq := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: eqA}},
		[]TrojanNodeInput{{ID: "B1", Fields: eqB}},
	)
	assertTrojanPairs(t, sEq.Pairs, []string{"1-1"})
	assertTrojanStale(t, InvalidateTrojanBindings(s0.Pairs, sEq), nil)

	v6a := withTrojanDelta(base, TrojanField{Key: "host", Value: "2001:0DB8:0000:0000:0000:0000:0000:0001"})
	v6b := withTrojanDelta(base, TrojanField{Key: "host", Value: "2001:db8::1"})
	sV6Old := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: v6a}},
		[]TrojanNodeInput{{ID: "B1", Fields: v6a}},
	)
	sV6New := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: v6b}},
		[]TrojanNodeInput{{ID: "B1", Fields: v6b}},
	)
	assertTrojanStale(t, InvalidateTrojanBindings(sV6Old.Pairs, sV6New), nil)

	changes := []struct {
		name  string
		delta []TrojanField
		want  string
	}{
		{"cred", []TrojanField{{Key: "password", Value: "pw-sync-cred"}}, "STALE:CRED"},
		{"host", []TrojanField{{Key: "host", Value: "sync-host.example.invalid"}}, "STALE:HOST"},
		{"port", []TrojanField{{Key: "port", Value: 8443}}, "STALE:PORT"},
		{"sni", []TrojanField{{Key: "sni", Value: "sync-sni.example.invalid"}}, "STALE:SNI"},
		{"alpn-value", []TrojanField{{Key: "alpn", Value: []string{"h3"}}}, "STALE:ALPN"},
		{"alpn-order", []TrojanField{{Key: "alpn", Value: []string{"http/1.1", "h2"}}}, "STALE:ALPN"},
		{"alpn-duplicate", []TrojanField{{Key: "alpn", Value: []string{"h2", "http/1.1", "h2"}}}, "STALE:ALPN"},
		{"cert", []TrojanField{
			{Key: "cert_mode", Value: "pin"},
			{Key: "cert_pin", Value: "pin-sync"},
		}, "STALE:CERT"},
		{"tls", []TrojanField{
			{Key: "tls", Value: false},
			{Key: "sni", Value: nil},
			{Key: "alpn", Value: nil},
			{Key: "cert_mode", Value: nil},
			{Key: "cert_pin", Value: nil},
		}, "STALE:UNSUPPORTED:TLS"},
		{"transport", []TrojanField{{Key: "transport", Value: "ws"}}, "STALE:UNSUPPORTED:TRANSPORT"},
	}
	for _, tc := range changes {
		changed := withTrojanDelta(base, tc.delta...)
		synced := mustTrojanBuild(t,
			[]TrojanNodeInput{{ID: "A1", Fields: changed}},
			[]TrojanNodeInput{{ID: "B1", Fields: changed}},
		)
		if strings.HasPrefix(tc.want, "STALE:UNSUPPORTED") {
			if len(synced.Pairs) != 0 {
				t.Errorf("synced %s: invalid target must not bind", tc.name)
			}
		} else {
			assertTrojanPairs(t, synced.Pairs, []string{"1-1"})
		}
		want := []TrojanStaleBinding{{AOrdinal: 1, BOrdinal: 1, Reason: tc.want}}
		assertTrojanStale(t, InvalidateTrojanBindings(s0.Pairs, synced), want)

		oneSided := mustTrojanBuild(t,
			[]TrojanNodeInput{{ID: "A1", Fields: base}},
			[]TrojanNodeInput{{ID: "B1", Fields: changed}},
		)
		if len(oneSided.Pairs) != 0 {
			t.Errorf("one-sided %s: mismatched or invalid side must not bind", tc.name)
		}
		assertTrojanStale(t, InvalidateTrojanBindings(s0.Pairs, oneSided), want)
	}

	renamedA := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "A2", Fields: base}},
		[]TrojanNodeInput{{ID: "B1", Fields: base}},
	)
	assertTrojanPairs(t, renamedA.Pairs, []string{"1-1"})
	assertTrojanStale(t, InvalidateTrojanBindings(s0.Pairs, renamedA),
		[]TrojanStaleBinding{{AOrdinal: 1, BOrdinal: 1, Reason: "STALE:REMOVED"}})

	badPrev := []TrojanBinding{{AOrdinal: 1, BOrdinal: 1}}
	assertTrojanStale(t, InvalidateTrojanBindings(badPrev, s0),
		[]TrojanStaleBinding{{AOrdinal: 1, BOrdinal: 1, Reason: "STALE:INVALID"}})
}

func TestTrojanSnapshotFreezesInputIndependently(t *testing.T) {
	aFields := trojanBaseFields()
	bFields := trojanBaseFields()
	s0 := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: aFields}},
		[]TrojanNodeInput{{ID: "B1", Fields: bFields}},
	)
	for i := range aFields {
		switch aFields[i].Key {
		case "password":
			aFields[i].Value = "mutated-after-build"
		case "host":
			aFields[i].Value = "mutated-after-build.example.invalid"
		case "alpn":
			if list, ok := aFields[i].Value.([]string); ok && len(list) > 0 {
				list[0] = "mutated-after-build"
			}
		}
	}
	if s0.stateA[0].identity.password != "pw-one" ||
		s0.stateA[0].identity.host != "node1.example.invalid" ||
		len(s0.stateA[0].identity.alpn) != 2 ||
		s0.stateA[0].identity.alpn[0] != "h2" {
		t.Fatalf("snapshot identity was not frozen independently")
	}
	s1 := mustTrojanBuild(t,
		[]TrojanNodeInput{{ID: "A1", Fields: trojanBaseFields()}},
		[]TrojanNodeInput{{ID: "B1", Fields: trojanBaseFields()}},
	)
	assertTrojanPairs(t, s1.Pairs, []string{"1-1"})
	assertTrojanStale(t, InvalidateTrojanBindings(s0.Pairs, s1), nil)
}
