package studio

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/url"
	"strings"

	"github.com/sevenhi/daepulse/internal/subscriptions"
)

// Compare the effective TCP profile, not a shortened display name. The URI
// used by dae is never regenerated. Unknown options are retained verbatim.
func tcpIdentity(raw string) (string, string) {
	base, _, _ := strings.Cut(strings.TrimSpace(raw), "#")
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.Port() == "" || u.User == nil || u.User.Username() == "" {
		return "", ""
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", ""
	}
	for _, vs := range q {
		if len(vs) != 1 {
			return "", ""
		}
	}
	packet := ""
	switch u.Scheme {
	case "ss":
		if _, ok := u.User.Password(); ok {
			return "", ""
		}
		encoded := u.User.Username()
		var decoded []byte
		for _, codec := range []*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
			decoded, err = codec.Strict().DecodeString(encoded)
			if err == nil {
				break
			}
		}
		if err != nil || !bytes.Contains(decoded, []byte(":")) {
			return "", ""
		}
		u.User = url.User(base64.RawURLEncoding.EncodeToString(decoded))
		if q.Get("udp") == "1" {
			q.Del("udp")
		}
	case "anytls", "vless":
		if q.Get("type") == "tcp" {
			q.Del("type")
		}
		if u.Scheme == "anytls" {
			for k, v := range map[string]string{"allowInsecure": "0", "security": "tls", "udp": "1"} {
				if q.Get(k) == v {
					q.Del(k)
				}
			}
		}
		for _, k := range []string{"packetEncoding", "packet_encoding"} {
			if !q.Has(k) {
				continue
			}
			v := q.Get(k)
			if (v != "xudp" && v != "none") || (packet != "" && packet != v) {
				return "", ""
			}
			packet = v
			q.Del(k)
		}
	default:
		return uriKey(raw), ""
	}
	u.ForceQuery = false
	u.RawQuery = q.Encode()
	return uriKey(u.String()), packet
}

func displayURIKey(raw string) string { k, _ := tcpIdentity(raw); return k }

// Before binding a non-identical URI, independently reconstruct both TCP
// profiles. Compare them with the exact proxy map used for measurement.
// This catches parser drift, copied options and hidden TLS/plugin differences.
func sameTestedTCP(live string, n subscriptions.ParsedNode) bool {
	lk, lp := tcpIdentity(live)
	sk, sp := tcpIdentity(n.OriginalURI)
	if lk == "" || lk != sk || lp != "" && lp != sp {
		return false
	}
	canonical := func(raw map[string]any) string {
		m := maps.Clone(raw)
		delete(m, "name")
		b, err := json.Marshal(m)
		if err != nil {
			return ""
		}
		return string(b)
	}
	want := canonical(n.ClashMap)
	if len(n.ClashMap) == 0 || want == "" {
		return false
	}
	for _, raw := range []string{live, n.OriginalURI} {
		base, _, _ := strings.Cut(raw, "#")
		_, nodes, err := subscriptions.ParseContent([]byte(base + "#probe"))
		if err != nil || len(nodes) != 1 {
			return false
		}
		p := nodes[0]
		if p.Server != n.Server || p.Port != n.Port || p.Proto != n.Proto || canonical(p.ClashMap) != want {
			return false
		}
	}
	return true
}
