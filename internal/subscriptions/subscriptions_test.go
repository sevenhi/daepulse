package subscriptions

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseClashYAML(t *testing.T) {
	yml := `
proxies:
  - name: "US_Edge_01"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-256-gcm
    password: super-secret-password
  - name: "HK_Node_01"
    type: vless
    server: 198.51.100.11
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
  - name: "Relay_Skip"
    type: ss
    server: 198.51.100.12
    port: 8388
    dialer-proxy: "US_Edge_01"
`
	format, nodes, err := ParseContent([]byte(yml))
	if err != nil {
		t.Fatalf("ParseContent failed: %v", err)
	}
	if format != "clash_yaml" {
		t.Fatalf("expected clash_yaml, got %s", format)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes (dialer-proxy skipped), got %d", len(nodes))
	}
	if nodes[0].Region != "US" || nodes[1].Region != "HK" {
		t.Fatalf("unexpected regions: %s, %s", nodes[0].Region, nodes[1].Region)
	}
}

func TestParseURIFormatsAndBase64(t *testing.T) {
	vmessJSON := `{"ps":"🇯🇵 Tokyo VMess","add":"198.51.100.20","port":443,"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":0,"net":"ws","host":"example.com","path":"/ws","tls":"tls","sni":"example.com"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	ssUser := base64.RawStdEncoding.EncodeToString([]byte("aes-256-gcm:secret-pass"))
	ssURI := "ss://" + ssUser + "@198.51.100.21:8388#%F0%9F%87%B8%F0%9F%87%AC%20SG-Direct"
	vlessURI := "vless://11111111-2222-3333-4444-555555555555@198.51.100.22:443?security=reality&sni=www.example.com&pbk=PUBKEY&sid=abcd&fp=chrome&flow=xtls-rprx-vision#SELF_US_GCP"
	trojanURI := "trojan://trojan-pass@198.51.100.23:443?sni=example.com#UK-London"
	hy2URI := "hysteria2://hy2-pass@198.51.100.24:8443?sni=example.com&insecure=1#TW-Taipei"
	anytlsURI := "anytls://any-pass@198.51.100.25:443?sni=example.com#SELF_SG_GCP_01"

	plain := strings.Join([]string{"# comment line", ssURI, vlessURI, trojanURI, vmessURI, hy2URI, anytlsURI}, "\n")
	format, nodes, err := ParseContent([]byte(plain))
	if err != nil {
		t.Fatalf("plain URI parse failed: %v", err)
	}
	if format != "plain_uri" || len(nodes) != 6 {
		t.Fatalf("expected plain_uri with 6 nodes, got %s (%d)", format, len(nodes))
	}

	// Base64 variant without padding
	b64 := base64.RawStdEncoding.EncodeToString([]byte(plain))
	format2, nodes2, err := ParseContent([]byte(b64))
	if err != nil {
		t.Fatalf("base64 URI parse failed: %v", err)
	}
	if format2 != "base64_uri" || len(nodes2) != 6 {
		t.Fatalf("expected base64_uri with 6 nodes, got %s (%d)", format2, len(nodes2))
	}

	regions := map[string]string{}
	for _, n := range nodes2 {
		regions[n.Proto] = n.Region
	}
	if regions["ss"] != "SG" || regions["vless"] != "US" || regions["trojan"] != "UK" || regions["vmess"] != "JP" || regions["hysteria2"] != "TW" || regions["anytls"] != "SG" {
		t.Fatalf("unexpected region mapping: %#v", regions)
	}
}

func TestStorePermissionsRedactionAndPinnedMerge(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	secretURI := "vless://99999999-8888-7777-6666-555555555555@203.0.113.55:443?security=reality&sni=example.com#SELF_SG_GCP_01"
	pub, err := mgr.Create(context.Background(), CreateRequest{
		Name:    "Self Built",
		Type:    SourceTypeManual,
		RawURIs: secretURI,
		Pinned:  true,
	})
	if err != nil {
		t.Fatalf("Create pinned failed: %v", err)
	}

	// Check 0600 file permissions
	for _, fname := range []string{"sources.json", "nodes_cache.json"} {
		info, err := os.Stat(filepath.Join(dir, "subscriptions", fname))
		if err != nil {
			t.Fatalf("stat %s: %v", fname, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %o", fname, info.Mode().Perm())
		}
	}

	// Verify PublicSource contains NO secrets or server IP
	b, _ := json.Marshal(pub)
	s := string(b)
	for _, forbidden := range []string{"99999999-8888", "203.0.113.55", "vless://", "reality"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("PublicSource leaked %q: %s", forbidden, s)
		}
	}

	// Add second normal source with duplicate name + unique node
	_, err = mgr.Create(context.Background(), CreateRequest{
		Name: "Airport",
		Type: SourceTypeManual,
		RawURIs: strings.Join([]string{
			"ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:dup-pass")) + "@198.51.100.9:8388#SELF_SG_GCP_01",
			"ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:us-pass")) + "@198.51.100.10:8388#US_Edge_01",
		}, "\n"),
		Pinned: false,
	})
	if err != nil {
		t.Fatalf("Create airport failed: %v", err)
	}

	merged, err := mgr.MergedNodes(context.Background())
	if err != nil {
		t.Fatalf("MergedNodes failed: %v", err)
	}
	if len(merged) != 2 {
		t.Fatalf("expected 2 deduplicated nodes, got %d", len(merged))
	}
	if merged[0].Name != "SELF_SG_GCP_01" || !merged[0].Pinned || merged[0].Proto != "vless" {
		t.Fatalf("pinned source should win dedup and come first: %#v", merged[0])
	}

	// Reload from disk verifies persistence
	mgr2, err := NewManager(dir)
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	if mgr2.EnabledSourceCount() != 2 {
		t.Fatalf("expected 2 enabled sources after reload, got %d", mgr2.EnabledSourceCount())
	}
}

func TestParseSSWithTrailingSlashPluginAndSpacedFragment(t *testing.T) {
	ssUser := base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:plugin-pass"))
	ssURI := "ss://" + ssUser + "@198.51.100.30:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com&udp=1#HK SS 01"
	format, nodes, err := ParseContent([]byte(ssURI))
	if err != nil {
		t.Fatalf("plain SS plugin URI parse failed: %v", err)
	}
	if format != "plain_uri" || len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %s (%d)", format, len(nodes))
	}
	n := nodes[0]
	if n.Proto != "ss" || n.Port != 8388 || n.Region != "HK" || n.Name != "HK SS 01" {
		t.Fatalf("unexpected parsed node: %#v", n)
	}
	if n.ClashMap["plugin"] != "obfs" {
		t.Fatalf("expected plugin=obfs, got %#v", n.ClashMap["plugin"])
	}
	po, ok := n.ClashMap["plugin-opts"].(map[string]any)
	if !ok || po["mode"] != "http" || po["host"] != "example.com" {
		t.Fatalf("unexpected plugin-opts: %#v", n.ClashMap["plugin-opts"])
	}

	b64 := base64.RawStdEncoding.EncodeToString([]byte(ssURI))
	format2, nodes2, err := ParseContent([]byte(b64))
	if err != nil || format2 != "base64_uri" || len(nodes2) != 1 {
		t.Fatalf("base64 SS plugin URI parse failed: format=%s len=%d err=%v", format2, len(nodes2), err)
	}
}

func TestUsageHeader(t *testing.T) {
	u := parseUsage("upload=12; download=27; total=100; expire=2000000000")
	if u == nil || u.Remaining == nil || *u.Remaining != 61 || u.Expires != 2000000000 {
		t.Fatalf("unexpected usage %+v", u)
	}
	if parseUsage("total=123; download=bad; expire=0") != nil {
		t.Fatal("incomplete data should not imply a quota")
	}
}
