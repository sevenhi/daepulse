package studio

import (
	"context"
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/config"
)

func TestRoutingPatchIsolation(t *testing.T) {
	full, _, _ := GenerateStarterConfig(nil, nil)
	full = strings.Replace(full, "    domain(geosite: private)", "    domain(full: protected.example.com) -> must_direct\n    domain(geosite: private)", 1)
	full = strings.ReplaceAll(full, "\n", "\r\n")
	d := DefaultRouteDraft()
	d.DNSAds = false
	d.TrafficAds = false
	d.QUIC = "off"
	d.Allow = "safe.example.org"
	d.Targets["github"] = "block"
	c := RouteChange{Draft: d, Sections: []string{"lists"}}
	out, diff, err := patchRoutes(full, c)
	if err != nil || len(diff) != 2 {
		t.Fatal(err, diff)
	}
	for _, s := range []string{"qname(geosite: category-ads-all) -> reject", "domain(geosite: category-ads-all) -> block", "githubusercontent.com) -> proxy", "!dip(geoip: cn) -> block"} {
		if !strings.Contains(out, s) {
			t.Fatal(s)
		}
	}
	if strings.Index(out, "domain(full: protected") > strings.Index(out, "domain(full: safe") || strings.Index(out, "domain(full: safe") > strings.Index(out, "domain(geosite: category-ads-all)") {
		t.Fatal("unsafe priority")
	}
	if _, _, err := patchRoutes(out, c); err == nil {
		t.Fatal("duplicate patch")
	}
	c.Draft.Allow = ""
	cleared, _, err := patchRoutes(out, c)
	if err != nil || cleared != full {
		t.Fatal("unrelated bytes changed", err)
	}
	c.Sections = []string{"quic", "trafficAds", "dnsAds"}
	off, _, err := patchRoutes(full, c)
	if err != nil {
		t.Fatal(err)
	}
	c.Draft = DefaultRouteDraft()
	on, _, err := patchRoutes(off, c)
	if err != nil || on != full {
		t.Fatal("toggle changed priority", err)
	}
}

func TestRoutingRejectsAmbiguousEdits(t *testing.T) {
	full, _, _ := GenerateStarterConfig(nil, nil)
	d := DefaultRouteDraft()
	d.DNSAds = false
	d.Targets["github"] = "block"
	for _, tc := range []struct{ key, from, to string }{
		{"services", "suffix: github.com", "suffix: test.example.com, suffix: github.com"},
		{"dnsAds", "category-ads-all) -> reject", "category-ads-all) -> reject # custom"},
		{"dnsAds", "category-ads-all) -> reject", "category-ads-all) -> reject\n            qname(geosite: category-ads-all) -> reject"},
		{"quic", "!dip(geoip: cn)", "!dip(geoip: us)"},
		{"quic", "fallback: proxy", ""},
	} {
		if _, _, err := patchRoutes(strings.Replace(full, tc.from, tc.to, 1), RouteChange{Draft: d, Sections: []string{tc.key}}); err == nil {
			t.Error(tc)
		}
	}
}

func TestRoutingUnavailableByDefault(t *testing.T) {
	for _, cfg := range []config.StudioConfig{
		{DeployMode: "local"},
		{DeployMode: "readonly", RoutingChanges: true},
		{DeployMode: "ssh_manager", RoutingChanges: false, SSHCommand: []string{"false"}},
	} {
		s := NewService(cfg, nil, nil, nil, t.TempDir())
		if r, err := s.Routing(context.Background(), "status", RouteChange{}); err != nil || r.Enabled {
			t.Error(r, err)
		}
		for _, op := range []string{"preview", "publish", "rollback"} {
			if _, err := s.Routing(context.Background(), op, RouteChange{}); err == nil {
				t.Error(op)
			}
		}
	}
}

func TestRoutingPatchRealWorldHandcraftedConfig(t *testing.T) {
	live := `global {
    log_level: info
}
api {
    enabled: true
    listen: '127.0.0.1:9527'
    secret: 'mock-secret'
}
dns {
    upstream {
        cndns: 'udp://223.5.5.5:53'
        googledns: 'tcp+udp://8.8.8.8:53'
    }
    routing {
        request {
            qname(geosite: private) -> cndns
            qname(geosite: category-ads-all) -> reject
            qname(geosite: cn) -> cndns
            fallback: googledns
        }
    }
}
node {
    NodeA: 'ss://YWVzLTEyOC1nY206cGFzcw==@192.0.2.1:443#NodeA'
}
group {
    proxy {
        filter: name('NodeA')
        policy: min_moving_avg
    }
    ai_service {
        filter: name('NodeA')
        policy: min_moving_avg
    }
    streaming {
        filter: name('NodeA')
        policy: min_moving_avg
    }
    download {
        filter: name('NodeA')
        policy: min_moving_avg
    }
}
routing {
    pname(dnsmasq, xray) -> must_direct
    dscp(4) -> must_direct
    pname(tailscaled) && l4proto(udp) -> must_direct
    dip(geoip: private) && !dport(53) -> must_direct
    domain(geosite: category-ads-all) -> block
    l4proto(udp) && dport(443) && !dip(geoip: cn) -> block
    domain(geosite: openai, suffix: chatgpt.com, geosite: anthropic, suffix: claude.ai, suffix: cursor.sh) -> ai_service
    domain(suffix: drive.google.com, suffix: photos.google.com) -> proxy
    domain(geosite: bahamut) -> streaming
    dip(geoip: cn) && !dport(53) -> must_direct
    domain(geosite: cn) -> direct
    fallback: proxy
}
`
	// Combined AI rule must be rejected rather than auto-split
	for _, svc := range []string{"openai", "claude", "cursor"} {
		d := DefaultRouteDraft()
		d.Targets[svc] = "proxy"
		if _, _, err := patchRoutes(live, RouteChange{Draft: d, Sections: []string{"services"}}); err == nil {
			t.Fatalf("expected combined AI service %q to be rejected", svc)
		}
	}

	// Independent service + lists + ads + quic should patch cleanly and preserve protection order
	d := DefaultRouteDraft()
	d.Allow = "safe.example.org"
	d.Deny = "ads.example.net"
	d.Targets["drive"] = "download"
	d.Targets["bahamut"] = "proxy"
	patched, diff, err := patchRoutes(live, RouteChange{Draft: d, Sections: []string{"lists", "services"}})
	if err != nil || len(diff) == 0 {
		t.Fatalf("expected handcrafted patch to succeed, diff=%v err=%v", diff, err)
	}
	routingBlock := patched[strings.Index(patched, "\nrouting {"):]
	if strings.Index(routingBlock, "dscp(4) -> must_direct") > strings.Index(routingBlock, "safe.example.org") {
		t.Fatal("dscp(4) protection moved below custom list")
	}
	if strings.Index(routingBlock, "safe.example.org") > strings.Index(routingBlock, "category-ads-all) -> block") {
		t.Fatal("allowlist should precede ad block")
	}
	if !strings.Contains(patched, "photos.google.com) -> download") || !strings.Contains(patched, "geosite: bahamut) -> proxy") {
		t.Fatalf("independent services not updated:\n%s", patched)
	}
	// Combined AI line must remain completely untouched
	if !strings.Contains(patched, "domain(geosite: openai, suffix: chatgpt.com, geosite: anthropic, suffix: claude.ai, suffix: cursor.sh) -> ai_service") {
		t.Fatal("handcrafted combined AI rule was altered")
	}
}
