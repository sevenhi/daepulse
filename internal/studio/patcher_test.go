package studio

import (
	"strings"
	"testing"

	"github.com/sevenhi/daepulse/internal/quality"
)

func TestPatchManagedGroupsPreservesBaselineAndPinned(t *testing.T) {
	live := `global {
    log_level: info
}

api {
    enabled: true
    listen: '127.0.0.1:9527'
}

node {
    SELF_SG_GCP_01: 'vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality#SELF_SG_GCP_01'
    Edge1_5: 'anytls://secret1@198.51.100.1:443#Edge1_5'
    Edge2_5: 'anytls://secret2@198.51.100.2:443#Edge2_5'
    Edge3_5: 'anytls://secret3@198.51.100.3:443#Edge3_5'
    Edge4_4: 'anytls://secret4@198.51.100.4:443#Edge4_4'
}

group {
    proxy {
        filter: name('Edge1_5', 'Edge2_5', 'Edge3_5', 'Edge4_4')
        policy: min_moving_avg
    }
    ai_service {
        filter: name('SELF_SG_GCP_01') [add_latency: -1000ms]
        filter: name('Edge1_5', 'Edge2_5', 'Edge3_5')
        policy: min_moving_avg
        tcp_check_url: 'https://cp.cloudflare.com/generate_204', '1.1.1.1'
        tcp_check_http_method: HEAD
    }
}

dns {
    upstream {
        localdns: 'udp://127.0.0.1:53'
    }
    routing {
        request {
            fallback: localdns
        }
    }
}

routing {
    dscp(4) -> must_direct
    pname(tailscaled) && l4proto(udp) -> must_direct
    dip(geoip: private) && !dport(53) -> must_direct
    dip(geoip: cn) && !dport(53) -> must_direct
    domain(geosite: google) -> ai_service
    fallback: proxy
}
`
	recs := []quality.GroupRecommendation{
		{
			Group:    "ai_service",
			Current:  []string{"SELF_SG_GCP_01", "Edge1_5", "Edge2_5", "Edge3_5"},
			Proposed: []string{"SELF_SG_GCP_01", "Edge2_5", "Edge3_5", "Edge4_4", "NONEXISTENT_NODE"},
			Reason:   "score delta >= 15",
		},
	}

	patched, diffs, err := PatchManagedGroups(live, recs, []string{"SELF_SG_GCP_01"})
	if err != nil {
		t.Fatalf("PatchManagedGroups error: %v", err)
	}
	if !strings.Contains(patched, "filter: name('SELF_SG_GCP_01') [add_latency: -1000ms]") {
		t.Fatalf("pinned filter line was lost:\n%s", patched)
	}
	if !strings.Contains(patched, "filter: name('Edge2_5', 'Edge3_5', 'Edge4_4')") {
		t.Fatalf("expected updated non-pinned filter line:\n%s", patched)
	}
	if strings.Contains(patched, "NONEXISTENT_NODE") {
		t.Fatalf("unmapped node should not be written to config")
	}
	if !strings.Contains(patched, "tcp_check_http_method: HEAD") || !strings.Contains(patched, "domain(geosite: google) -> ai_service") {
		t.Fatalf("custom directives or routing rules were altered")
	}
	if len(diffs) != 1 || len(diffs[0].Added) != 1 || diffs[0].Added[0] != "Edge4_4" || len(diffs[0].Skipped) != 1 {
		t.Fatalf("unexpected diff: %+v", diffs)
	}

	redacted := RedactConfigForPreview(patched)
	for _, secret := range []string{"11111111-2222", "secret1", "203.0.113.10", "198.51.100.1", "vless://", "anytls://"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted preview leaked %q:\n%s", secret, redacted)
		}
	}
}
