package studio

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"

	"github.com/sevenhi/daepulse/internal/subscriptions"
)

var nonAliasRe = regexp.MustCompile(`[^a-zA-Z0-9_]+`)

func sanitizeAlias(name string, used map[string]int) string {
	base := strings.Trim(nonAliasRe.ReplaceAllString(name, "_"), "_")
	if base == "" {
		base = "NODE"
	}
	if base[0] >= '0' && base[0] <= '9' {
		base = "N_" + base
	}
	if len(base) > 28 {
		base = base[:28]
	}
	n := used[base]
	used[base] = n + 1
	if n == 0 {
		return base
	}
	return fmt.Sprintf("%s_%d", base, n+1)
}

// DetectLANInterface chooses the safest lan_interface value for a fresh starter config.
//   - OpenWrt / bridges with br-lan -> "br-lan"
//   - Linux router with ip_forward=1 -> first active non-WAN/non-virtual interface (preferring br*)
//   - Single-NIC host without forwarding -> "" (omit lan_interface; wan_interface: auto covers local traffic)
func DetectLANInterface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Name == "br-lan" {
			return "br-lan"
		}
	}
	fwd, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || strings.TrimSpace(string(fwd)) != "1" {
		return ""
	}
	wanIface := detectDefaultRouteIface()
	var fallback string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := ifc.Name
		if name == "lo" || name == wanIface {
			continue
		}
		if strings.HasPrefix(name, "docker") ||
			strings.HasPrefix(name, "veth") ||
			strings.HasPrefix(name, "tailscale") ||
			strings.HasPrefix(name, "wg") ||
			strings.HasPrefix(name, "tun") ||
			strings.HasPrefix(name, "tap") ||
			strings.HasPrefix(name, "virbr") {
			continue
		}
		if strings.HasPrefix(name, "br") {
			return name
		}
		if fallback == "" {
			fallback = name
		}
	}
	return fallback
}

func detectDefaultRouteIface() string {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for i, line := range strings.Split(string(raw), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "00000000" {
			return fields[0]
		}
	}
	return ""
}

// ExtractAPISecret returns the api.secret value from a DAE config text, or "" if absent/redacted.
func ExtractAPISecret(cfgText string) string {
	a, b, ok := findBlockBounds(strings.ToLower(cfgText), "api")
	if !ok || a+1 >= b || b > len(cfgText) {
		return ""
	}
	block := cfgText[a+1 : b]
	for _, line := range strings.Split(block, "\n") {
		line, _, _ = strings.Cut(line, "#")
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(trimmed), "secret") {
			continue
		}
		k, v, hasColon := strings.Cut(trimmed, ":")
		if !hasColon || strings.TrimSpace(strings.ToLower(k)) != "secret" {
			continue
		}
		val := strings.TrimSpace(v)
		val = strings.Trim(val, `"'`)
		if val == "<redacted>" {
			return ""
		}
		return val
	}
	return ""
}

// GenerateStarterConfig renders a beginner-safe config.dae template (fullConfig stays in memory only,
// while redactedPreview omits all URIs/credentials/server IPs for UI display & Lint).
func GenerateStarterConfig(nodes []subscriptions.ParsedNode, pinnedAINodes []string) (fullConfig, redactedPreview string, err error) {
	return GenerateStarterConfigWithLAN(nodes, pinnedAINodes, DetectLANInterface())
}

// GenerateStarterConfigWithLAN renders a starter config with an explicit lan_interface (empty omits it).
func GenerateStarterConfigWithLAN(nodes []subscriptions.ParsedNode, pinnedAINodes []string, lanIface string) (fullConfig, redactedPreview string, err error) {
	pinnedSet := map[string]bool{}
	for _, p := range pinnedAINodes {
		if p = strings.TrimSpace(p); p != "" {
			pinnedSet[p] = true
		}
	}

	used := map[string]int{}
	var nodeLinesFull, nodeLinesRedacted []string
	var directHostsFull, directHostsRedacted []string
	var aiAliases, proxyAliases, streamAliases []string

	for _, n := range nodes {
		if n.OriginalURI == "" {
			continue
		}
		alias := sanitizeAlias(n.Name, used)
		if pinnedSet[n.Name] {
			alias = sanitizeAlias(n.Name, map[string]int{})
		}
		nodeLinesFull = append(nodeLinesFull, fmt.Sprintf("    %s: '%s'", alias, strings.ReplaceAll(n.OriginalURI, "'", "")))
		nodeLinesRedacted = append(nodeLinesRedacted, fmt.Sprintf("    %s: '<redacted %s %s>'", alias, n.Proto, n.Region))

		if pinnedSet[n.Name] || n.Pinned {
			if n.Server != "" {
				if net.ParseIP(n.Server) != nil {
					directHostsFull = append(directHostsFull, fmt.Sprintf("    dip(%s/32) -> must_direct", n.Server))
					directHostsRedacted = append(directHostsRedacted, "    dip(<pinned-ip>/32) -> must_direct")
				} else {
					directHostsFull = append(directHostsFull, fmt.Sprintf("    domain(full: %s) -> must_direct", n.Server))
					directHostsRedacted = append(directHostsRedacted, "    domain(full: <pinned-domain>) -> must_direct")
				}
			}
		}

		if n.Region != "HK" && n.Region != "CN" && n.Region != "RU" && (len(aiAliases) < 5 || pinnedSet[n.Name]) {
			if pinnedSet[n.Name] {
				aiAliases = append([]string{alias}, aiAliases...)
			} else {
				aiAliases = append(aiAliases, alias)
			}
		}
		if len(proxyAliases) < 10 {
			proxyAliases = append(proxyAliases, alias)
		}
		if n.Region == "HK" || n.Region == "SG" || n.Region == "TW" || n.Region == "JP" || n.Region == "US" {
			if len(streamAliases) < 8 {
				streamAliases = append(streamAliases, alias)
			}
		}
	}

	// Ensure placeholder aliases in preview if no URI nodes are cached yet (e.g. YAML-only source).
	if len(nodeLinesRedacted) == 0 {
		for _, p := range pinnedAINodes {
			if p != "" {
				nodeLinesRedacted = append(nodeLinesRedacted, fmt.Sprintf("    %s: '<pending subscription node>'", p))
				aiAliases = append(aiAliases, p)
			}
		}
		if len(proxyAliases) == 0 {
			proxyAliases = []string{"<auto_selected>"}
		}
		if len(streamAliases) == 0 {
			streamAliases = []string{"<auto_selected>"}
		}
	}
	if len(aiAliases) == 0 {
		aiAliases = append([]string(nil), proxyAliases[:min(len(proxyAliases), 4)]...)
	}

	plan, err := CompileRoutes(DefaultRouteDraft())
	if err != nil {
		return "", "", err
	}
	if len(streamAliases) == 0 {
		streamAliases = proxyAliases
	}
	secretBytes := make([]byte, 16)
	_, _ = rand.Read(secretBytes)
	apiSecret := hex.EncodeToString(secretBytes)
	lanLine := ""
	if li := strings.TrimSpace(lanIface); li != "" {
		lanLine = "    lan_interface: " + li + "\n"
	}
	build := func(nodeLines, directLines []string, secretLine string) string {
		var b strings.Builder
		b.WriteString("global {\n" + lanLine + `    wan_interface: auto
    log_level: info
    allow_insecure: false
    auto_config_kernel_parameter: true
    dial_mode: domain
    tcp_check_url: 'https://cp.cloudflare.com/generate_204', '1.1.1.1'
    tcp_check_http_method: HEAD
    udp_check_dns: '8.8.8.8:53'
    check_interval: 30s
    check_tolerance: 150ms
}

api {
    enabled: true
    listen: '127.0.0.1:9527'
    secret: '` + secretLine + `'
}

dns {
    upstream {
        cndns: 'udp://223.5.5.5:53'
        googledns: 'tcp+udp://8.8.8.8:53'
    }
    routing {
        request {
            ` + strings.Join(plan.DNS, "\n            ") + `
        }
        response {
            upstream(cndns) -> accept
            ip(geoip: private) -> googledns
            fallback: accept
        }
    }
}

node {
`)
		for _, l := range nodeLines {
			b.WriteString(l + "\n")
		}
		b.WriteString("}\n\ngroup {\n")
		b.WriteString("    proxy {\n")
		b.WriteString(fmt.Sprintf("        filter: name(%s)\n", quoteList(proxyAliases)))
		b.WriteString("        policy: min_moving_avg\n    }\n")
		b.WriteString("    ai_service {\n")
		for _, a := range aiAliases {
			if pinnedSet[a] {
				b.WriteString(fmt.Sprintf("        filter: name('%s') [add_latency: -1000ms]\n", a))
			}
		}
		b.WriteString(fmt.Sprintf("        filter: name(%s)\n", quoteList(aiAliases)))
		b.WriteString("        policy: min_moving_avg\n    }\n")
		b.WriteString("    streaming {\n")
		b.WriteString(fmt.Sprintf("        filter: name(%s)\n", quoteList(streamAliases)))
		b.WriteString("        policy: min_moving_avg\n    }\n")
		b.WriteString("    download {\n")
		b.WriteString(fmt.Sprintf("        filter: name(%s)\n", quoteList(proxyAliases[:min(len(proxyAliases), 2)])))
		b.WriteString("        policy: min_moving_avg\n    }\n")
		b.WriteString("}\n\nrouting {\n")
		b.WriteString("    pname(NetworkManager, systemd-resolved, dnsmasq) -> must_direct\n")
		b.WriteString("    dscp(4) -> must_direct\n")
		b.WriteString("    pname(tailscaled) && l4proto(udp) -> must_direct\n")
		for _, dl := range directLines {
			b.WriteString(dl + "\n")
		}
		b.WriteString(`    dip(geoip: private) && !dport(53) -> must_direct
    domain(geosite: private) -> direct
    ` + strings.Join(plan.Traffic, "\n    ") + `
}
`)
		return b.String()
	}

	return build(nodeLinesFull, directHostsFull, apiSecret), build(nodeLinesRedacted, directHostsRedacted, "<redacted>"), nil
}

func quoteList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = "'" + strings.ReplaceAll(s, "'", "") + "'"
	}
	return strings.Join(quoted, ", ")
}
