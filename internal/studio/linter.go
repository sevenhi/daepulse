package studio

import (
	"regexp"
	"strings"
)

var (
	uuidRe        = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	ipv4Re        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	proxySchemeRe = regexp.MustCompile(`(?i)\b(?:ss|vless|vmess|trojan|anytls|hysteria2|hy2|tuic)://`)
)

// RunInvariantLint executes the 8 mandatory safety checks on a candidate or redacted config preview.
func RunInvariantLint(cfgText, previewText string, pinnedAINodes []string, existingMode bool) []LintCheck {
	lower := strings.ToLower(cfgText)
	checks := make([]LintCheck, 0, 8)

	// 1. IPv6 disabled / no IPv6 hijack leak
	ipv6OK := !strings.Contains(lower, "-> proxy # ipv6") && !strings.Contains(lower, "dip(::/0) -> proxy")
	checks = append(checks, LintCheck{
		ID:       "ipv6_disabled",
		Title:    "IPv6 关闭保护",
		Status:   statusBool(ipv6OK, true),
		Required: true,
		Detail:   detailBool(ipv6OK, "未发现 IPv6 代理劫持规则", "检测到可能劫持 IPv6 流量的规则"),
	})

	// 2. DNS baseline (upstream + routing)
	dnsOK := strings.Contains(lower, "dns {") && strings.Contains(lower, "upstream") && strings.Contains(lower, "routing")
	checks = append(checks, LintCheck{
		ID:       "dns_baseline",
		Title:    "DNS 防泄漏基线",
		Status:   statusBool(dnsOK, true),
		Required: true,
		Detail:   detailBool(dnsOK, "包含 dns upstream 与 routing 分流", "缺少完整的 dns upstream / routing 区块"),
	})

	// 3. Google AI fallback
	routes := routeLines(lower)
	googleOK := false
scanGoogle:
	for _, line := range routes {
		if strings.HasPrefix(line, "fallback:") {
			break
		}
		cond, action, ok := strings.Cut(line, "->")
		if ok && strings.HasPrefix(cond, "domain(") && strings.HasSuffix(cond, ")") {
			for _, entry := range strings.Split(cond[7:len(cond)-1], ",") {
				if entry == "geosite:google" {
					googleOK = action == "ai_service"
					break scanGoogle
				}
			}
		}
	}
	checks = append(checks, LintCheck{
		ID:       "google_ai_fallback",
		Title:    "Google 全域名兜底 AI 组",
		Status:   statusBool(googleOK, true),
		Required: true,
		Detail:   detailBool(googleOK, "已包含 domain(geosite: google) -> ai_service", "缺少 Google 全域名兜底规则，可能触发地区受限"),
	})

	// 4. DSCP bypass for DaePulse quality prober
	dscpOK := hasRoute(routes, "dscp(4)->must_direct")
	checks = append(checks, LintCheck{
		ID:       "dscp_bypass",
		Title:    "评测直连防套娃 (DSCP 4)",
		Status:   statusBool(dscpOK, true),
		Required: true,
		Detail:   detailBool(dscpOK, "已保留 dscp(4) -> must_direct", "缺少 dscp(4) 直连规则，评测流量可能二次代理"),
	})

	// 5. CN & Private direct
	cnOK := hasRoute(routes, "dip(geoip:private)&&!dport(53)->must_direct") && hasRoute(routes, "dip(geoip:cn)&&!dport(53)->must_direct")
	checks = append(checks, LintCheck{
		ID:       "cn_private_direct",
		Title:    "内网与国内直连",
		Status:   statusBool(cnOK, true),
		Required: true,
		Detail:   detailBool(cnOK, "已保留 geoip: private 与 geoip: cn 直连", "缺少私网或国内直连规则"),
	})

	// 6. AI service clean (excludes HK, preserves pinned)
	aiBlock := extractBlock(cfgText, "ai_service")
	aiExists := strings.Contains(lower, "ai_service")
	aiNoHK := !strings.Contains(strings.ToUpper(aiBlock), "HKBN") && !strings.Contains(strings.ToUpper(aiBlock), "CMHK")
	missingPinned := []string{}
	for _, p := range pinnedAINodes {
		if p != "" && aiBlock != "" && !strings.Contains(aiBlock, p) {
			missingPinned = append(missingPinned, p)
		}
	}
	aiOK := aiExists && aiNoHK && len(missingPinned) == 0
	aiDetail := "ai_service 组存在，已排除港系节点并保留置顶自建节点"
	if !aiExists {
		aiDetail = "缺少 ai_service 分组"
	} else if !aiNoHK {
		aiDetail = "ai_service 分组中检测到港系节点，可能导致 AI 地区受限"
	} else if len(missingPinned) > 0 {
		aiDetail = "缺少置顶节点: " + strings.Join(missingPinned, ", ")
	}
	checks = append(checks, LintCheck{
		ID:       "ai_service_clean",
		Title:    "AI 组洁净与置顶保护",
		Status:   statusBool(aiOK, true),
		Required: true,
		Detail:   aiDetail,
	})

	// 7. Tailscale UDP direct
	tsOK := hasRoute(routes, "pname(tailscaled)&&l4proto(udp)->must_direct")
	checks = append(checks, LintCheck{
		ID:       "tailscale_udp_direct",
		Title:    "Tailscale UDP 直连",
		Status:   statusBool(tsOK, existingMode),
		Required: existingMode,
		Detail:   detailBool(tsOK, "已包含 tailscaled UDP must_direct", "未检测到 tailscaled 直连规则（全新设备可选）"),
	})

	// 8. Secret redaction check on preview text
	safePreview := !proxySchemeRe.MatchString(previewText) && !uuidRe.MatchString(previewText)
	// Allow well-known non-secret DNS/check literals if present (1.1.1.1, 223.5.5.5, 8.8.8.8, 127.0.0.1)
	if safePreview {
		for _, ip := range ipv4Re.FindAllString(previewText, -1) {
			switch ip {
			case "1.1.1.1", "8.8.8.8", "223.5.5.5", "127.0.0.1":
			default:
				safePreview = false
			}
		}
	}
	checks = append(checks, LintCheck{
		ID:       "no_secret_leak",
		Title:    "预览零凭据泄漏",
		Status:   statusBool(safePreview, true),
		Required: true,
		Detail:   detailBool(safePreview, "脱敏预览不含明文 URI、UUID 或节点 IP", "预览文本中检测到潜在敏感地址或凭据"),
	})

	if !existingMode {
		request := ""
		if a, b, found := findBlockBounds(lower, "dns"); found {
			dns := lower[a+1 : b]
			if x, y, ok := findNestedBlockBounds(dns, "request"); ok {
				request = dns[x+1 : y]
			}
		}
		ok := hasRoute(cleanLines(request), "qname(geosite:category-ads-all)->reject") && hasRoute(routes, "domain(geosite:category-ads-all)->block")
		checks = append(checks, LintCheck{ID: "starter_ads", Title: "新机双层广告防护", Required: true, Status: statusBool(ok, true), Detail: detailBool(ok, "DNS 拒绝与路由拦截均已配置", "新机模板缺少广告防护")})
	}
	return checks
}

func cleanLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		if v := strings.Join(strings.Fields(line), ""); v != "" {
			out = append(out, v)
		}
	}
	return out
}
func routeLines(text string) []string {
	a, b, ok := findBlockBounds(text, "routing")
	if !ok {
		return nil
	}
	return cleanLines(text[a+1 : b])
}
func hasRoute(lines []string, rule string) bool {
	cond, _, _ := strings.Cut(rule, "->")
	for _, line := range lines {
		if strings.HasPrefix(line, "fallback:") {
			return false
		}
		if strings.HasPrefix(line, cond+"->") {
			return line == rule
		}
	}
	return false
}

func statusBool(ok, required bool) string {
	if ok {
		return "pass"
	}
	if required {
		return "fail"
	}
	return "warn"
}

func detailBool(ok bool, passMsg, failMsg string) string {
	if ok {
		return passMsg
	}
	return failMsg
}

func extractBlock(text, marker string) string {
	idx := strings.Index(text, marker)
	if idx < 0 {
		return ""
	}
	start := strings.IndexByte(text[idx:], '{')
	if start < 0 {
		return ""
	}
	start += idx
	depth := 0
	for i := start; i < len(text); i++ {
		switch text[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return text[start : i+1]
			}
		}
	}
	return ""
}
