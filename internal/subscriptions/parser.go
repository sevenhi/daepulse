package subscriptions

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var allowedProtos = map[string]bool{
	"ss":        true,
	"vless":     true,
	"anytls":    true,
	"vmess":     true,
	"trojan":    true,
	"hysteria2": true,
	"tuic":      true,
}

var uriPrefixes = []string{
	"ss://",
	"vless://",
	"trojan://",
	"vmess://",
	"hysteria2://",
	"hy2://",
	"anytls://",
	"tuic://",
}

// ParseContent auto-detects Clash YAML, plain URI list, or Base64 URI list.
func ParseContent(data []byte) (string, []ParsedNode, error) {
	format, nodes, _, err := parseContentDetailed(data)
	return format, nodes, err
}

// parseContentDetailed preserves ParseContent behavior while also reporting
// malformed trojan:// lines dropped from URI lists. The count is kept in memory
// only and never persisted.
func parseContentDetailed(data []byte) (string, []ParsedNode, int, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return "", nil, 0, fmt.Errorf("订阅内容为空")
	}

	// 1. Clash / Mihomo YAML
	if strings.Contains(trimmed, "proxies:") {
		if nodes, err := parseClashYAML([]byte(trimmed)); err == nil && len(nodes) > 0 {
			return "clash_yaml", nodes, 0, nil
		}
	}

	// 2. Plain URI list
	if hasAnyURIPrefix(trimmed) {
		nodes, dropped, err := parseURILinesDetailed(trimmed)
		if err != nil {
			return "", nil, dropped, err
		}
		return "plain_uri", nodes, dropped, nil
	}

	// 3. Base64-encoded URI list (strip whitespace, support std/url/raw variants)
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, trimmed)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err := enc.DecodeString(compact)
		if err != nil {
			continue
		}
		decStr := strings.TrimSpace(string(decoded))
		if hasAnyURIPrefix(decStr) {
			nodes, dropped, err := parseURILinesDetailed(decStr)
			if err != nil {
				return "", nil, dropped, err
			}
			return "base64_uri", nodes, dropped, nil
		}
		if strings.Contains(decStr, "proxies:") {
			if nodes, err := parseClashYAML(decoded); err == nil && len(nodes) > 0 {
				return "clash_yaml", nodes, 0, nil
			}
		}
	}

	return "", nil, 0, fmt.Errorf("未识别的订阅格式，支持 Clash YAML、Base64 订阅或节点 URI 列表")
}

func hasAnyURIPrefix(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		for _, p := range uriPrefixes {
			if strings.HasPrefix(l, p) {
				return true
			}
		}
	}
	return false
}

func parseClashYAML(data []byte) ([]ParsedNode, error) {
	var root struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("Clash YAML 解析失败")
	}
	if len(root.Proxies) == 0 {
		return nil, fmt.Errorf("YAML 中未找到 proxies 列表")
	}

	seen := map[string]bool{}
	nodes := make([]ParsedNode, 0, len(root.Proxies))
	for _, p := range root.Proxies {
		name, _ := p["name"].(string)
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		if dp, _ := p["dialer-proxy"].(string); dp != "" {
			continue
		}
		proto, _ := p["type"].(string)
		proto = strings.ToLower(strings.TrimSpace(proto))
		if !allowedProtos[proto] {
			continue
		}
		server, _ := p["server"].(string)
		server = strings.TrimSpace(server)
		port := intFromAny(p["port"])
		if server == "" || port <= 0 || port >= 65536 {
			continue
		}
		seen[name] = true
		nodes = append(nodes, ParsedNode{
			Name:     name,
			Provider: inferProvider(name),
			Proto:    proto,
			Region:   InferRegion(name),
			Server:   server,
			Port:     port,
			ClashMap: p,
		})
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("未解析到可用节点")
	}
	return nodes, nil
}

func parseURILines(text string) ([]ParsedNode, error) {
	nodes, _, err := parseURILinesDetailed(text)
	return nodes, err
}

// parseURILinesDetailed preserves parseURILines behavior while counting
// malformed trojan:// lines that were silently skipped.
func parseURILinesDetailed(text string) ([]ParsedNode, int, error) {
	seen := map[string]int{}
	var nodes []ParsedNode
	droppedTrojan := 0
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		node, ok := parseSingleURI(line)
		if !ok {
			if strings.HasPrefix(strings.ToLower(line), "trojan://") {
				droppedTrojan++
			}
			continue
		}
		baseName := node.Name
		if baseName == "" {
			baseName = strings.ToUpper(node.Proto) + "-node"
		}
		if n := seen[baseName]; n > 0 {
			node.Name = fmt.Sprintf("%s-%d", baseName, n+1)
			if node.ClashMap != nil {
				node.ClashMap["name"] = node.Name
			}
		} else {
			node.Name = baseName
			if node.ClashMap != nil {
				node.ClashMap["name"] = node.Name
			}
		}
		seen[baseName]++
		node.Provider = inferProvider(node.Name)
		node.Region = InferRegion(node.Name)
		node.OriginalURI = line
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		return nil, droppedTrojan, fmt.Errorf("未解析到有效节点 URI")
	}
	return nodes, droppedTrojan, nil
}

func parseSingleURI(line string) (ParsedNode, bool) {
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "ss://"):
		return parseSS(line)
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESS(line)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(line)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMess(line)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2(line)
	case strings.HasPrefix(lower, "anytls://"):
		return parseAnyTLS(line)
	case strings.HasPrefix(lower, "tuic://"):
		return parseTUIC(line)
	default:
		return ParsedNode{}, false
	}
}

func decodeBase64Flexible(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), true
		}
	}
	return "", false
}

func unescapeName(raw string) string {
	if raw == "" {
		return ""
	}
	if v, err := url.QueryUnescape(raw); err == nil {
		return strings.TrimSpace(v)
	}
	if v, err := url.PathUnescape(raw); err == nil {
		return strings.TrimSpace(v)
	}
	return strings.TrimSpace(raw)
}

func parseSS(line string) (ParsedNode, bool) {
	rest := line[len("ss://"):]
	name := ""
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		name = unescapeName(rest[idx+1:])
		rest = rest[:idx]
	}
	queryStr := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		queryStr = rest[idx+1:]
		rest = rest[:idx]
	}

	var method, password, server string
	var port int
	if atIdx := strings.LastIndexByte(rest, '@'); atIdx >= 0 {
		// SIP002: userinfo@host:port/
		userPart := rest[:atIdx]
		hostPort := rest[atIdx+1:]
		if slashIdx := strings.IndexByte(hostPort, '/'); slashIdx >= 0 {
			hostPort = hostPort[:slashIdx]
		}
		if dec, ok := decodeBase64Flexible(userPart); ok && strings.Contains(dec, ":") {
			userPart = dec
		} else if unesc, err := url.PathUnescape(userPart); err == nil && strings.Contains(unesc, ":") {
			userPart = unesc
		}
		parts := strings.SplitN(userPart, ":", 2)
		if len(parts) != 2 {
			return ParsedNode{}, false
		}
		method, password = parts[0], parts[1]
		var ok bool
		server, port, ok = splitHostPort(hostPort)
		if !ok {
			return ParsedNode{}, false
		}
	} else {
		// Legacy: ss://base64(method:pass@host:port)
		dec, ok := decodeBase64Flexible(rest)
		if !ok {
			return ParsedNode{}, false
		}
		atIdx := strings.LastIndexByte(dec, '@')
		if atIdx < 0 {
			return ParsedNode{}, false
		}
		parts := strings.SplitN(dec[:atIdx], ":", 2)
		if len(parts) != 2 {
			return ParsedNode{}, false
		}
		method, password = parts[0], parts[1]
		server, port, ok = splitHostPort(dec[atIdx+1:])
		if !ok {
			return ParsedNode{}, false
		}
	}
	if method == "" || server == "" || port <= 0 || port >= 65536 {
		return ParsedNode{}, false
	}
	if name == "" {
		name = "SS-" + server
	}
	cm := map[string]any{
		"name":     name,
		"type":     "ss",
		"server":   server,
		"port":     port,
		"cipher":   method,
		"password": password,
		"udp":      true,
	}
	if queryStr != "" {
		if q, err := url.ParseQuery(queryStr); err == nil {
			if rawPlugin := strings.TrimSpace(q.Get("plugin")); rawPlugin != "" {
				parts := strings.Split(rawPlugin, ";")
				pName := strings.ToLower(strings.TrimSpace(parts[0]))
				opts := map[string]string{}
				for _, kv := range parts[1:] {
					if eq := strings.IndexByte(kv, '='); eq > 0 {
						k := strings.ToLower(strings.TrimSpace(kv[:eq]))
						v := strings.TrimSpace(kv[eq+1:])
						opts[k] = v
					} else if flag := strings.ToLower(strings.TrimSpace(kv)); flag != "" {
						opts[flag] = "true"
					}
				}
				switch pName {
				case "simple-obfs", "obfs-local":
					cm["plugin"] = "obfs"
					po := map[string]any{}
					if m := opts["obfs"]; m != "" {
						po["mode"] = m
					}
					if h := opts["obfs-host"]; h != "" {
						po["host"] = h
					}
					if len(po) > 0 {
						cm["plugin-opts"] = po
					}
				case "v2ray-plugin":
					cm["plugin"] = "v2ray-plugin"
					po := map[string]any{}
					if m := opts["mode"]; m != "" {
						po["mode"] = m
					}
					if h := opts["host"]; h != "" {
						po["host"] = h
					}
					if p := opts["path"]; p != "" {
						po["path"] = p
					}
					if opts["tls"] == "true" || opts["tls"] == "1" {
						po["tls"] = true
					}
					if opts["mux"] == "true" || opts["mux"] == "1" {
						po["mux"] = true
					}
					if len(po) > 0 {
						cm["plugin-opts"] = po
					}
				}
			}
			if u := strings.ToLower(strings.TrimSpace(q.Get("udp"))); u == "0" || u == "false" {
				cm["udp"] = false
			}
			if t := strings.ToLower(strings.TrimSpace(q.Get("tfo"))); t == "0" || t == "false" {
				cm["tfo"] = false
			}
		}
	}
	return ParsedNode{
		Name:     name,
		Proto:    "ss",
		Server:   server,
		Port:     port,
		ClashMap: cm,
	}, true
}

func splitFragment(line string) (string, string) {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		return line[:idx], unescapeName(line[idx+1:])
	}
	return line, ""
}

func parseVLESS(line string) (ParsedNode, bool) {
	base, fragName := splitFragment(line)
	u, err := url.Parse(base)
	if err != nil || u.User == nil {
		return ParsedNode{}, false
	}
	uuid := strings.TrimSpace(u.User.Username())
	server := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if uuid == "" || server == "" || err != nil || port <= 0 || port >= 65536 {
		return ParsedNode{}, false
	}
	q := u.Query()
	name := fragName
	if name == "" {
		name = "VLESS-" + server
	}
	cm := map[string]any{
		"name":   name,
		"type":   "vless",
		"server": server,
		"port":   port,
		"uuid":   uuid,
		"udp":    true,
	}
	security := strings.ToLower(q.Get("security"))
	if security == "tls" || security == "reality" {
		cm["tls"] = true
	}
	if sni := q.Get("sni"); sni != "" {
		cm["servername"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		cm["client-fingerprint"] = fp
	}
	if flow := q.Get("flow"); flow != "" {
		cm["flow"] = flow
	}
	if security == "reality" {
		ro := map[string]any{}
		if pbk := q.Get("pbk"); pbk != "" {
			ro["public-key"] = pbk
		}
		if sid := q.Get("sid"); sid != "" {
			ro["short-id"] = sid
		}
		if len(ro) > 0 {
			cm["reality-opts"] = ro
		}
	}
	if netType := strings.ToLower(q.Get("type")); netType != "" && netType != "tcp" {
		cm["network"] = netType
		switch netType {
		case "ws":
			ws := map[string]any{}
			if p := q.Get("path"); p != "" {
				ws["path"] = p
			}
			if h := q.Get("host"); h != "" {
				ws["headers"] = map[string]any{"Host": h}
			}
			if len(ws) > 0 {
				cm["ws-opts"] = ws
			}
		case "grpc":
			if sn := q.Get("serviceName"); sn != "" {
				cm["grpc-opts"] = map[string]any{"grpc-service-name": sn}
			}
		}
	}
	return ParsedNode{
		Name:     name,
		Proto:    "vless",
		Server:   server,
		Port:     port,
		ClashMap: cm,
	}, true
}

func parseTrojan(line string) (ParsedNode, bool) {
	base, fragName := splitFragment(line)
	u, err := url.Parse(base)
	if err != nil || u.User == nil {
		return ParsedNode{}, false
	}
	password := u.User.Username()
	server := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if password == "" || server == "" || err != nil || port <= 0 || port >= 65536 {
		return ParsedNode{}, false
	}
	q := u.Query()
	name := fragName
	if name == "" {
		name = "Trojan-" + server
	}
	cm := map[string]any{
		"name":     name,
		"type":     "trojan",
		"server":   server,
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		cm["sni"] = sni
	}
	if q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true") {
		cm["skip-cert-verify"] = true
	}
	if netType := strings.ToLower(q.Get("type")); netType == "ws" {
		cm["network"] = "ws"
		ws := map[string]any{}
		if p := q.Get("path"); p != "" {
			ws["path"] = p
		}
		if h := q.Get("host"); h != "" {
			ws["headers"] = map[string]any{"Host": h}
		}
		if len(ws) > 0 {
			cm["ws-opts"] = ws
		}
	}
	return ParsedNode{
		Name:     name,
		Proto:    "trojan",
		Server:   server,
		Port:     port,
		ClashMap: cm,
	}, true
}

func parseVMess(line string) (ParsedNode, bool) {
	b64 := strings.TrimSpace(line[len("vmess://"):])
	if idx := strings.IndexByte(b64, '#'); idx >= 0 {
		b64 = b64[:idx]
	}
	dec, ok := decodeBase64Flexible(b64)
	if !ok {
		return ParsedNode{}, false
	}
	var payload struct {
		PS   string `json:"ps"`
		Add  string `json:"add"`
		Port any    `json:"port"`
		ID   string `json:"id"`
		Aid  any    `json:"aid"`
		Net  string `json:"net"`
		Host string `json:"host"`
		Path string `json:"path"`
		TLS  string `json:"tls"`
		SNI  string `json:"sni"`
		Scy  string `json:"scy"`
	}
	if err := json.Unmarshal([]byte(dec), &payload); err != nil {
		return ParsedNode{}, false
	}
	server := strings.TrimSpace(payload.Add)
	port := intFromAny(payload.Port)
	if server == "" || payload.ID == "" || port <= 0 || port >= 65536 {
		return ParsedNode{}, false
	}
	name := strings.TrimSpace(payload.PS)
	if name == "" {
		name = "VMess-" + server
	}
	cipher := strings.TrimSpace(payload.Scy)
	if cipher == "" {
		cipher = "auto"
	}
	cm := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  server,
		"port":    port,
		"uuid":    payload.ID,
		"alterId": intFromAny(payload.Aid),
		"cipher":  cipher,
		"udp":     true,
	}
	if strings.EqualFold(payload.TLS, "tls") {
		cm["tls"] = true
		if payload.SNI != "" {
			cm["servername"] = payload.SNI
		}
	}
	if netType := strings.ToLower(strings.TrimSpace(payload.Net)); netType != "" && netType != "tcp" {
		cm["network"] = netType
		if netType == "ws" {
			ws := map[string]any{}
			if payload.Path != "" {
				ws["path"] = payload.Path
			}
			if payload.Host != "" {
				ws["headers"] = map[string]any{"Host": payload.Host}
			}
			if len(ws) > 0 {
				cm["ws-opts"] = ws
			}
		}
	}
	return ParsedNode{
		Name:     name,
		Proto:    "vmess",
		Server:   server,
		Port:     port,
		ClashMap: cm,
	}, true
}

func parseHysteria2(line string) (ParsedNode, bool) {
	base, fragName := splitFragment(line)
	u, err := url.Parse(base)
	if err != nil {
		return ParsedNode{}, false
	}
	server := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if server == "" || err != nil || port <= 0 || port >= 65536 {
		return ParsedNode{}, false
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	q := u.Query()
	name := fragName
	if name == "" {
		name = "HY2-" + server
	}
	cm := map[string]any{
		"name":     name,
		"type":     "hysteria2",
		"server":   server,
		"port":     port,
		"password": password,
	}
	if sni := q.Get("sni"); sni != "" {
		cm["sni"] = sni
	}
	if q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") {
		cm["skip-cert-verify"] = true
	}
	if obfs := q.Get("obfs"); obfs != "" {
		cm["obfs"] = obfs
		if op := q.Get("obfs-password"); op != "" {
			cm["obfs-password"] = op
		}
	}
	return ParsedNode{
		Name:     name,
		Proto:    "hysteria2",
		Server:   server,
		Port:     port,
		ClashMap: cm,
	}, true
}

func parseAnyTLS(line string) (ParsedNode, bool) {
	base, fragName := splitFragment(line)
	u, err := url.Parse(base)
	if err != nil || u.User == nil {
		return ParsedNode{}, false
	}
	password := u.User.Username()
	server := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if password == "" || server == "" || err != nil || port <= 0 || port >= 65536 {
		return ParsedNode{}, false
	}
	q := u.Query()
	name := fragName
	if name == "" {
		name = "AnyTLS-" + server
	}
	cm := map[string]any{
		"name":     name,
		"type":     "anytls",
		"server":   server,
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		cm["sni"] = sni
	}
	if q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true") {
		cm["skip-cert-verify"] = true
	}
	return ParsedNode{
		Name:     name,
		Proto:    "anytls",
		Server:   server,
		Port:     port,
		ClashMap: cm,
	}, true
}

func parseTUIC(line string) (ParsedNode, bool) {
	base, fragName := splitFragment(line)
	u, err := url.Parse(base)
	if err != nil || u.User == nil {
		return ParsedNode{}, false
	}
	uuid := u.User.Username()
	password, _ := u.User.Password()
	server := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if uuid == "" || server == "" || err != nil || port <= 0 || port >= 65536 {
		return ParsedNode{}, false
	}
	q := u.Query()
	name := fragName
	if name == "" {
		name = "TUIC-" + server
	}
	cm := map[string]any{
		"name":     name,
		"type":     "tuic",
		"server":   server,
		"port":     port,
		"uuid":     uuid,
		"password": password,
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		cm["sni"] = sni
	}
	if cc := q.Get("congestion_control"); cc != "" {
		cm["congestion-controller"] = cc
	}
	if alpn := q.Get("alpn"); alpn != "" {
		cm["alpn"] = strings.Split(alpn, ",")
	}
	return ParsedNode{
		Name:     name,
		Proto:    "tuic",
		Server:   server,
		Port:     port,
		ClashMap: cm,
	}, true
}

func splitHostPort(hp string) (string, int, bool) {
	hp = strings.TrimSpace(hp)
	if strings.HasPrefix(hp, "[") {
		end := strings.IndexByte(hp, ']')
		if end < 0 || end+2 > len(hp) || hp[end+1] != ':' {
			return "", 0, false
		}
		host := hp[1:end]
		portPart := hp[end+2:]
		if slashIdx := strings.IndexByte(portPart, '/'); slashIdx >= 0 {
			portPart = portPart[:slashIdx]
		}
		port, err := strconv.Atoi(portPart)
		if err != nil || port <= 0 || port >= 65536 {
			return "", 0, false
		}
		return host, port, true
	}
	if slashIdx := strings.IndexByte(hp, '/'); slashIdx >= 0 {
		hp = hp[:slashIdx]
	}
	idx := strings.LastIndexByte(hp, ':')
	if idx <= 0 || idx+1 >= len(hp) {
		return "", 0, false
	}
	host := hp[:idx]
	port, err := strconv.Atoi(hp[idx+1:])
	if err != nil || port <= 0 || port >= 65536 {
		return "", 0, false
	}
	return host, port, true
}

func inferProvider(name string) string {
	if idx := strings.IndexByte(name, '_'); idx > 0 && idx <= 12 {
		return name[:idx]
	}
	return ""
}

func intFromAny(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

var regionRules = []struct {
	code     string
	keywords []string
}{
	{"HK", []string{"🇭🇰", "香港", "hong kong", "hongkong"}},
	{"SG", []string{"🇸🇬", "新加坡", "狮城", "singapore"}},
	{"TW", []string{"🇹🇼", "台湾", "台北", "taiwan"}},
	{"JP", []string{"🇯🇵", "日本", "东京", "大阪", "japan", "tokyo", "osaka"}},
	{"US", []string{"🇺🇸", "美国", "洛杉矶", "硅谷", "西雅图", "纽约", "united states", "america", "edge"}},
	{"KR", []string{"🇰🇷", "韩国", "首尔", "korea", "seoul"}},
	{"UK", []string{"🇬🇧", "英国", "伦敦", "united kingdom", "britain", "london"}},
	{"DE", []string{"🇩🇪", "德国", "法兰克福", "germany", "frankfurt"}},
	{"FR", []string{"🇫🇷", "法国", "巴黎", "france", "paris"}},
	{"CA", []string{"🇨🇦", "加拿大", "canada"}},
	{"AU", []string{"🇦🇺", "澳大利亚", "悉尼", "australia", "sydney"}},
	{"NL", []string{"🇳🇱", "荷兰", "阿姆斯特丹", "netherlands", "amsterdam"}},
	{"IN", []string{"🇮🇳", "印度", "孟买", "india", "mumbai"}},
	{"RU", []string{"🇷🇺", "俄罗斯", "莫斯科", "russia", "moscow"}},
	{"CN", []string{"🇨🇳", "中国", "回国", "china"}},
}

func isRegionTokenMatch(upper, code string) bool {
	tokens := strings.FieldsFunc(upper, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z')
	})
	for _, t := range tokens {
		if t == code {
			return true
		}
	}
	return false
}

// InferRegion classifies a node name into a coarse ISO-like region code.
func InferRegion(name string) string {
	lower := strings.ToLower(name)
	upper := strings.ToUpper(name)
	for _, r := range regionRules {
		for _, kw := range r.keywords {
			if strings.Contains(lower, kw) {
				return r.code
			}
		}
	}
	for _, code := range []string{"HK", "SG", "TW", "JP", "US", "KR", "UK", "GB", "DE", "FR", "CA", "AU", "NL", "IN", "RU", "CN"} {
		if isRegionTokenMatch(upper, code) {
			if code == "GB" {
				return "UK"
			}
			return code
		}
	}
	return "OTHER"
}
