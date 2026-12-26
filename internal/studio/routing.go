package studio

import (
	"fmt"
	"regexp"
	"strings"
)

// ServiceRoute order is significant. Narrow exceptions precede broad providers.
type ServiceRoute struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Match  string `json:"match"`
	Target string `json:"target"`
}

var ServiceRoutes = []ServiceRoute{
	{"download", "Google 下载", "suffix: dl.google.com, suffix: gvt1.com, suffix: gvt2.com, suffix: gvt3.com, suffix: storage.googleapis.com", "download"},
	{"drive", "Google Drive 与相册", "suffix: drive.google.com, suffix: photos.google.com", "proxy"},
	{"account", "Google 账号", "suffix: accounts.google.com, suffix: accounts.youtube.com, suffix: myaccount.google.com, suffix: ogs.google.com", "ai_service"},
	{"gemini", "Gemini 与 Google AI", "suffix: gemini.google.com, suffix: generativelanguage.googleapis.com, suffix: aistudio.google.com", "ai_service"},
	{"openai", "OpenAI 与 ChatGPT", "geosite: openai, suffix: chatgpt.com, suffix: openai.com", "ai_service"},
	{"claude", "Claude 与 Anthropic", "geosite: anthropic, suffix: claude.ai, suffix: claude.com, suffix: anthropic.com", "ai_service"},
	{"cursor", "Cursor", "suffix: cursor.sh, suffix: cursor.com", "ai_service"},
	{"china_ai", "国内 AI", "geosite: category-ai-cn", "direct"},
	{"youtube", "YouTube", "geosite: youtube, suffix: youtube.com, suffix: googlevideo.com", "streaming"},
	{"netflix", "Netflix", "geosite: netflix, suffix: netflix.com", "streaming"},
	{"disney", "Disney+", "geosite: disney, suffix: disneyplus.com", "streaming"},
	{"spotify", "Spotify", "geosite: spotify, suffix: spotify.com", "streaming"},
	{"bahamut", "巴哈姆特", "geosite: bahamut", "streaming"},
	{"google", "其他 Google 服务", "geosite: google, suffix: google.com", "ai_service"},
	{"steam_cn", "Steam 下载", "geosite: steam@cn, suffix: steamcontent.com", "direct"},
	{"games_cn", "国内游戏", "geosite: category-games@cn", "direct"},
	{"apple_cn", "Apple 中国", "geosite: apple@cn, suffix: apple.com.cn", "direct"},
	{"telegram", "Telegram", "suffix: telegram.org, suffix: t.me", "proxy"},
	{"social", "X、Instagram 与 Facebook", "suffix: x.com, suffix: twitter.com, suffix: instagram.com, suffix: facebook.com", "proxy"},
	{"github", "GitHub", "suffix: github.com, suffix: githubusercontent.com", "proxy"},
	{"apple", "Apple 海外", "suffix: apple.com, suffix: icloud.com", "proxy"},
	{"microsoft", "Microsoft 与 OneDrive 海外", "suffix: microsoft.com, suffix: onedrive.live.com, suffix: office.com", "proxy"},
	{"gaming", "海外游戏平台", "suffix: steampowered.com, suffix: epicgames.com, suffix: battle.net", "proxy"},
}

type RouteDraft struct {
	DNSAds     bool              `json:"dnsAds"`
	TrafficAds bool              `json:"trafficAds"`
	QUIC       string            `json:"quic"`
	Limited    []string          `json:"limited"`
	Targets    map[string]string `json:"targets"`
	Groups     map[string]string `json:"groups"`
	Allow      string            `json:"allow"`
	Deny       string            `json:"deny"`
	Malware    string            `json:"malware"`
}
type RoutePlan struct {
	DNS     []string `json:"dns"`
	Traffic []string `json:"traffic"`
	Groups  []string `json:"groups"`
}

func DefaultRouteDraft() RouteDraft {
	return RouteDraft{DNSAds: true, TrafficAds: true, QUIC: "foreign", Limited: []string{}, Targets: map[string]string{}, Groups: map[string]string{}}
}

var routeDomain = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
var routeAlias = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func routeTokens(s string) []string {
	return strings.Fields(strings.NewReplacer(",", " ", "，", " ").Replace(s))
}

// CompileRoutes is pure. Its result is never staged in the deployer's candidate cache.
func CompileRoutes(d RouteDraft) (RoutePlan, error) {
	var p RoutePlan
	actions := map[string]bool{"direct": true, "must_direct": true, "block": true, "ai_service": true, "download": true, "streaming": true, "proxy": true}
	for _, key := range []string{"gaming", "google", "social"} {
		names := routeTokens(d.Groups[key])
		if len(names) == 0 {
			continue
		}
		if len(names) > 64 {
			return p, fmt.Errorf("%s 最多 64 个节点", key)
		}
		for _, name := range names {
			if !routeAlias.MatchString(name) {
				return p, fmt.Errorf("%s 节点别名仅支持字母、数字、下划线和短横线", key)
			}
		}
		actions[key] = true
		p.Groups = append(p.Groups, fmt.Sprintf("%s {\n    filter: name(%s)\n    policy: min_moving_avg\n}", key, quoteList(names)))
	}
	for k := range d.Groups {
		if k != "gaming" && k != "google" && k != "social" {
			return p, fmt.Errorf("不支持的分组 %s", k)
		}
	}
	known := map[string]bool{}
	for _, r := range ServiceRoutes {
		known[r.ID] = true
	}
	for id, a := range d.Targets {
		if !known[id] || !actions[a] {
			return p, fmt.Errorf("服务或出口未定义：%s → %s", id, a)
		}
	}
	limited := map[string]bool{}
	for _, id := range d.Limited {
		if !known[id] {
			return p, fmt.Errorf("未知服务 %s", id)
		}
		limited[id] = true
	}
	p.DNS = []string{"qname(geosite: private) -> cndns"}
	seen := map[string]string{}
	for i, list := range []string{d.Malware, d.Deny, d.Allow} {
		label := []string{"恶意域名", "黑名单", "白名单"}[i]
		for _, name := range routeTokens(strings.ToLower(list)) {
			name = strings.TrimSuffix(name, ".")
			if len(name) > 253 || !routeDomain.MatchString(name) {
				return p, fmt.Errorf("%s 中域名无效：%.80s", label, name)
			}
			if old := seen[name]; old != "" {
				return p, fmt.Errorf("%s 在%s与%s中重复", name, old, label)
			}
			seen[name] = label
			if len(seen) > 500 {
				return p, fmt.Errorf("精确域名最多 500 条")
			}
			dns, out := "reject", "block"
			if i == 2 {
				dns, out = "googledns", "proxy"
			}
			p.DNS = append(p.DNS, "qname(full: "+name+") -> "+dns)
			p.Traffic = append(p.Traffic, "domain(full: "+name+") -> "+out)
		}
	}
	if d.DNSAds {
		p.DNS = append(p.DNS, "qname(geosite: category-ads-all) -> reject")
	}
	p.DNS = append(p.DNS, "qname(geosite: cn) -> cndns", "fallback: googledns")
	if d.TrafficAds {
		p.Traffic = append(p.Traffic, "domain(geosite: category-ads-all) -> block")
	}
	const udp = "l4proto(udp) && dport(443)"
	switch d.QUIC {
	case "off":
	case "foreign":
		p.Traffic = append(p.Traffic, udp+" && !dip(geoip: cn) -> block")
	case "selected":
		if len(limited) == 0 {
			return p, fmt.Errorf("请至少选择一项限制 QUIC 的服务")
		}
		for _, r := range ServiceRoutes {
			if limited[r.ID] {
				p.Traffic = append(p.Traffic, udp+" && domain("+r.Match+") -> block")
			}
		}
	default:
		return p, fmt.Errorf("未知 QUIC 模式")
	}
	for _, r := range ServiceRoutes {
		if r.ID == "apple" {
			p.Traffic = append(p.Traffic, "dip(geoip: cn) && !dport(53) -> must_direct", "domain(geosite: cn) -> direct")
		}
		target := r.Target
		if a, ok := d.Targets[r.ID]; ok {
			target = a
		}
		p.Traffic = append(p.Traffic, "domain("+r.Match+") -> "+target)
	}
	p.Traffic = append(p.Traffic, "fallback: proxy")
	return p, nil
}
