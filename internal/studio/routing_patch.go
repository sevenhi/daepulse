package studio

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// A draft is a template. Only explicitly selected sections are applied.
type RouteChange struct {
	Draft    RouteDraft `json:"draft"`
	Sections []string   `json:"sections"`
	Revision string     `json:"revision"`
	TargetID string     `json:"target_id,omitempty"`
}

type routeEdit struct {
	lines   []string
	scopes  map[string][]int
	end     map[string]int
	before  map[int][]string
	replace map[int][]string
	eol     string
}

var opening = regexp.MustCompile(`^([a-zA-Z0-9_.-]+)\s*\{$`)
var fallbackLine = regexp.MustCompile(`^fallback:\s*([a-zA-Z0-9_-]+)$`)

func parseRouting(text string) (*routeEdit, error) {
	e := &routeEdit{lines: strings.Split(text, "\n"), scopes: map[string][]int{}, end: map[string]int{}, before: map[int][]string{}, replace: map[int][]string{}, eol: "\n"}
	if strings.Contains(text, "\r\n") {
		e.eol = "\r\n"
		e.lines = strings.Split(text, e.eol)
	}
	path := ""
	for i, line := range e.lines {
		t := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if t == "" {
			continue
		}
		if m := opening.FindStringSubmatch(t); m != nil {
			path += "/" + m[1]
			if _, ok := e.scopes[path]; ok {
				return nil, fmt.Errorf("配置块重复，无法安全定位")
			}
			e.scopes[path] = nil
		} else if t == "}" {
			if path == "" {
				return nil, fmt.Errorf("配置块结构异常")
			}
			e.end[path] = i
			path = path[:strings.LastIndex(path, "/")]
		} else {
			if path == "" || (path != "/node" && strings.ContainsAny(t, "{}")) {
				return nil, fmt.Errorf("仅支持独立多行配置块，不支持 include 或内联块")
			}
			e.scopes[path] = append(e.scopes[path], i)
		}
	}
	if path != "" {
		return nil, fmt.Errorf("配置块未闭合")
	}
	return e, nil
}

func (e *routeEdit) add(i int, lines ...string) {
	indent := e.lines[i][:len(e.lines[i])-len(strings.TrimLeft(e.lines[i], " \t"))]
	for _, l := range lines {
		e.before[i] = append(e.before[i], indent+l)
	}
}
func (e *routeEdit) output() (string, []string) {
	var out, diff []string
	for i, line := range e.lines {
		for _, v := range e.before[i] {
			out = append(out, v)
			diff = append(diff, fmt.Sprintf("+ %d  %s", i+1, strings.TrimSpace(v)))
		}
		if repl, ok := e.replace[i]; ok {
			if len(repl) == 1 && repl[0] == line {
				out = append(out, line)
				continue
			}
			diff = append(diff, fmt.Sprintf("- %d  %s", i+1, strings.TrimSpace(line)))
			for _, v := range repl {
				out = append(out, v)
				diff = append(diff, fmt.Sprintf("+ %d  %s", i+1, strings.TrimSpace(v)))
			}
		} else {
			out = append(out, line)
		}
	}
	return strings.Join(out, e.eol), diff
}

const dnsScope = "/dns/routing/request"
const trafficScope = "/routing"
const listTag = " # daepulse:exact"

var ownedList = regexp.MustCompile(`^(qname|domain)\(full: [a-z0-9.-]+\) -> [a-zA-Z0-9_-]+ # daepulse:exact$`)
var quicRule = regexp.MustCompile(`^l4proto\(udp\) && dport\(443\) && (.+) -> block$`)

func (e *routeEdit) layer(dns bool, sections []string, p RoutePlan, d RouteDraft) error {
	scope, ads, adsKey := trafficScope, "domain(geosite: category-ads-all) -> block", "trafficAds"
	active := d.TrafficAds
	if dns {
		scope, ads, adsKey = dnsScope, "qname(geosite: category-ads-all) -> reject", "dnsAds"
		active = d.DNSAds
	}
	lists, ad, udp := slices.Contains(sections, "lists"), slices.Contains(sections, adsKey), !dns && slices.Contains(sections, "quic")
	if !lists && !ad && !udp {
		return nil
	}
	rows := e.scopes[scope]
	if len(rows) == 0 {
		return fmt.Errorf("缺少 %s", scope)
	}
	last := rows[len(rows)-1]
	fb := fallbackLine.FindStringSubmatch(strings.TrimSpace(strings.SplitN(e.lines[last], "#", 2)[0]))
	if fb == nil {
		return fmt.Errorf("%s 缺少明确的 fallback", scope)
	}
	var oldLists, oldUDP []int
	adAt, anchor := -1, -1
	for _, i := range rows {
		t := strings.TrimSpace(e.lines[i])
		core := strings.TrimSpace(strings.SplitN(t, "#", 2)[0])
		if strings.Contains(t, "# daepulse:exact") {
			if !ownedList.MatchString(t) {
				return fmt.Errorf("托管名单已被手动修改，请先检查")
			}
			oldLists = append(oldLists, i)
			continue
		}
		if strings.Contains(core, "category-ads-all") {
			if core != ads || adAt != -1 || (ad && !active && core != t) {
				return fmt.Errorf("广告规则重复或含自定义条件，已停止合并")
			}
			adAt = i
		}
		if !dns && strings.Contains(core, "dport(443)") && strings.Contains(core, "udp") && strings.Contains(core, "block") {
			if udp {
				m := quicRule.FindStringSubmatch(t)
				if m == nil || (m[1] != "!dip(geoip: cn)" && !slices.ContainsFunc(ServiceRoutes, func(r ServiceRoute) bool { return m[1] == "domain("+r.Match+")" })) {
					return fmt.Errorf("存在自定义 QUIC 规则，无法安全替换")
				}
			}
			oldUDP = append(oldUDP, i)
		}
		// Keep existing direct host exceptions, DSCP, loop prevention and
		// hand-authored rules ahead of the new policy.
		standard := strings.HasPrefix(core, "qname(geosite: cn)")
		if !dns {
			standard = strings.HasPrefix(core, "dip(geoip: cn)") || strings.HasPrefix(core, "domain(geosite: cn)") || slices.ContainsFunc(ServiceRoutes, func(r ServiceRoute) bool { return strings.HasPrefix(core, "domain("+r.Match+") -> ") })
		}
		if anchor < 0 && (i == last || standard) {
			anchor = i
		}
	}
	if len(oldUDP) > 0 {
		anchor = min(anchor, oldUDP[0])
	}
	if adAt >= 0 {
		anchor = min(anchor, adAt)
	}
	if lists {
		var next []string
		items := p.Traffic
		prefix := "domain(full:"
		if dns {
			items = p.DNS
			prefix = "qname(full:"
		}
		for _, v := range items {
			if !strings.HasPrefix(v, prefix) {
				continue
			}
			if strings.HasSuffix(v, " -> googledns") {
				if !slices.ContainsFunc(e.scopes["/dns/upstream"], func(i int) bool { return strings.HasPrefix(strings.TrimSpace(e.lines[i]), fb[1]+":") }) {
					return fmt.Errorf("无法确定白名单的默认 DNS 上游")
				}
				v = strings.TrimSuffix(v, "googledns") + fb[1]
			}
			next = append(next, v+listTag)
		}
		listAt := anchor
		if len(oldLists) > 0 {
			listAt = oldLists[0]
		}
		e.swap(oldLists, next, listAt)
	}
	if ad {
		if !active && adAt >= 0 {
			e.replace[adAt] = nil
		}
		if active && adAt < 0 {
			e.add(anchor, ads)
		}
	}
	if udp {
		var next []string
		for _, v := range p.Traffic {
			if quicRule.MatchString(v) {
				next = append(next, v)
			}
		}
		if len(oldUDP) > 0 {
			anchor = oldUDP[0]
		} else if adAt >= 0 {
			for _, i := range rows {
				if i > adAt {
					anchor = i
					break
				}
			}
		}
		e.swap(oldUDP, next, anchor)
	}
	return nil
}

func (e *routeEdit) swap(old []int, next []string, anchor int) {
	if len(old) == len(next) {
		same := true
		for j, i := range old {
			if strings.TrimSpace(e.lines[i]) != next[j] {
				same = false
			}
		}
		if same {
			return
		}
	}
	for _, i := range old {
		e.replace[i] = nil
	}
	e.add(anchor, next...)
}

func patchRoutes(text string, c RouteChange) (string, []string, error) {
	e, err := parseRouting(text)
	if err != nil {
		return "", nil, err
	}
	d := c.Draft
	p, err := CompileRoutes(d)
	if err != nil {
		return "", nil, err
	}
	for _, k := range c.Sections {
		if !slices.Contains([]string{"lists", "dnsAds", "trafficAds", "quic", "groups", "services"}, k) {
			return "", nil, fmt.Errorf("未知修改项")
		}
	}
	if slices.Contains(c.Sections, "groups") {
		aliases := ExtractNodeAliases(text)
		for _, g := range p.Groups {
			name := strings.Fields(g)[0]
			for _, a := range routeTokens(d.Groups[name]) {
				if !slices.Contains(aliases, a) {
					return "", nil, fmt.Errorf("%s 引用了不存在的节点", name)
				}
			}
			if end, ok := e.end["/group/"+name]; ok {
				rows := e.scopes["/group/"+name]
				if len(rows) == 2 && strings.TrimSpace(e.lines[rows[0]]) == strings.TrimSpace(strings.Split(g, "\n")[1]) && strings.TrimSpace(e.lines[rows[1]]) == "policy: min_moving_avg" && end > rows[1] {
					continue
				}
				return "", nil, fmt.Errorf("分组 %s 已存在，拒绝覆盖", name)
			}
			end, ok := e.end["/group"]
			if !ok {
				return "", nil, fmt.Errorf("缺少 group 块")
			}
			for _, line := range strings.Split(g, "\n") {
				e.add(end, "    "+line)
			}
			e.scopes["/group/"+name] = nil
		}
	}
	if slices.Contains(c.Sections, "lists") && len(routeTokens(d.Allow)) > 0 {
		if _, ok := e.scopes["/group/proxy"]; !ok {
			return "", nil, fmt.Errorf("白名单需要 proxy 分组")
		}
	}
	for _, dns := range []bool{true, false} {
		if err := e.layer(dns, c.Sections, p, d); err != nil {
			return "", nil, err
		}
	}
	if slices.Contains(c.Sections, "services") {
		for _, r := range ServiceRoutes {
			a, ok := d.Targets[r.ID]
			if !ok {
				continue
			}
			if _, ok := e.scopes["/group/"+a]; !ok && a != "direct" && a != "must_direct" && a != "block" {
				return "", nil, fmt.Errorf("未找到出口 %s", a)
			}
			prefix := "domain(" + r.Match + ") -> "
			found := -1
			for _, i := range e.scopes[trafficScope] {
				t := strings.TrimSpace(e.lines[i])
				if !strings.HasPrefix(t, "domain(") {
					continue
				}
				if strings.HasPrefix(t, prefix) && routeAlias.MatchString(strings.TrimPrefix(t, prefix)) && found < 0 {
					found = i
					continue
				}
				for _, term := range strings.Split(r.Match, ", ") {
					if strings.Contains(t, term+",") || strings.Contains(t, term+")") {
						return "", nil, fmt.Errorf("%s 命中组合或重复规则，无法单独修改", r.Name)
					}
				}
			}
			if found < 0 {
				return "", nil, fmt.Errorf("未找到 %s 的独立规则，请核对原配置", r.Name)
			}
			line := e.lines[found]
			e.replace[found] = []string{line[:strings.LastIndex(line, " -> ")+4] + a}
		}
	}
	out, diff := e.output()
	if out == text {
		return "", nil, fmt.Errorf("所选内容与现有配置一致，无需发布")
	}
	return out, diff, nil
}
