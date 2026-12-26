package studio

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/sevenhi/daepulse/internal/quality"
)

const (
	customRulesStart  = "# >>> daepulse:custom-rules:start"
	customRulesEnd    = "# <<< daepulse:custom-rules:end"
	customGroupsStart = "# >>> daepulse:custom-groups:start"
	customGroupsEnd   = "# <<< daepulse:custom-groups:end"
)

var (
	nodeAliasRe  = regexp.MustCompile(`^\s*([a-zA-Z0-9_.-]+)\s*:\s*['"]?`)
	filterNameRe = regexp.MustCompile(`^(\s*)filter:\s*name\(([^)]*)\)(.*)$`)
	quotedNameRe = regexp.MustCompile(`'([^']*)'|"([^"]*)"`)
	nodeURILine  = regexp.MustCompile(`^(\s*[a-zA-Z0-9_.-]+\s*:\s*)(['"]).*(['"].*)$`)
	apiSecretRe  = regexp.MustCompile(`^(\s*secret\s*:\s*).*$`)
)

// groupMinCount defines minimum member counts required per managed group.
var groupMinCount = map[string]int{
	"proxy":      4,
	"ai_service": 3,
	"streaming":  4,
	"download":   2,
}

func findBlockBounds(text, blockName string) (start, end int, ok bool) {
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(blockName) + `\s*\{`)
	loc := re.FindStringIndex(text)
	if loc == nil {
		return 0, 0, false
	}
	braceStart := strings.IndexByte(text[loc[0]:], '{')
	if braceStart < 0 {
		return 0, 0, false
	}
	open := loc[0] + braceStart
	depth := 0
	for i := open; i < len(text); i++ {
		switch text[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return open, i, true
			}
		}
	}
	return 0, 0, false
}

func findNestedBlockBounds(body, name string) (start, end int, ok bool) {
	re := regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(name) + `\s*\{`)
	loc := re.FindStringIndex(body)
	if loc == nil {
		return 0, 0, false
	}
	braceStart := strings.IndexByte(body[loc[0]:], '{')
	if braceStart < 0 {
		return 0, 0, false
	}
	open := loc[0] + braceStart
	depth := 0
	for i := open; i < len(body); i++ {
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return open, i, true
			}
		}
	}
	return 0, 0, false
}

// ExtractNodeAliases returns alias names declared inside node { ... } without exposing URIs or credentials.
func ExtractNodeAliases(cfgText string) []string {
	open, closeIdx, ok := findBlockBounds(cfgText, "node")
	if !ok {
		return nil
	}
	inner := cfgText[open+1 : closeIdx]
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(inner, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if m := nodeAliasRe.FindStringSubmatch(line); m != nil {
			alias := m[1]
			if !seen[alias] {
				seen[alias] = true
				out = append(out, alias)
			}
		}
	}
	return out
}

func parseFilterNames(argStr string) []string {
	var out []string
	matches := quotedNameRe.FindAllStringSubmatch(argStr, -1)
	if len(matches) > 0 {
		for _, m := range matches {
			if m[1] != "" {
				out = append(out, m[1])
			} else if m[2] != "" {
				out = append(out, m[2])
			}
		}
		return out
	}
	for _, part := range strings.Split(argStr, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func resolveAlias(candidate string, exactSet map[string]bool, byKey map[string][]string) string {
	c := strings.TrimSpace(candidate)
	if c == "" {
		return ""
	}
	if exactSet[c] {
		return c
	}
	k := quality.CanonicalNodeKey(c)
	if list := byKey[k]; len(list) == 1 {
		return list[0]
	} else if len(list) > 1 {
		return list[0]
	}
	return ""
}

// PatchManagedGroups surgically updates only the non-pinned filter: name(...) line
// inside managed groups in group { ... }. It never modifies global/api/node/dns/routing
// or pinned [add_latency: ...] lines.
func PatchManagedGroups(liveConfig string, recs []quality.GroupRecommendation, pinnedAINodes []string) (string, []GroupDiff, error) {
	open, closeIdx, ok := findBlockBounds(liveConfig, "group")
	if !ok {
		return "", nil, fmt.Errorf("未找到顶层 group {} 区块")
	}

	aliases := ExtractNodeAliases(liveConfig)
	exactSet := make(map[string]bool, len(aliases))
	byKey := map[string][]string{}
	for _, a := range aliases {
		exactSet[a] = true
		k := quality.CanonicalNodeKey(a)
		if k != "" {
			byKey[k] = append(byKey[k], a)
		}
	}

	pinnedSet := map[string]bool{}
	for _, p := range pinnedAINodes {
		if p = strings.TrimSpace(p); p != "" {
			pinnedSet[p] = true
		}
	}

	groupBody := liveConfig[open+1 : closeIdx]
	diffs := make([]GroupDiff, 0, len(recs))

	for _, rec := range recs {
		gName := strings.TrimSpace(rec.Group)
		if gName == "" {
			continue
		}
		gOpen, gClose, found := findNestedBlockBounds(groupBody, gName)
		if !found {
			continue
		}
		inner := groupBody[gOpen+1 : gClose]
		lines := strings.Split(inner, "\n")

		// Collect pinned filter names & existing non-pinned filter names
		pinnedInBlock := map[string]bool{}
		var currentPool []string
		filterLineIdx := -1
		filterIndent := "        "
		filterSuffix := ""

		for i, line := range lines {
			m := filterNameRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			names := parseFilterNames(m[2])
			suffix := strings.TrimSpace(m[3])
			if strings.Contains(suffix, "add_latency") {
				for _, nm := range names {
					pinnedInBlock[nm] = true
				}
				continue
			}
			if filterLineIdx < 0 {
				filterLineIdx = i
				filterIndent = m[1]
				filterSuffix = m[3]
				currentPool = names
			}
		}

		// Map proposed nodes to real aliases in live config
		var mapped []string
		var skipped []string
		seen := map[string]bool{}
		for _, cand := range rec.Proposed {
			alias := resolveAlias(cand, exactSet, byKey)
			if alias == "" {
				skipped = append(skipped, cand)
				continue
			}
			if pinnedInBlock[alias] || (gName == "ai_service" && pinnedSet[alias]) {
				continue
			}
			if !seen[alias] {
				seen[alias] = true
				mapped = append(mapped, alias)
			}
		}

		// Compute effective pool count (pinned + non-pinned)
		effectiveCount := len(mapped) + len(pinnedInBlock)
		minReq := groupMinCount[gName]
		if minReq > 0 && effectiveCount < minReq {
			diffs = append(diffs, GroupDiff{
				Group:   gName,
				Kept:    currentPool,
				Pinned:  mapKeys(pinnedInBlock),
				Skipped: skipped,
				Reason:  fmt.Sprintf("映射后有效节点数 (%d) 低于下限 (%d)，保持原分组", effectiveCount, minReq),
			})
			continue
		}

		// Compute diff relative to current non-pinned pool
		curSet := toSet(currentPool)
		newSet := toSet(mapped)
		var kept, added, removed []string
		for _, n := range mapped {
			if curSet[n] {
				kept = append(kept, n)
			} else {
				added = append(added, n)
			}
		}
		for _, n := range currentPool {
			if !newSet[n] {
				removed = append(removed, n)
			}
		}

		diff := GroupDiff{
			Group:   gName,
			Kept:    kept,
			Added:   added,
			Removed: removed,
			Pinned:  mapKeys(pinnedInBlock),
			Skipped: skipped,
			Reason:  rec.Reason,
		}
		if len(added) == 0 && len(removed) == 0 {
			diffs = append(diffs, diff)
			continue
		}

		// Replace only the non-pinned filter line; insert before policy if none existed
		if filterLineIdx >= 0 && len(mapped) > 0 {
			newLine := fmt.Sprintf("%sfilter: name(%s)%s", filterIndent, quoteList(mapped), filterSuffix)
			lines[filterLineIdx] = newLine
			newInner := strings.Join(lines, "\n")
			groupBody = groupBody[:gOpen+1] + newInner + groupBody[gClose:]
		}
		diffs = append(diffs, diff)
	}

	return liveConfig[:open+1] + groupBody + liveConfig[closeIdx:], diffs, nil
}

// RedactConfigForPreview masks all node {} URIs and non-public-DNS IPv4 literals so
// config previews and lint results never leak credentials or server addresses.
func RedactConfigForPreview(cfgText string) string {
	var out strings.Builder
	open, closeIdx, hasNode := findBlockBounds(cfgText, "node")
	if hasNode {
		nodeInner := cfgText[open+1 : closeIdx]
		redactedNode := make([]string, 0)
		for _, line := range strings.Split(nodeInner, "\n") {
			if m := nodeURILine.FindStringSubmatch(line); m != nil {
				redactedNode = append(redactedNode, m[1]+"'<redacted>'")
			} else if strings.Contains(line, "://") {
				if idx := strings.IndexByte(line, ':'); idx > 0 {
					redactedNode = append(redactedNode, line[:idx+1]+" '<redacted>'")
				}
			} else {
				redactedNode = append(redactedNode, line)
			}
		}
		out.WriteString(cfgText[:open+1])
		out.WriteString(strings.Join(redactedNode, "\n"))
		out.WriteString(cfgText[closeIdx:])
	} else {
		out.WriteString(cfgText)
	}

	res := out.String()
	if aOpen, aClose, hasAPI := findBlockBounds(res, "api"); hasAPI {
		apiInner := res[aOpen+1 : aClose]
		lines := strings.Split(apiInner, "\n")
		for i, line := range lines {
			if m := apiSecretRe.FindStringSubmatch(line); m != nil {
				lines[i] = m[1] + "'<redacted>'"
			}
		}
		res = res[:aOpen+1] + strings.Join(lines, "\n") + res[aClose:]
	}

	masked := ipv4Re.ReplaceAllStringFunc(res, func(ip string) string {
		switch ip {
		case "1.1.1.1", "8.8.8.8", "223.5.5.5", "127.0.0.1":
			return ip
		default:
			return "<redacted-ip>"
		}
	})
	return masked
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func mapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// SelectNodesForCustomGroup picks live-compatible node aliases for a user-defined group.
func SelectNodesForCustomGroup(g CustomGroup, scores []quality.NodeScore, exactSet map[string]bool, byKey map[string][]string) (selected []string, pinned []string, skipped []string) {
	seen := map[string]bool{}
	if g.Mode == "manual" {
		for _, n := range g.ManualNodes {
			alias := resolveAlias(n, exactSet, byKey)
			if alias == "" {
				skipped = append(skipped, n)
				continue
			}
			if !seen[alias] {
				seen[alias] = true
				selected = append(selected, alias)
			}
		}
		return selected, nil, skipped
	}

	// auto mode
	include := map[string]bool{}
	for _, cc := range g.IncludeCountries {
		if c := strings.ToUpper(strings.TrimSpace(cc)); c != "" {
			include[c] = true
		}
	}
	exclude := map[string]bool{}
	for _, cc := range g.ExcludeCountries {
		if c := strings.ToUpper(strings.TrimSpace(cc)); c != "" {
			exclude[c] = true
		}
	}

	pinnedSet := map[string]bool{}
	for _, p := range g.PinnedNodes {
		alias := resolveAlias(p, exactSet, byKey)
		if alias == "" {
			skipped = append(skipped, p)
			continue
		}
		if !pinnedSet[alias] {
			pinnedSet[alias] = true
			pinned = append(pinned, alias)
		}
	}

	maxNodes := g.MaxNodes
	if maxNodes <= 0 {
		maxNodes = 5
	}
	cands := make([]quality.NodeScore, 0, len(scores))
	for _, s := range scores {
		if !s.Alive {
			continue
		}
		ccCF := strings.ToUpper(strings.TrimSpace(s.CountryCF))
		ccIP := strings.ToUpper(strings.TrimSpace(s.CountryIPInfo))
		if len(include) > 0 && !include[ccCF] && !include[ccIP] {
			continue
		}
		if exclude[ccCF] || exclude[ccIP] {
			continue
		}
		if g.RequireAI && !s.AIReady {
			continue
		}
		if g.RequireStream && !s.StreamReady {
			continue
		}
		cands = append(cands, s)
	}
	sort.Slice(cands, func(i, j int) bool {
		si := cands[i].GroupScores["proxy"]
		sj := cands[j].GroupScores["proxy"]
		if si != sj {
			return si > sj
		}
		return cands[i].P50MS < cands[j].P50MS
	})

	for _, c := range cands {
		if len(selected)+len(pinned) >= maxNodes {
			break
		}
		alias := resolveAlias(c.Name, exactSet, byKey)
		if alias == "" || pinnedSet[alias] || seen[alias] {
			continue
		}
		seen[alias] = true
		selected = append(selected, alias)
	}
	return selected, pinned, skipped
}

func replaceOrRemoveMarkerBlock(inner, startMarker, endMarker, newBlock string) (string, bool) {
	sIdx := strings.Index(inner, startMarker)
	eIdx := strings.Index(inner, endMarker)
	if sIdx >= 0 && eIdx > sIdx {
		lineStart := strings.LastIndexByte(inner[:sIdx], '\n') + 1
		lineEnd := eIdx + len(endMarker)
		if lineEnd < len(inner) && inner[lineEnd] == '\n' {
			lineEnd++
		}
		if newBlock == "" {
			return inner[:lineStart] + inner[lineEnd:], true
		}
		return inner[:lineStart] + newBlock + inner[lineEnd:], true
	}
	return inner, false
}

// PatchCustomGroups injects or updates user-defined groups strictly inside the managed marker
// block in group { ... }, preserving all built-in and hand-written groups untouched.
func PatchCustomGroups(cfgText string, groups []CustomGroup, scores []quality.NodeScore) (string, []GroupDiff, bool, error) {
	open, closeIdx, ok := findBlockBounds(cfgText, "group")
	if !ok {
		return cfgText, nil, false, nil
	}
	aliases := ExtractNodeAliases(cfgText)
	exactSet := make(map[string]bool, len(aliases))
	byKey := map[string][]string{}
	for _, a := range aliases {
		exactSet[a] = true
		if k := quality.CanonicalNodeKey(a); k != "" {
			byKey[k] = append(byKey[k], a)
		}
	}

	var diffs []GroupDiff
	var blocks []string
	for _, g := range groups {
		ng, err := ValidateCustomGroup(g)
		if err != nil {
			continue
		}
		selected, pinned, skipped := SelectNodesForCustomGroup(ng, scores, exactSet, byKey)
		effective := len(selected) + len(pinned)
		if effective < ng.MinNodes || effective == 0 {
			diffs = append(diffs, GroupDiff{
				Group:   ng.Name,
				Pinned:  pinned,
				Skipped: skipped,
				Reason:  fmt.Sprintf("自定义分组匹配节点 (%d) 不足下限 (%d)，暂未写入", effective, ng.MinNodes),
			})
			continue
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("    %s {\n", ng.Name))
		for _, p := range pinned {
			sb.WriteString(fmt.Sprintf("        filter: name('%s') [add_latency: -1000ms]\n", p))
		}
		allPool := append([]string(nil), pinned...)
		allPool = append(allPool, selected...)
		sb.WriteString(fmt.Sprintf("        filter: name(%s)\n", quoteList(allPool)))
		sb.WriteString(fmt.Sprintf("        policy: %s\n", ng.Policy))
		sb.WriteString("    }\n")
		blocks = append(blocks, sb.String())

		reason := "自定义分组（自动优选）"
		if ng.Mode == "manual" {
			reason = "自定义分组（手动指定）"
		}
		diffs = append(diffs, GroupDiff{
			Group:   ng.Name,
			Added:   selected,
			Pinned:  pinned,
			Skipped: skipped,
			Reason:  reason,
		})
	}

	var newSection string
	if len(blocks) > 0 {
		newSection = fmt.Sprintf("    %s\n%s    %s\n", customGroupsStart, strings.Join(blocks, ""), customGroupsEnd)
	}

	inner := cfgText[open+1 : closeIdx]
	updatedInner, replaced := replaceOrRemoveMarkerBlock(inner, customGroupsStart, customGroupsEnd, newSection)
	if !replaced {
		if newSection == "" {
			return cfgText, diffs, false, nil
		}
		if !strings.HasSuffix(updatedInner, "\n") {
			updatedInner += "\n"
		}
		updatedInner += newSection
	}
	patched := cfgText[:open+1] + updatedInner + cfgText[closeIdx:]
	return patched, diffs, patched != cfgText, nil
}

// PatchCustomRules injects or updates user-defined routing rules strictly inside the managed
// marker block in routing { ... }, right after anti-loop/LAN direct rules and before defaults.
func PatchCustomRules(cfgText string, rules []CustomRule) (string, int, bool, error) {
	open, closeIdx, ok := findBlockBounds(cfgText, "routing")
	if !ok {
		return cfgText, 0, false, nil
	}

	var lines []string
	enabledCount := 0
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		rendered, err := ValidateAndRenderRule(r)
		if err != nil {
			continue
		}
		enabledCount++
		if c := strings.TrimSpace(r.Comment); c != "" {
			lines = append(lines, fmt.Sprintf("    # %s", c))
		}
		lines = append(lines, "    "+rendered)
	}

	var newSection string
	if len(lines) > 0 {
		newSection = fmt.Sprintf("    %s\n%s\n    %s\n", customRulesStart, strings.Join(lines, "\n"), customRulesEnd)
	}

	inner := cfgText[open+1 : closeIdx]
	updatedInner, replaced := replaceOrRemoveMarkerBlock(inner, customRulesStart, customRulesEnd, newSection)
	if !replaced {
		if newSection == "" {
			return cfgText, 0, false, nil
		}
		// Pick a safe insertion anchor after anti-loop & private LAN direct rules
		anchors := []string{
			"domain(geosite: category-ads-all) -> block",
			"domain(geosite: private)",
			"dip(geoip: private)",
			"dscp(4)",
		}
		insertAt := -1
		for _, anchor := range anchors {
			if idx := strings.Index(inner, anchor); idx >= 0 {
				if nl := strings.IndexByte(inner[idx:], '\n'); nl >= 0 {
					insertAt = idx + nl + 1
				} else {
					insertAt = len(inner)
				}
				break
			}
		}
		if insertAt < 0 {
			updatedInner = "\n" + newSection + inner
		} else {
			updatedInner = inner[:insertAt] + newSection + inner[insertAt:]
		}
	}

	patched := cfgText[:open+1] + updatedInner + cfgText[closeIdx:]
	return patched, enabledCount, patched != cfgText, nil
}
