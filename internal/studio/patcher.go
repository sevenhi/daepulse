package studio

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sevenhi/daepulse/internal/quality"
)

var (
	nodeAliasRe  = regexp.MustCompile(`^\s*([a-zA-Z0-9_.-]+)\s*:\s*['"]?`)
	filterNameRe = regexp.MustCompile(`^(\s*)filter:\s*name\(([^)]*)\)(.*)$`)
	quotedNameRe = regexp.MustCompile(`'([^']*)'|"([^"]*)"`)
	nodeURILine  = regexp.MustCompile(`^(\s*[a-zA-Z0-9_.-]+\s*:\s*)(['"]).*(['"].*)$`)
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

	masked := ipv4Re.ReplaceAllStringFunc(out.String(), func(ip string) string {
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
	return out
}
