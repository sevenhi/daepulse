package quality

import (
	"sort"
	"strings"
)

// LiveMemberInfo describes a live group member fetched from DAE Native API v1.
type LiveMemberInfo struct {
	Name      string
	Protocol  string
	Healthy   bool
	LatencyMS int
}

var countryPrefixes = []string{
	"香港", "台湾", "美国", "日本", "新加坡", "狮城",
	"韩国", "英国", "德国", "法国", "加拿大", "澳大利亚",
	"印度", "荷兰", "俄罗斯", "中国", "马来西亚", "泰国",
	"印尼", "越南", "土耳其", "西班牙", "阿根廷",
}

var countryCodes = map[string]string{
	"HK": "HK", "香港": "HK", "🇭🇰": "HK",
	"TW": "TW", "台湾": "TW", "🇹🇼": "TW",
	"US": "US", "美国": "US", "🇺🇸": "US",
	"JP": "JP", "日本": "JP", "🇯🇵": "JP",
	"SG": "SG", "新加坡": "SG", "狮城": "SG", "🇸🇬": "SG",
	"KR": "KR", "韩国": "KR", "🇰🇷": "KR",
	"UK": "UK", "GB": "UK", "英国": "UK", "🇬🇧": "UK",
	"DE": "DE", "德国": "DE", "🇩🇪": "DE",
	"FR": "FR", "法国": "FR", "🇫🇷": "FR",
	"CA": "CA", "加拿大": "CA", "🇨🇦": "CA",
	"AU": "AU", "澳大利亚": "AU", "🇦🇺": "AU",
	"IN": "IN", "印度": "IN", "🇮🇳": "IN",
	"NL": "NL", "荷兰": "NL", "🇳🇱": "NL",
	"RU": "RU", "俄罗斯": "RU", "🇷🇺": "RU",
}

func inferHintRegion(name string) string {
	upper := strings.ToUpper(name)
	for kw, cc := range countryCodes {
		if len(kw) > 2 || strings.ContainsAny(kw, "🇭🇹🇺🇯🇸🇰🇬🇩🇫🇨🇦🇮🇳🇷") {
			if strings.Contains(name, kw) {
				return cc
			}
		} else {
			tokens := strings.FieldsFunc(upper, func(r rune) bool {
				return !(r >= 'A' && r <= 'Z')
			})
			for _, t := range tokens {
				if t == kw {
					return cc
				}
			}
		}
	}
	return ""
}

// CanonicalNodeKey normalizes both router short names (e.g. "Edge1_5", "HKBN2")
// and Sub-Store display names (e.g. "🇺🇸 美国 Edge 1", "🇭🇰 香港 HKBN 2") into a stable key.
func CanonicalNodeKey(name string) string {
	s := strings.TrimSpace(name)
	for _, cp := range countryPrefixes {
		s = strings.ReplaceAll(s, cp, " ")
	}
	s = strings.TrimSpace(s)

	// Strip trailing dae deduplication suffix like "_5", "_4", "_7" when preceded by alnum.
	if idx := strings.LastIndexByte(s, '_'); idx > 0 && idx+1 < len(s) {
		suffix := s[idx+1:]
		allDigits := true
		for i := 0; i < len(suffix); i++ {
			if suffix[i] < '0' || suffix[i] > '9' {
				allDigits = false
				break
			}
		}
		// Preserve explicit single-node names like SELF_SG_GCP_01 (underscore before 2-digit zero-padded id with multiple underscores)
		if allDigits && len(suffix) == 1 && !strings.HasPrefix(strings.ToUpper(s), "SELF_") {
			s = s[:idx]
		}
	}

	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func regionPreferenceRank(group, region string) int {
	switch group {
	case "ai_service":
		switch region {
		case "US":
			return 40
		case "SG", "TW", "JP", "KR":
			return 30
		case "HK", "CN", "RU", "MO":
			return -20
		default:
			return 10
		}
	case "proxy", "download":
		switch region {
		case "HK":
			return 40
		case "TW", "SG", "JP":
			return 30
		case "US":
			return 20
		default:
			return 10
		}
	case "streaming":
		switch region {
		case "HK", "SG", "TW", "JP", "US":
			return 30
		default:
			return 10
		}
	default:
		return 10
	}
}

// MatchLiveGroups maps router DAE live members to scored subscription nodes.
// Returns:
// - scoreLiveGroups: score.Name -> []groupName
// - resolvedLiveNames: groupName -> []matchedScoreName (or raw live name if unmatched)
// - daeHealthyByScore: score.Name -> LiveMemberInfo (for nodes healthy in dae)
func MatchLiveGroups(scores []NodeScore, liveGroups map[string][]LiveMemberInfo) (
	scoreLiveGroups map[string][]string,
	resolvedLiveNames map[string][]string,
	daeHealthyByScore map[string]LiveMemberInfo,
) {
	scoreLiveGroups = map[string][]string{}
	resolvedLiveNames = map[string][]string{}
	daeHealthyByScore = map[string]LiveMemberInfo{}
	if len(scores) == 0 || len(liveGroups) == 0 {
		return
	}

	exact := make(map[string]NodeScore, len(scores))
	byKey := map[string][]NodeScore{}
	for _, s := range scores {
		exact[s.Name] = s
		k := CanonicalNodeKey(s.Name)
		if k != "" {
			byKey[k] = append(byKey[k], s)
		}
	}

	appendUnique := func(m map[string][]string, k, v string) {
		for _, ex := range m[k] {
			if ex == v {
				return
			}
		}
		m[k] = append(m[k], v)
	}

	for gName, members := range liveGroups {
		usedInGroup := map[string]bool{}
		for _, mem := range members {
			var matched *NodeScore
			if s, ok := exact[mem.Name]; ok {
				cp := s
				matched = &cp
			} else {
				k := CanonicalNodeKey(mem.Name)
				cands := byKey[k]
				if len(cands) > 0 {
					ranked := make([]NodeScore, len(cands))
					copy(ranked, cands)
					sort.Slice(ranked, func(i, j int) bool {
						ri := regionHintOrCountry(ranked[i])
						rj := regionHintOrCountry(ranked[j])
						si := matchRank(ranked[i], mem, gName, ri, usedInGroup[ranked[i].Name])
						sj := matchRank(ranked[j], mem, gName, rj, usedInGroup[ranked[j].Name])
						if si != sj {
							return si > sj
						}
						return ranked[i].GroupScores[gName] > ranked[j].GroupScores[gName]
					})
					matched = &ranked[0]
				}
			}

			if matched != nil {
				usedInGroup[matched.Name] = true
				appendUnique(scoreLiveGroups, matched.Name, gName)
				resolvedLiveNames[gName] = append(resolvedLiveNames[gName], matched.Name)
				if mem.Healthy {
					daeHealthyByScore[matched.Name] = mem
				}
			} else {
				resolvedLiveNames[gName] = append(resolvedLiveNames[gName], mem.Name)
			}
		}
	}
	return
}

func regionHintOrCountry(s NodeScore) string {
	if s.CountryCF != "" {
		return strings.ToUpper(s.CountryCF)
	}
	if s.CountryIPInfo != "" {
		return strings.ToUpper(s.CountryIPInfo)
	}
	return inferHintRegion(s.Name)
}

func matchRank(s NodeScore, mem LiveMemberInfo, group, region string, alreadyUsed bool) int {
	score := 0
	if !alreadyUsed {
		score += 100
	}
	if mem.Protocol != "" && strings.EqualFold(s.Proto, mem.Protocol) {
		score += 60
	}
	if s.Alive {
		score += 20
	}
	score += regionPreferenceRank(group, region)
	return score
}
