package quality

import (
	"math"
	"sort"
	"strings"
)

const ewmaAlpha = 0.55

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func latencyScore(ms int) float64 {
	if ms <= 0 {
		return 0
	}
	if ms <= 150 {
		return 100
	}
	if ms >= 2000 {
		return 10
	}
	return 100 - float64(ms-150)*90/1850
}

func isExcludedCountry(cc string, excluded map[string]bool) bool {
	return cc != "" && excluded[strings.ToUpper(cc)]
}

// ApplyObservation updates a NodeScore using EWMA smoothing so single blips don't churn rankings.
func ApplyObservation(prev *NodeScore, obs NodeObservation, policy Policy) NodeScore {
	ns := NodeScore{
		Name:          obs.Name,
		Provider:      obs.Provider,
		Proto:         obs.Proto,
		LastCheckedAt: obs.CheckedAt,
		GroupScores:   map[string]float64{},
	}
	hasPrev := prev != nil && prev.LastCheckedAt != ""
	if hasPrev {
		ns.InLiveGroups = append([]string(nil), prev.InLiveGroups...)
		ns.SpeedMbps = prev.SpeedMbps
	}

	aliveVal := 0.0
	if obs.Alive {
		aliveVal = 1.0
		ns.ConsecFails = 0
		ns.CountryCF = obs.CountryCF
		ns.CountryIPInfo = obs.CountryIPInfo
		ns.ASN = obs.ASN
		ns.ExitHash = obs.ExitHash
		ns.AIReady = obs.AIReady
		ns.StreamReady = obs.StreamReady
		ns.ErrorKind = ""
	} else {
		ns.ErrorKind = obs.ErrorKind
		if hasPrev {
			ns.ConsecFails = prev.ConsecFails + 1
			ns.CountryCF = prev.CountryCF
			ns.CountryIPInfo = prev.CountryIPInfo
			ns.ASN = prev.ASN
			ns.ExitHash = prev.ExitHash
		} else {
			ns.ConsecFails = 1
		}
	}
	ns.Alive = obs.Alive

	if hasPrev {
		ns.UptimeEWMA = round1(ewmaAlpha*aliveVal*100 + (1-ewmaAlpha)*prev.UptimeEWMA)
		if obs.Alive {
			if prev.P50MS > 0 {
				ns.P50MS = int(math.Round(ewmaAlpha*float64(obs.LatencyMS) + (1-ewmaAlpha)*float64(prev.P50MS)))
				ns.P95MS = int(math.Round(ewmaAlpha*float64(obs.P95MS) + (1-ewmaAlpha)*float64(prev.P95MS)))
			} else {
				ns.P50MS = obs.LatencyMS
				ns.P95MS = obs.P95MS
			}
		} else {
			ns.P50MS = prev.P50MS
			ns.P95MS = prev.P95MS
		}
	} else {
		ns.UptimeEWMA = aliveVal * 100
		ns.P50MS = obs.LatencyMS
		ns.P95MS = obs.P95MS
	}

	excluded := map[string]bool{}
	for _, cc := range policy.ExcludedAICountries {
		excluded[strings.ToUpper(strings.TrimSpace(cc))] = true
	}

	lat := latencyScore(ns.P50MS)
	up := ns.UptimeEWMA

	proxyScore := 0.55*up + 0.45*lat
	if !obs.Alive {
		proxyScore *= 0.25
	}
	ns.GroupScores["proxy"] = round1(proxyScore)

	streamScore := 0.0
	if ns.StreamReady {
		streamScore = 0.50*up + 0.50*lat
	} else if obs.Alive {
		streamScore = 0.15 * proxyScore
	}
	ns.GroupScores["streaming"] = round1(streamScore)

	aiBlocked := isExcludedCountry(ns.CountryCF, excluded) || isExcludedCountry(ns.CountryIPInfo, excluded)
	aiScore := 0.0
	if obs.Alive && ns.AIReady && !aiBlocked {
		aiScore = 0.55*up + 0.45*lat
		if ns.CountryCF != "" && ns.CountryIPInfo != "" && ns.CountryCF == ns.CountryIPInfo {
			aiScore = math.Min(100, aiScore+5)
		}
	}
	ns.GroupScores["ai_service"] = round1(aiScore)

	dlScore := 0.60*up + 0.40*lat
	if ns.SpeedMbps > 0 {
		speedPart := math.Min(100, ns.SpeedMbps*2)
		dlScore = 0.35*up + 0.20*lat + 0.45*speedPart
	}
	ns.GroupScores["download"] = round1(dlScore)

	var tags []string
	if len(ns.InLiveGroups) > 0 {
		tags = append(tags, "当前在线")
	}
	if !obs.Alive {
		tags = append(tags, "不可达")
	} else {
		if aiBlocked {
			cc := ns.CountryCF
			if isExcludedCountry(ns.CountryIPInfo, excluded) {
				cc = ns.CountryIPInfo
			}
			tags = append(tags, "地区受限("+cc+")")
		} else if ns.AIReady {
			tags = append(tags, "AI 推荐")
		}
		if ns.StreamReady {
			tags = append(tags, "流媒体可用")
		}
		if ns.P50MS > 0 && ns.P50MS <= 350 {
			tags = append(tags, "低延迟")
		}
	}
	ns.Tags = tags
	return ns
}

// ComputeRecommendations compares current live group members against scored candidates using hysteresis.
func ComputeRecommendations(scores []NodeScore, liveGroups map[string][]string, policy Policy) []GroupRecommendation {
	if len(scores) == 0 || len(liveGroups) == 0 {
		return nil
	}
	byName := make(map[string]NodeScore, len(scores))
	for _, s := range scores {
		byName[s.Name] = s
	}
	pinnedAI := map[string]bool{}
	for _, n := range policy.PinnedAINodes {
		pinnedAI[n] = true
	}

	groupSpecs := []struct {
		name      string
		size      int
		asnSpread bool
	}{
		{"ai_service", 5, true},
		{"proxy", 8, false},
		{"streaming", 8, false},
		{"download", 2, false},
	}

	var recs []GroupRecommendation
	for _, spec := range groupSpecs {
		cur := liveGroups[spec.name]
		if len(cur) == 0 {
			continue
		}
		cands := make([]NodeScore, 0, len(scores))
		for _, s := range scores {
			if s.Alive && s.GroupScores[spec.name] > 0 {
				cands = append(cands, s)
			}
		}
		sort.Slice(cands, func(i, j int) bool {
			return cands[i].GroupScores[spec.name] > cands[j].GroupScores[spec.name]
		})

		proposed := make([]string, 0, spec.size)
		used := map[string]bool{}
		usedASN := map[string]bool{}

		if spec.name == "ai_service" {
			for _, name := range cur {
				if pinnedAI[name] && !used[name] {
					proposed = append(proposed, name)
					used[name] = true
				}
			}
		}
		for _, c := range cands {
			if len(proposed) >= spec.size {
				break
			}
			if used[c.Name] {
				continue
			}
			if spec.asnSpread && c.ASN != "" && usedASN[c.ASN] {
				continue
			}
			proposed = append(proposed, c.Name)
			used[c.Name] = true
			if c.ASN != "" {
				usedASN[c.ASN] = true
			}
		}
		if len(proposed) < spec.size {
			for _, c := range cands {
				if len(proposed) >= spec.size {
					break
				}
				if !used[c.Name] {
					proposed = append(proposed, c.Name)
					used[c.Name] = true
				}
			}
		}

		// Hysteresis check: only suggest change when delta or consecutive failure warrants it
		curSet := map[string]bool{}
		worstCur := 100.0
		failingCur := false
		for _, name := range cur {
			curSet[name] = true
			if spec.name == "ai_service" && pinnedAI[name] {
				continue
			}
			if s, ok := byName[name]; ok {
				if s.ConsecFails >= policy.ReplaceAfterFails || !s.Alive {
					failingCur = true
				}
				if s.GroupScores[spec.name] < worstCur {
					worstCur = s.GroupScores[spec.name]
				}
			}
		}
		propSet := map[string]bool{}
		var added, removed []string
		bestNew := 0.0
		for _, name := range proposed {
			propSet[name] = true
			if !curSet[name] {
				added = append(added, name)
				if s, ok := byName[name]; ok && s.GroupScores[spec.name] > bestNew {
					bestNew = s.GroupScores[spec.name]
				}
			}
		}
		for _, name := range cur {
			if !propSet[name] && !(spec.name == "ai_service" && pinnedAI[name]) {
				removed = append(removed, name)
			}
		}
		if len(added) == 0 && len(removed) == 0 {
			continue
		}
		if !failingCur && (bestNew-worstCur) < policy.MinScoreDelta {
			continue
		}
		reason := "候选节点评分显著高于现有池"
		if failingCur {
			reason = "在用池存在连续失败节点，建议替换"
		}
		recs = append(recs, GroupRecommendation{
			Group:    spec.name,
			Current:  cur,
			Proposed: proposed,
			Added:    added,
			Removed:  removed,
			Reason:   reason,
		})
	}
	return recs
}
