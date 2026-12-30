package quality

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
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
	ctx := businessContextForPolicy(policy)
	binding := obs.Binding
	if binding == "" && prev != nil {
		binding = prev.Binding
	}
	token := obs.HistoryBinding
	if token == "" && prev != nil {
		token = prev.HistoryBinding
	}
	observed := obs.BusinessObserved || len(obs.Business) > 0
	if !obs.Alive {
		observed = false
	}
	certMode := strings.TrimSpace(obs.CertMode)
	certSource := strings.TrimSpace(obs.CertModeSource)
	trojan := strings.EqualFold(strings.TrimSpace(obs.Proto), "trojan") || (prev != nil && strings.EqualFold(strings.TrimSpace(prev.Proto), "trojan"))
	trojanUnverified := trojan && !certModeVerifiable("trojan", certMode, certSource)
	if trojanUnverified {
		certMode = ""
		certSource = ""
		obs.Business = nil
		obs.BusinessObserved = false
		observed = false
	}
	mergePrev := prev
	if trojan {
		// Certificate-bearing Trojan history is inherited only when both the
		// previous in-memory score and the current observation carry verifiable
		// sampling provenance for the same mode. Persisted scores have no
		// provenance (json:"-"), so old windows are never backfilled from the
		// current mode. An unverifiable pin/mismatch round counts no business
		// window and never inherits prior history.
		mergePrev = nil
		if !trojanUnverified && prev != nil && certSource != "" && strings.TrimSpace(prev.CertModeSource) != "" && strings.TrimSpace(prev.CertMode) == certMode {
			mergePrev = prev
		}
	} else if prev != nil && prev.CertMode != "" && certMode != "" && prev.CertMode != certMode {
		cp := *prev
		cp.Business = nil
		mergePrev = &cp
	}
	ns := NodeScore{
		Name:                    obs.Name,
		Provider:                obs.Provider,
		Proto:                   obs.Proto,
		LastCheckedAt:           obs.CheckedAt,
		GroupScores:             map[string]float64{},
		Binding:                 binding,
		HistoryBinding:          token,
		EvidenceTier:            ctx.EvidenceTier,
		CurrentBusinessObserved: observed,
		CertMode:                certMode,
		CertModeSource:          certSource,
		InsecureTLS:             certMode == CertModeInsecure,
		businessContext:         &ctx,
	}
	hasPrev := prev != nil && prev.LastCheckedAt != ""
	ns.Business = mergeBusinessWithContextAt(mergePrev, obs, ctx, binding, token, observed, parseObservationTime(obs))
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
		ns.Checks = obs.Checks
		ns.Details = obs.Details
		ns.BuiltinReachability = cloneBuiltinReport(obs.BuiltinReachability)
		ns.StreamReady = obs.StreamReady
		ns.ErrorKind = ""
	} else {
		ns.ErrorKind = obs.ErrorKind
		if hasPrev {
			ns.CountryCF = prev.CountryCF
			ns.CountryIPInfo = prev.CountryIPInfo
			ns.ASN = prev.ASN
			ns.ExitHash = prev.ExitHash
		}
		if reliableFailure(obs.ErrorKind) {
			ns.ConsecFails = 1
			ns.FailureWindow = obs.CheckedAt
			if hasPrev && prev.ConsecFails > 0 {
				then, e1 := time.Parse(time.RFC3339, prev.FailureWindow)
				now, e2 := time.Parse(time.RFC3339, obs.CheckedAt)
				if e1 == nil && e2 == nil && now.After(then) && now.Sub(then) <= 72*time.Hour {
					ns.ConsecFails = prev.ConsecFails
					if now.Sub(then) >= 30*time.Minute {
						ns.ConsecFails++
					} else {
						ns.FailureWindow = prev.FailureWindow
					}
				}
			}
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
	if obs.Alive && ns.AIReady && !aiBlocked && ns.CountryCF != "" && ns.CountryCF == ns.CountryIPInfo && ns.ExitHash != "" {
		ns.AIStreak, ns.AIWindow = 1, obs.CheckedAt
		if hasPrev && ns.ExitHash != "" && prev.ExitHash == ns.ExitHash && prev.AIStreak > 0 && prev.CountryCF == ns.CountryCF {
			prior, e1 := time.Parse(time.RFC3339, prev.AIWindow)
			now, e2 := time.Parse(time.RFC3339, obs.CheckedAt)
			if e1 == nil && e2 == nil && now.After(prior) && now.Sub(prior) <= 8*24*time.Hour {
				ns.AIStreak = prev.AIStreak
				if now.Sub(prior) >= 30*time.Minute {
					ns.AIStreak++
				} else {
					ns.AIWindow = prev.AIWindow
				}
			}
		}
		aiScore = 0.55*up + 0.45*lat
		if ns.CountryCF != "" && ns.CountryIPInfo != "" && ns.CountryCF == ns.CountryIPInfo {
			aiScore = math.Min(100, aiScore+5)
		}
	}
	if ns.Alive && !ns.AIReady && len(ns.Checks) > 0 {
		ns.AIFailures = 1
		if hasPrev && prev.ExitHash == ns.ExitHash && ns.ExitHash != "" {
			ns.AIFailures += prev.AIFailures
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
			tags = append(tags, "AI 初筛通过")
		}
		if ns.StreamReady {
			tags = append(tags, "流媒体可用")
		}
		if ns.P50MS > 0 && ns.P50MS <= 350 {
			tags = append(tags, "低延迟")
		}
	}
	ns.Tags = tags
	// Recalculate readiness at review time. Persist the comparable score only.
	for group, history := range ns.Business {
		if len(history) == 0 {
			continue
		}
		a := ns.Assess(group, time.Unix(history[len(history)-1].At, 0))
		if a.Ready {
			ns.GroupScores[group] = round1(.7*ns.GroupScores[group] + .3*latencyScore(a.P95))
		}
	}
	return ns
}

// ComputeRecommendations compares one pair per group, never a wholesale pool rebuild.
func ComputeRecommendations(scores []NodeScore, liveGroups map[string][]string, policy Policy) []GroupRecommendation {
	byName := map[string]NodeScore{}
	for _, s := range scores {
		byName[s.Name] = s
	}
	var out []GroupRecommendation
	for _, group := range []string{"ai_service", "proxy", "streaming", "download"} {
		cur := liveGroups[group]
		worst, failed, complete, usedASN, usedExit := replacementContext(group, cur, byName, policy)
		if !complete || worst.Name == "" {
			continue
		}

		var best NodeScore
		for _, s := range scores {
			if !s.Alive || !s.Evidence[group].Ready || usedExit[s.ExitHash] || s.GroupScores[group] <= 0 || slices.Contains(cur, s.Name) {
				continue
			}
			if group == "streaming" && !s.StreamReady {
				continue
			}
			if group == "ai_service" && (!s.AIReady || s.CountryCF == "" || s.CountryCF != s.CountryIPInfo || slices.Contains(policy.ExcludedAICountries, s.CountryCF) || s.ASN == "" || usedASN[s.ASN] > 0) {
				continue
			}
			if group == "ai_service" && !s.BusinessReady {
				continue
			}
			if !failed && s.Evidence[group].P95 > worst.Evidence[group].P95+500 {
				continue
			}
			if s.GroupScores[group] < 70 {
				continue
			}
			if best.Name == "" || s.GroupScores[group] > best.GroupScores[group] || s.GroupScores[group] == best.GroupScores[group] && s.Name < best.Name {
				best = s
			}
		}
		delta := best.GroupScores[group] - worst.GroupScores[group]
		if best.Name == "" || !failed && (delta <= 0 || delta+1e-9 < policy.MinScoreDelta) {
			continue
		}
		proposed := slices.Clone(cur)
		proposed[slices.Index(cur, worst.Name)] = best.Name
		reason := fmt.Sprintf("评分 %.1f → %.1f（%+.1f）", worst.GroupScores[group], best.GroupScores[group], delta)
		if failed {
			reason = fmt.Sprintf("原节点连续失败 %d 次", worst.ConsecFails)
		}
		out = append(out, GroupRecommendation{Group: group, Current: cur, Proposed: proposed, Added: []string{best.Name}, Removed: []string{worst.Name}, Reason: reason})
	}
	return out
}

// RetainedAIASNs counts active ASNs after removing only the scorer's replacement target.
func RetainedAIASNs(cur []string, byName map[string]NodeScore, policy Policy) map[string]int {
	_, _, _, used, _ := replacementContext("ai_service", cur, byName, policy)
	return used
}

func replacementContext(group string, cur []string, byName map[string]NodeScore, policy Policy) (worst NodeScore, failed, complete bool, usedASN map[string]int, usedExit map[string]bool) {
	usedASN = map[string]int{}
	usedExit = map[string]bool{}

	failed = false
	complete = true
	for _, name := range cur {
		s, ok := byName[name]
		if s.ExitHash != "" {
			usedExit[s.ExitHash] = true
		}
		if s.ASN != "" {
			usedASN[s.ASN]++
		}
		if group == "ai_service" && slices.Contains(policy.PinnedAINodes, name) {
			continue
		}
		if !ok {
			complete = false
			break
		}
		failures := s.ConsecFails
		if s.Alive {
			failures = s.Evidence[group].Failures
		}
		failing := failures >= max(2, policy.ReplaceAfterFails)
		if !failing && (!s.Alive || !s.Evidence[group].Ready || s.GroupScores[group] <= 0) {
			continue
		}
		if worst.Name == "" || failing && !failed || failing == failed && s.GroupScores[group] < worst.GroupScores[group] {
			worst = s
			worst.ConsecFails = failures
			failed = failing
		}
	}

	if complete && worst.Name != "" && worst.ASN != "" {
		usedASN[worst.ASN]--
	}
	return
}
