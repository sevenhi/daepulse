package quality

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// Rechecks are part of the same run and never add another business or
// availability window. Limit the extra traffic to eight distinct networks.
func aiShortlist(scores map[string]NodeScore, nodes []FeedNode) []FeedNode {
	ranked := slices.Clone(nodes)
	slices.SortFunc(ranked, func(x, y FeedNode) int {
		a, b := scores[x.Name], scores[y.Name]
		if (len(a.Business["ai_service"]) > 0) != (len(b.Business["ai_service"]) > 0) {
			if len(a.Business["ai_service"]) > 0 {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(min(b.AIStreak, 3), min(a.AIStreak, 3)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.GroupScores["ai_service"], a.GroupScores["ai_service"]); c != 0 {
			return c
		}
		if c := cmp.Compare(a.P95MS, b.P95MS); c != 0 {
			return c
		}
		return strings.Compare(x.Name, y.Name)
	})
	var out []FeedNode
	used := map[string]bool{}
	for _, f := range ranked {
		n := scores[f.Name]
		if n.Binding == "" || !n.AIReady || !n.Alive || n.AIStreak < 1 || n.ASN == "" || n.ExitHash == "" || used[n.ASN] || n.GroupScores["ai_service"] < 70 || n.P95MS <= 0 || n.P95MS > 4500 {
			continue
		}
		used[n.ASN] = true
		// Anonymous repeat only. No enrolled account is contacted twice.
		f.SourceID = ""
		out = append(out, f)
		if len(out) == 8 {
			break
		}
	}
	return out
}
func repeatStatus(n NodeScore, o NodeObservation) string {
	if o.Name != n.Name || !o.Alive || !o.AIReady || o.P95MS <= 0 || o.P95MS > 4500 {
		return "failed"
	}
	if n.ExitHash == "" || n.ExitHash != o.ExitHash || n.CountryCF == "" || n.CountryCF != o.CountryCF || n.CountryCF != o.CountryIPInfo || n.ASN == "" || n.ASN != o.ASN {
		return "unconfirmed"
	}
	if n.EvidenceTier == EvidenceTierBuiltinReachability {
		// Builtin recheck must pass all five anonymous services again in the
		// same round; StreamDone stays false and is never synthesized.
		if !BuiltinReachabilityAllPassing(n.Checks) || !BuiltinReachabilityAllPassing(o.Checks) {
			return "failed"
		}
		if o.BuiltinReachability == nil || !o.BuiltinReachability.AllReachable || o.BuiltinReachability.StreamDone {
			return "failed"
		}
	}
	return "passed"
}
func (m *Manager) repeatAI(ctx context.Context, core string, pol Policy, scores map[string]NodeScore, nodes []FeedNode) {
	shortlist := aiShortlist(scores, nodes)
	for len(shortlist) > 0 {
		batch := shortlist[:min(3, len(shortlist))]
		shortlist = shortlist[len(batch):]
		probe := RunMihomoBatch
		if pol.CoreType == "sing-box" {
			probe = RunSingBoxBatch
		}
		results, err := probe(ctx, core, pol.BypassDSCP, m.store, pol, batch)
		if ctx.Err() != nil {
			return
		}
		for _, f := range batch {
			n := scores[f.Name]
			n.AIRepeat = "unconfirmed"
			n.BuiltinRepeatChecks = nil
			if err == nil && len(results) == len(batch) {
				for _, o := range results {
					if o.Name == f.Name {
						n.AIRepeat = repeatStatus(n, o)
						n.RepeatP95 = o.P95MS
						if n.AIRepeat == "passed" && n.EvidenceTier == EvidenceTierBuiltinReachability {
							checks := make(map[string]bool, len(o.Checks))
							for k, v := range o.Checks {
								checks[k] = v
							}
							n.BuiltinRepeatChecks = checks
						}
						break
					}
				}
			}
			if n.AIRepeat != "passed" {
				n.AIStreak = 0
				n.AIWindow = ""
				n.BuiltinRepeatChecks = nil
			}
			scores[f.Name] = n
		}
	}
}
