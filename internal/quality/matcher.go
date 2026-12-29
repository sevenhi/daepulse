package quality

// LiveMemberInfo describes a live group member fetched from DAE Native API v1.
type LiveMemberInfo struct {
	ID, Revision string
	Name         string
	Protocol     string
	Healthy      bool
	LatencyMS    int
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
	for _, s := range scores {
		exact[s.Name] = s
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

		for _, mem := range members {
			var matched *NodeScore
			if s, ok := exact[mem.Name]; ok {
				cp := s
				matched = &cp
			}
			if matched != nil {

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
