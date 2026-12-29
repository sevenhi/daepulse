package studio

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sevenhi/daepulse/internal/quality"
)

type Household interface {
	HouseholdWindows() map[string]int
	RecentActivity() map[string]int
}

type AIReview struct {
	Historical bool        `json:"historical,omitempty"`
	Total      int         `json:"total"`
	Matched    int         `json:"matched"`
	TCP        int         `json:"tcp"`
	Members    []ReviewRow `json:"members"`
	Candidates []ReviewRow `json:"candidates"`
}
type ReviewRow struct {
	Name        string  `json:"name"`
	Reason      string  `json:"reason"`
	Country     string  `json:"country,omitempty"`
	ASN         string  `json:"asn,omitempty"`
	Score       float64 `json:"score"`
	P95         int     `json:"p95"`
	Streak      int     `json:"streak"`
	Seen        int     `json:"seen,omitempty"`
	Moving      int     `json:"moving,omitempty"`
	CertMode    string  `json:"cert_mode,omitempty"`
	InsecureTLS bool    `json:"insecure_tls,omitempty"`
}

func reviewAI(scores []quality.NodeScore, members []quality.LiveMemberInfo, pol quality.Policy, household Household) AIReview {
	r := AIReview{Matched: len(scores), Members: []ReviewRow{}, Candidates: []ReviewRow{}}
	var seen, moving map[string]int
	if household != nil {
		seen = household.HouseholdWindows()
		moving = household.RecentActivity()
	}
	byName := map[string]quality.NodeScore{}
	for _, n := range scores {
		byName[n.Name] = n
		if n.Identity == "tcp" {
			r.TCP++
		}
	}
	row := func(n quality.NodeScore) ReviewRow {
		return ReviewRow{Name: n.Name, Country: n.CountryCF, ASN: n.ASN, Score: n.GroupScores["ai_service"], P95: n.P95MS, Streak: n.AIStreak, CertMode: n.CertMode, InsecureTLS: n.InsecureTLS}
	}
	current, exits, asns, countries := map[string]bool{}, map[string]bool{}, map[string]int{}, map[string]bool{}
	for _, m := range members {
		n := byName[m.Name]
		current[m.Name] = true
		exits[n.ExitHash] = true
		asns[n.ASN]++
	}
	for _, m := range members {
		n, ok := byName[m.Name]
		a := row(n)
		a.Name = m.Name
		a.Seen = seen[m.Name]
		if m.Revision != "" && m.ID != "" {
			a.Moving = moving[m.Revision+"/"+m.ID]
		}
		switch {
		case slices.Contains(pol.PinnedAINodes, m.Name):
			a.Reason = "固定保留"
		case !ok:
			a.Reason = "待核对身份或重新评测"
		case n.AIRepeat == "failed" || n.AIRepeat == "unconfirmed":
			a.Reason = "复测未确认，保留观察"
		case !n.Alive || !n.AIReady:
			a.Reason = "复测连通性和 AI 入口"
		case n.CountryCF == "" || n.CountryCF != n.CountryIPInfo || n.ASN == "" || n.ExitHash == "":
			a.Reason = "复核出口归属"
		case a.Moving > 0:
			a.Reason = "近期有传输，优先保留"
		default:
			a.Reason = "保留观察"
		}
		if n.ASN != "" && asns[n.ASN] > 1 {
			a.Reason += " · 与组内其他节点同 ASN"
		}
		r.Members = append(r.Members, a)
	}
	if len(members) == 0 {
		return r
	}
	ranked := slices.Clone(scores)
	slices.SortFunc(ranked, func(a, b quality.NodeScore) int {
		if c := cmp.Compare(min(b.AIStreak, 3), min(a.AIStreak, 3)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.GroupScores["ai_service"], a.GroupScores["ai_service"]); c != 0 {
			return c
		}
		if c := cmp.Compare(max(a.P95MS, a.RepeatP95), max(b.P95MS, b.RepeatP95)); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	for _, n := range ranked {
		if n.AIRepeat != "passed" || current[n.Name] || !n.Alive || !n.AIReady || n.AIStreak < 1 || n.GroupScores["ai_service"] < 70 || n.P95MS <= 0 || n.P95MS > 4500 || n.CountryCF == "" || n.CountryCF != n.CountryIPInfo || slices.Contains(pol.ExcludedAICountries, n.CountryCF) || n.ASN == "" || n.ExitHash == "" || exits[n.ExitHash] || asns[n.ASN] > 0 || countries[n.CountryCF] {
			continue
		}
		if !n.Checks["ChatGPT"] || !n.Checks["OpenAI"] || !n.Checks["Gemini"] || !n.Checks["Cloud Code"] {
			continue
		}
		a := row(n)
		a.Reason = "建议跨时段复测"
		a.P95 = max(n.P95MS, n.RepeatP95)
		if a.Streak >= 3 {
			a.Reason = "连续初筛通过，建议验证业务"
		}
		r.Candidates = append(r.Candidates, a)
		countries[n.CountryCF] = true
		exits[n.ExitHash] = true
		asns[n.ASN]++
		if len(r.Candidates) == 2 {
			break
		}
	}
	return r
}

// SetHousehold must be called before Start.
func (s *Service) SetHousehold(h Household) { s.household = h }
