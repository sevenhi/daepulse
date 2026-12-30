package studio

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/quality"
	"github.com/sevenhi/daepulse/internal/subscriptions"
)

// LabelScores never carries old live tags over to a different subscription.
func (s *Service) LabelScores(ctx context.Context, scores []quality.NodeScore) {
	for i := range scores {
		n := &scores[i]
		n.InLiveGroups = nil
		n.VerifiedAI = false
		n.Evidence = nil
		n.Alias = ""
		n.ObservedAlias = ""
		n.Identity = ""
		n.CertMode = ""
		n.CertModeSource = ""
		n.InsecureTLS = false
		n.Tags = slices.DeleteFunc(slices.Clone(n.Tags), func(tag string) bool {
			return tag == "当前在线" || tag == "AI 推荐" || strings.HasPrefix(tag, "dae在线")
		})
	}
	if s.quality == nil || s.subs == nil || s.cfg.DeployMode != "local" || len(scores) == 0 {
		return
	}
	s.mu.RLock()
	d := s.deployer
	s.mu.RUnlock()
	live, _, err := d.ReadLiveConfig(ctx)
	if err != nil {
		return
	}
	source := s.subs.CachedSnapshot()
	nodes := source.MergedNodes
	pol, runs, stored, _ := s.quality.Store().EvidenceSnapshot()
	if source.Generation != s.subs.Generation() {
		return
	}
	now := s.currentTime()
	observed := map[string]string{}
	for _, v := range mapSnapshotScores(s.quality.Store(), live, nodes, now, 24*time.Hour, false, true, pol, runs, stored) {
		observed[v.Binding] = v.Name
	}
	verified := mapSnapshotScores(s.quality.Store(), live, nodes, now, 24*time.Hour, true, true, pol, runs, stored)
	certState := s.trojanCertState(live)
	s.bindHistoryCert(verified, certState)
	enrichScoresCert(verified, certState)
	current, _, _ := quality.MatchLiveGroups(verified, s.quality.LiveGroupMembers())
	byKey := map[string]quality.NodeScore{}
	for _, v := range verified {
		byKey[v.Binding] = v
	}
	for i := range scores {
		n := &scores[i]
		n.ObservedAlias = observed[n.Binding]
		if bound, ok := byKey[n.Binding]; ok && bound.RunID == n.RunID {
			n.Alias = bound.Name
			n.Identity = bound.Identity
			n.Evidence = bound.Evidence
			n.InLiveGroups = current[n.Alias]
			n.VerifiedAI = bound.BusinessReady && bound.AIReady
			n.CertMode = bound.CertMode
			n.CertModeSource = bound.CertModeSource
			n.InsecureTLS = bound.InsecureTLS
			if len(n.InLiveGroups) > 0 {
				n.Tags = append(n.Tags, "在用成员")
			}
		}
	}
}

func uriKey(uri string) string {
	v, _, _ := strings.Cut(strings.TrimSpace(uri), "#")
	if !strings.Contains(v, "://") {
		return ""
	}
	return sha256Short([]byte(v))
}

// Exact and TCP-equivalent identities must both be unique in the full pool.
func verifiedScores(store *quality.Store, live string, nodes []subscriptions.ParsedNode, now time.Time) []quality.NodeScore {
	return mappedScores(store, live, nodes, now, 24*time.Hour, true)
}
func mappedScores(store *quality.Store, live string, nodes []subscriptions.ParsedNode, now time.Time, maxAge time.Duration, verify bool) []quality.NodeScore {
	return mappedScoresWithRunCheck(store, live, nodes, now, maxAge, verify, true)
}

// mappedScoresWithRunCheck shares identity, credential-binding and freshness
// validation with mappedScores. When requireSucceededRun is false (read-only
// historical monitor diagnostics only), it still requires a live alias match,
// a unique source identity, a matching credential binding and a fresh score,
// but does not require the score to belong to the latest succeeded run. It must
// never be used to admit current candidates or count current windows.
func mappedScoresWithRunCheck(store *quality.Store, live string, nodes []subscriptions.ParsedNode, now time.Time, maxAge time.Duration, verify, requireSucceededRun bool) []quality.NodeScore {
	pol, runs, scores, _ := store.EvidenceSnapshot()
	return mapSnapshotScores(store, live, nodes, now, maxAge, verify, requireSucceededRun, pol, runs, scores)
}
func mapSnapshotScores(store *quality.Store, live string, nodes []subscriptions.ParsedNode, now time.Time, maxAge time.Duration, verify, requireSucceededRun bool, pol quality.Policy, runs []quality.QualityRun, scores map[string]quality.NodeScore) []quality.NodeScore {
	key := displayURIKey
	start, end, ok := findBlockBounds(live, "node")
	if !ok {
		return nil
	}
	aliases := map[string][]string{}
	liveURIs := map[string]string{}
	counts := map[string]int{}
	for _, line := range strings.Split(live[start+1:end], "\n") {
		m := nodeURILine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := strings.TrimSpace(strings.SplitN(line, ":", 2)[0])
		_, rest, _ := strings.Cut(line, m[2])
		uri, _, found := strings.Cut(rest, m[2])
		if !found {
			continue
		}
		liveURIs[name] = uri
		k := key(uri)
		aliases[k] = append(aliases[k], name)
		counts[name]++
	}
	sources := map[string]int{}
	for _, n := range nodes {
		sources[key(n.OriginalURI)]++
	}

	currentRunID := ""
	if requireSucceededRun {
		if len(runs) == 0 || runs[0].Status != "succeeded" {
			return nil
		}
		currentRunID = runs[0].ID
	}

	prepared := quality.PrepareEvidencePolicy(pol)
	var result []quality.NodeScore
	for _, n := range nodes {
		k := key(n.OriginalURI)
		a := aliases[k]
		if k == "" || len(a) != 1 || counts[a[0]] != 1 || sources[k] != 1 {
			continue
		}
		score, ok := scores[n.Name]
		if !ok || score.Binding == "" || (requireSucceededRun && score.RunID != currentRunID) || score.Binding != store.Binding(quality.FeedNode{SourceID: n.SourceID, URI: n.OriginalURI, Proto: n.Proto, Server: n.Server, Port: n.Port, Raw: n.ClashMap}) {
			continue
		}
		at, err := time.Parse(time.RFC3339, score.LastCheckedAt)
		if err != nil || at.After(now) || now.Sub(at) > maxAge {
			continue
		}
		score.Identity = "exact"
		if uriKey(liveURIs[a[0]]) != uriKey(n.OriginalURI) {
			if verify && !sameTestedTCP(liveURIs[a[0]], n) {
				continue
			}
			score.Identity = "tcp"
		}
		score.Name = a[0]
		prepared.RefreshEvidence(&score, now)
		score.BusinessReady = score.BusinessReady && score.AIRepeat == "passed"
		result = append(result, score)
	}
	return result
}

func (s *Service) managedCandidate(live string, scores []quality.NodeScore, output ...*AIReview) (string, []GroupDiff, []quality.GroupRecommendation) {
	if s.quality == nil {
		return live, nil, nil
	}
	pol := s.quality.Store().Policy()
	polTier, _ := quality.ResolveEvidenceTier(pol)
	certState := s.trojanCertState(live)
	setDiffCert := func(d *GroupDiff, alias string, score quality.NodeScore) {
		if mode, ok := certState.certModeFor(alias, score); ok {
			d.CertMode = mode
			d.InsecureTLS = mode == TrojanCertModeInsecure
		}
	}
	byAlias := map[string]quality.NodeScore{}
	for _, score := range scores {
		byAlias[score.Name] = score
	}
	groups := map[string][]string{}
	var diffs []GroupDiff
	runtime := s.quality.LiveGroupMembers()
	s.rememberReadiness(live, runtime, certState, s.currentTime())
	review := reviewAI(scores, runtime["ai_service"], pol, s.household)
	if len(output) > 0 {
		*output[0] = review
	}
	for name, members := range runtime {
		if groupMinCount[name] == 0 {
			continue
		}
		var unknown []string
		for _, m := range members {
			groups[name] = append(groups[name], m.Name)
			if _, ok := byAlias[m.Name]; !ok && !(name == "ai_service" && slices.Contains(pol.PinnedAINodes, m.Name)) {
				unknown = append(unknown, m.Name)
			}
		}
		if len(unknown) > 0 {
			delete(groups, name)
			diffs = append(diffs, GroupDiff{Group: name, Skipped: unknown, Reason: "缺少当前批次的唯一身份或 24 小时内的评分，保留原组"})
		}
	}
	if len(groups) == 0 && len(diffs) == 0 {
		return live, []GroupDiff{{Group: "分组状态", Reason: "无法核对运行时成员，保留原配置"}}, nil
	}
	for name, members := range groups {
		ready := false
		for _, n := range scores {
			if !slices.Contains(members, n.Name) && n.Evidence[name].Ready {
				ready = true
				break
			}
		}
		if !ready {
			diffs = append(diffs, GroupDiff{Group: name, Reason: "保留原组 · 暂无通过连续业务验证和晚高峰检查的候选"})
			delete(groups, name)
		}
	}
	recs := quality.ComputeRecommendations(scores, groups, pol)
	var accepted []quality.GroupRecommendation
	next := live
	for _, r := range recs {
		if pol.PublishMode == "auto_safe" && len(accepted) > 0 {
			diffs = append(diffs, GroupDiff{Group: r.Group, Reason: "自动更新每次只替换一个节点，本组等待下轮重新评测"})
			continue
		}
		if r.Group == "ai_service" && slices.ContainsFunc(review.Members, func(m ReviewRow) bool {
			n := byAlias[m.Name]
			return m.Moving > 0 && slices.Contains(r.Removed, m.Name) && max(n.ConsecFails, n.Evidence[r.Group].Failures) < max(2, pol.ReplaceAfterFails)
		}) {
			diffs = append(diffs, GroupDiff{Group: r.Group, Reason: "近 24 小时有家庭 AI 传输，暂缓替换"})
			continue
		}
		n := byAlias[r.Added[0]]
		detail := fmt.Sprintf("%s · %s · %s", r.Reason, n.CountryCF, n.LastCheckedAt)
		e := n.Evidence[r.Group]
		detail += fmt.Sprintf(" · 业务连续通过 %d 个窗口，含晚高峰 · 首响应 P95 %d ms", e.Windows, e.P95)
		if !e.Ready || r.Group == "ai_service" && !n.BusinessReady {
			d := GroupDiff{Group: r.Group, Skipped: r.Added, Reason: fmt.Sprintf("保留原组 · AI 初筛 %d/3，缺少有效业务验证 · %s", n.AIStreak, detail)}
			setDiffCert(&d, r.Added[0], n)
			diffs = append(diffs, d)
			continue
		}
		if r.Group == "ai_service" && polTier == quality.EvidenceTierBuiltinReachability && !fiveServiceBuiltinReachability(n) {
			d := GroupDiff{Group: r.Group, Skipped: r.Added, Reason: fmt.Sprintf("保留原组 · 5 项匿名可达性未在同轮全部通过并复核（evidence_tier=%s；仅证明匿名可达，不代表登录/模型调用/流式，StreamDone=false），需人工复核 · %s", quality.EvidenceTierBuiltinReachability, detail)}
			setDiffCert(&d, r.Added[0], n)
			diffs = append(diffs, d)
			continue
		}
		if pol.PublishMode == "auto_safe" {
			if blocked, reason := autoSafeBlocked([]quality.GroupRecommendation{r}, certState, byAlias); blocked {
				d := GroupDiff{Group: r.Group, Skipped: r.Added, Reason: reason}
				setDiffCert(&d, r.Added[0], n)
				diffs = append(diffs, d)
				continue
			}
		}
		if r.Group == "ai_service" {
			switch {
			case fiveServiceStreamDone(n):
				detail += fmt.Sprintf(" · %d 个初筛窗口 · 5 项 StreamDone 业务验证通过（evidence_tier=%s）", n.AIStreak, quality.EvidenceTierMonitorStreaming)
			case n.EvidenceTier == quality.EvidenceTierBuiltinReachability && fiveServiceBuiltinReachability(n):
				detail += fmt.Sprintf(" · %d 个初筛窗口 · 5 项匿名可达性验证通过（evidence_tier=%s；仅证明匿名可达，不代表登录、模型调用或流式，StreamDone=false）", n.AIStreak, quality.EvidenceTierBuiltinReachability)
			default:
				tier := n.EvidenceTier
				if tier == "" {
					tier = "unverified"
				}
				detail += fmt.Sprintf(" · %d 个初筛窗口 · 业务验证未通过（evidence_tier=%s；需 5 项 StreamDone 或已确认的 5 项同轮匿名可达性复核）", n.AIStreak, tier)
			}
		}
		patched, ds, err := PatchManagedGroups(next, []quality.GroupRecommendation{r}, pol.PinnedAINodes)
		if err != nil || len(ds) != 1 || len(ds[0].Skipped) > 0 || !slices.Equal(ds[0].Added, r.Added) || !slices.Equal(ds[0].Removed, r.Removed) || !sameMembers(r.Current, ds[0]) {
			d := GroupDiff{Group: r.Group, Skipped: r.Added, Reason: "运行成员与配置不一致，保留原组"}
			setDiffCert(&d, r.Added[0], n)
			diffs = append(diffs, d)
			continue
		}
		ds[0].Reason = detail
		setDiffCert(&ds[0], r.Added[0], n)
		accepted = append(accepted, r)
		next = patched
		diffs = append(diffs, ds[0])
	}
	slices.SortFunc(diffs, func(a, b GroupDiff) int {
		if (len(a.Skipped) > 0) != (len(b.Skipped) > 0) {
			if len(a.Skipped) > 0 {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Group, b.Group)
	})
	return next, diffs, accepted
}

func sameMembers(current []string, d GroupDiff) bool {
	names := append(slices.Clone(d.Kept), d.Pinned...)
	names = append(names, d.Removed...)
	a := slices.Clone(current)
	slices.Sort(a)
	slices.Sort(names)
	return slices.Equal(a, names)
}

func fiveServiceStreamDone(n quality.NodeScore) bool {
	if n.EvidenceTier != quality.EvidenceTierMonitorStreaming {
		return false
	}
	if !n.CurrentBusinessObserved || !n.BusinessReady || !n.AIReady || n.AIStreak < 3 || n.AIRepeat != "passed" {
		return false
	}
	a, ok := n.Evidence["ai_service"]
	return ok && a.Ready && a.Windows >= 3 && a.Peak
}

// fiveServiceBuiltinReachability is the strict builtin_reachability gate. It
// never accepts monitor_streaming flags and requires all five anonymous
// services to pass in the initial round and again in the same-run recheck.
func fiveServiceBuiltinReachability(n quality.NodeScore) bool {
	if n.EvidenceTier != quality.EvidenceTierBuiltinReachability {
		return false
	}
	if !n.CurrentBusinessObserved || !n.BusinessReady || !n.AIReady || n.AIStreak < 3 || n.AIRepeat != "passed" {
		return false
	}
	if n.BuiltinReachability == nil || !n.BuiltinReachability.AllReachable || n.BuiltinReachability.StreamDone {
		return false
	}
	if !quality.BuiltinReachabilityAllPassing(n.Checks) || !quality.BuiltinReachabilityAllPassing(n.BuiltinRepeatChecks) {
		return false
	}
	a, ok := n.Evidence["ai_service"]
	return ok && a.Ready && a.Windows >= 3 && a.Peak
}
