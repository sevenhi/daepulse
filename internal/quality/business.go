package quality

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// The operator's local monitor owns test accounts. It must use this ephemeral
// node-specific proxy, measure its own egress, and return no credentials or text.
type challenge struct {
	Nonce   string `json:"nonce"`
	Binding string `json:"binding"`
	Port    int    `json:"proxy_port"`
}
type checkResult struct {
	Outcome    string `json:"outcome"`
	FirstMS    int    `json:"first_ms"`
	TotalMS    int    `json:"total_ms"`
	StreamDone bool   `json:"stream_done"`
}
type answer struct {
	Nonce     string                 `json:"nonce"`
	ExitIP    string                 `json:"exit_ip"`
	ControlOK bool                   `json:"control_ok"`
	Checks    map[string]checkResult `json:"checks"`
}

var profiles = map[string][]string{
	"ai_service": {"ChatGPT", "OpenAI", "Gemini", "Cloud Code", "Claude"},
	"proxy":      {"web", "login"},
	"streaming":  {"manifest", "segment"},
	"download":   {"range", "checksum"},
}

// Only reduced, bounded measurements are persisted. Outcomes supplied by a
// monitor are enumerated below, never echoed into the API as arbitrary text.
// Provenance fields are non-sensitive and allow old history to be excluded
// from readiness after identity, tier, timezone or rule changes.
type BusinessWindow struct {
	At                 int64  `json:"at"`
	Status             string `json:"status"`
	Target             string `json:"target,omitempty"`
	FirstMS            int    `json:"first_ms,omitempty"`
	Schema             int    `json:"schema,omitempty"`
	EvidenceTier       string `json:"evidence_tier,omitempty"`
	ProbeRules         string `json:"probe_rules,omitempty"`
	WindowDefinition   string `json:"window_definition,omitempty"`
	BindingTag         string `json:"binding_tag,omitempty"`
	EvidenceGeneration uint64 `json:"evidence_generation,omitempty"`
}
type BusinessHistory map[string][]BusinessWindow

func (s *Store) monitorSocket(binding string) string {
	if len(binding) != 64 {
		return ""
	}
	path := filepath.Join(s.Dir(), "monitor-"+binding[:16]+".sock")
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0077 != 0 {
		return ""
	}
	return path
}

func (s *Store) observeBusinessSample(ctx context.Context, n FeedNode, port int, exit string) (BusinessHistory, bool) {
	binding := s.Binding(n)
	path := s.monitorSocket(binding)
	if exit == "" || path == "" || port < 1 || port > 65535 {
		return nil, false
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, false
	}
	nonce := hex.EncodeToString(id[:])
	payload, _ := json.Marshal(challenge{nonce, binding, port})
	client := &http.Client{Timeout: 25 * time.Second, CheckRedirect: noRedirect, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://localhost/v1/measure", bytes.NewReader(payload))
	if err != nil {
		return nil, false
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16385))
	var a answer
	if err != nil || len(raw) > 16384 || json.Unmarshal(raw, &a) != nil || a.Nonce != nonce || !a.ControlOK || s.HashExitIP(a.ExitIP) != exit {
		return nil, false
	}
	return summarizeBusiness(a.Checks, time.Now()), true
}

func (s *Store) observeBusiness(ctx context.Context, n FeedNode, port int, exit string) BusinessHistory {
	h, _ := s.observeBusinessSample(ctx, n, port, exit)
	return h
}

func summarizeBusiness(checks map[string]checkResult, now time.Time) BusinessHistory {
	out := BusinessHistory{}
	for group, targets := range profiles {
		w := BusinessWindow{
			At:           now.Unix(),
			Status:       "ok",
			Schema:       BusinessWindowSchema,
			EvidenceTier: EvidenceTierMonitorStreaming,
			ProbeRules:   BusinessProbeRules,
		}
		for _, target := range targets {
			c := checks[target]
			switch c.Outcome {
			case "region", "tls", "timeout", "reset", "interrupted":
				w.Target, w.Status = target, c.Outcome
			case "ok":
				if c.FirstMS <= 0 || c.TotalMS < c.FirstMS || c.TotalMS > 25000 || group == "ai_service" && !c.StreamDone {
					w.Status, w.Target = "incomplete", target
				} else if c.FirstMS > w.FirstMS {
					w.FirstMS = c.FirstMS
					w.Target = target
				}
			default: // account errors, quota, vendor outages and absent targets are inconclusive
				w.Status, w.Target = "unknown", target
			}
			if w.Status != "ok" {
				break
			}
		}
		out[group] = []BusinessWindow{w}
	}
	return out
}

const spacing = 1800
const horizon = 72 * 3600
const maxBusinessClockSkewSeconds = 300

func parseObservationTime(obs NodeObservation) time.Time {
	if t, err := time.Parse(time.RFC3339, obs.CheckedAt); err == nil {
		return t
	}
	var latest int64
	for _, list := range obs.Business {
		for _, w := range list {
			if w.At > latest {
				latest = w.At
			}
		}
	}
	if latest > 0 {
		return time.Unix(latest, 0)
	}
	return time.Now()
}

func coalesceAppend(history []BusinessWindow, w BusinessWindow) []BusinessWindow {
	if l := len(history); l > 0 {
		last := history[l-1]
		if w.At < last.At {
			return nil
		}
		if w.At-last.At < spacing {
			// Repeated samples in one window cannot erase a failure or buy more votes.
			if last.Status != "ok" && w.Status == "ok" {
				w = last
			} else if last.Status == "ok" && w.Status == "ok" {
				w.FirstMS = max(last.FirstMS, w.FirstMS)
			}
			history[l-1] = w
			return history
		}
	}
	return append(history, w)
}

func sameBusinessExit(prev *NodeScore, exitHash, countryCF, asn string) bool {
	if prev == nil || exitHash == "" || countryCF == "" || asn == "" {
		return false
	}
	return prev.ExitHash == exitHash && prev.CountryCF == countryCF && prev.ASN == asn
}

func preservePriorBusiness(prev *NodeScore, group, binding, token string, ctx businessContext, now time.Time, exitHash, countryCF, asn string) []BusinessWindow {
	if prev == nil || binding == "" || token == "" || prev.Binding != binding || prev.HistoryBinding != token {
		return nil
	}
	if !sameBusinessExit(prev, exitHash, countryCF, asn) {
		return nil
	}
	if prev.EvidenceTier != "" && prev.EvidenceTier != ctx.EvidenceTier {
		return nil
	}
	var out []BusinessWindow
	for _, w := range prev.Business[group] {
		if !windowProvenanceOK(w, ctx, binding) {
			continue
		}
		if w.At <= 0 || w.At > now.Unix()+maxBusinessClockSkewSeconds {
			continue
		}
		if now.Unix()-w.At > horizon {
			continue
		}
		out = append(out, w)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At < out[j].At })
	var clean []BusinessWindow
	for _, w := range out {
		clean = coalesceAppend(clean, w)
		if clean == nil {
			return nil
		}
	}
	return clean
}

func mergeBusinessWithContextAt(prev *NodeScore, obs NodeObservation, ctx businessContext, binding, token string, observed bool, now time.Time) BusinessHistory {
	out := BusinessHistory{}
	if !obs.Alive {
		// An explicit node failure invalidates prior successes immediately.
		return out
	}
	if !observed {
		// Monitor absent/unavailable: keep still-valid provable history for
		// diagnosis, but the caller marks current-round evidence missing so
		// readiness/publication stays blocked.
		for group := range profiles {
			if h := preservePriorBusiness(prev, group, binding, token, ctx, now, obs.ExitHash, obs.CountryCF, obs.ASN); len(h) > 0 {
				out[group] = h
			}
		}
		return out
	}
	for group := range profiles {
		current := obs.Business[group]
		if len(current) != 1 {
			continue
		}
		w := current[0]
		if w.At <= 0 || w.At > now.Unix()+maxBusinessClockSkewSeconds || now.Unix()-w.At > maxBusinessClockSkewSeconds {
			continue
		}
		if !windowProvenanceOK(w, ctx, binding) {
			if w.Schema != BusinessWindowSchema || w.ProbeRules != ctx.ProbeRules || w.ProbeRules == "" || w.EvidenceTier != ctx.EvidenceTier {
				continue
			}
			if w.WindowDefinition != "" {
				// A non-empty definition that does not match this policy (including
				// a stale tier generation) is never re-stamped into current history.
				continue
			}
			w.WindowDefinition = ctx.WindowDefinition
			w.BindingTag = bindingTag(binding)
			w.EvidenceGeneration = ctx.EvidenceGeneration
			if !windowProvenanceOK(w, ctx, binding) {
				continue
			}
		}
		var history []BusinessWindow
		if prev != nil && binding != "" && token != "" && prev.Binding == binding && prev.HistoryBinding == token && sameBusinessExit(prev, obs.ExitHash, obs.CountryCF, obs.ASN) {
			priorAnomaly := false
			for _, prior := range prev.Business[group] {
				if !windowProvenanceOK(prior, ctx, binding) {
					continue
				}
				if prior.At <= 0 || prior.At > w.At {
					priorAnomaly = true
					break
				}
				if now.Unix()-prior.At <= horizon {
					history = append(history, prior)
				}
			}
			if priorAnomaly {
				return nil
			}
			sort.SliceStable(history, func(i, j int) bool { return history[i].At < history[j].At })
		}
		history = coalesceAppend(history, w)
		if history == nil {
			return nil
		}
		out[group] = history
	}
	return out
}

func mergeBusiness(prev *NodeScore, obs NodeObservation) BusinessHistory {
	ctx := businessContextForPolicy(Policy{})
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
	return mergeBusinessWithContextAt(prev, obs, ctx, binding, token, observed, parseObservationTime(obs))
}

type Assessment struct {
	Windows  int    `json:"windows"`
	Peak     bool   `json:"peak"`
	P95      int    `json:"p95_ms"`
	Reason   string `json:"reason"`
	Ready    bool   `json:"ready"`
	Failures int    `json:"failures"`
}

func (n NodeScore) Assess(group string, now time.Time) Assessment {
	a := Assessment{Reason: "缺少业务样本"}
	ctx := businessContextForPolicy(Policy{})
	if n.businessContext != nil {
		ctx = *n.businessContext
	}
	if n.Binding == "" || n.HistoryBinding == "" {
		a.Reason = "业务历史内存绑定缺失或已失效"
		return a
	}
	if !n.CurrentBusinessObserved {
		a.Reason = "当前轮缺少监控样本"
		return a
	}
	if ctx.PeakLocation == nil || (!ctx.ValidLocation && !ctx.LegacyLocation) {
		a.Reason = "时区无效或 tzdata 不可用，无法验证峰时窗口"
		return a
	}
	if n.EvidenceTier != "" && n.EvidenceTier != ctx.EvidenceTier {
		a.Reason = "证据层级不一致，历史窗口失效"
		return a
	}
	history := n.Business[group]
	if len(history) == 0 {
		return a
	}
	latest := history[len(history)-1].At
	checked, err := time.Parse(time.RFC3339, n.LastCheckedAt)
	if err != nil || checked.Unix() > latest || now.Unix() < latest || now.Unix()-latest > spacing {
		a.Reason = "业务样本已过期或时间异常"
		return a
	}
	// Evict expired (>72h) windows before contiguity/provenance checks. Any
	// out-of-order timestamp or unprovable window invalidates readiness.
	var filtered []BusinessWindow
	lastAt := int64(0)
	for _, w := range history {
		if w.At <= 0 || w.At > latest || (lastAt != 0 && w.At < lastAt) {
			a.Failures = 0
			a.Reason = "业务窗口时间异常"
			return a
		}
		lastAt = w.At
		if now.Unix()-w.At > horizon {
			continue
		}
		if !windowProvenanceOK(w, ctx, n.Binding) {
			a.Failures = 0
			a.Reason = "业务窗口来源不可验证"
			return a
		}
		if !slices.Contains(profiles[group], w.Target) {
			a.Failures = 0
			a.Reason = "业务窗口无效"
			return a
		}
		filtered = append(filtered, w)
	}
	if len(filtered) == 0 {
		a.Reason = "业务样本已超过 72h 有效期"
		return a
	}
	var times []int
	var last int64
	var failedTarget string
	for _, w := range filtered {
		if last != 0 && w.At-last < spacing {
			a.Failures = 0
			a.Reason = "业务窗口无效"
			return a
		}
		last = w.At
		if w.Status != "ok" || w.FirstMS <= 0 {
			if slices.Contains([]string{"tls", "region", "timeout", "reset", "interrupted"}, w.Status) {
				if w.Target != failedTarget {
					a.Failures = 0
				}
				failedTarget = w.Target
				a.Failures++
			} else {
				a.Failures = 0
			}
			a.Reason = w.Target + " · " + w.Status
			times = nil
			a.Peak = false
			continue
		}
		a.Failures = 0
		times = append(times, w.FirstMS)
		if isPeakTime(time.Unix(w.At, 0), ctx.PeakLocation) {
			a.Peak = true
		}
	}
	a.Windows = len(times)
	if a.Windows == 0 {
		return a
	}
	slices.Sort(times)
	a.P95 = times[(95*len(times)-1)/100]
	switch {
	case a.Windows < 3:
		a.Reason = "连续成功不足 3 个窗口"
	case !a.Peak:
		tz := strings.TrimSpace(ctx.Timezone)
		if tz == "" {
			tz = strings.TrimSpace(ctx.LocationKey)
		}
		if tz == "" {
			tz = "policy"
		}
		a.Reason = fmt.Sprintf("缺少策略时区（%s）晚高峰样本", tz)
	case a.P95 > 4500:
		a.Reason = "首响应 P95 超过 4500 ms"
	case !n.Alive || n.ExitHash == "" || n.CountryCF == "" || n.CountryCF != n.CountryIPInfo || n.ASN == "":
		a.Reason = "出口信息不完整或不一致"
	case group == "ai_service" && (!n.AIReady || n.AIStreak < 3):
		a.Reason = "AI 初筛未连续通过"
	case group == "streaming" && !n.StreamReady:
		a.Reason = "流媒体初筛未通过"
	default:
		a.Ready = true
		a.Reason = "业务验证通过"
	}
	return a
}

func (n *NodeScore) refreshEvidenceWithContext(now time.Time) {
	n.Evidence = map[string]Assessment{}
	for group := range profiles {
		n.Evidence[group] = n.Assess(group, now)
	}
	n.BusinessReady = n.Evidence["ai_service"].Ready
}

func (n *NodeScore) RefreshEvidence(now time.Time) {
	if n.businessContext == nil {
		ctx := businessContextForPolicy(Policy{})
		n.businessContext = &ctx
	}
	n.refreshEvidenceWithContext(now)
}

func (n *NodeScore) RefreshEvidenceWithPolicy(now time.Time, policy Policy) {
	ctx := businessContextForPolicy(policy)
	n.businessContext = &ctx
	n.EvidenceTier = ctx.EvidenceTier
	n.refreshEvidenceWithContext(now)
}

// PreparedEvidencePolicy captures resolved policy metadata (timezone,
// evidence tier, clock-space definition) so a final clock check can evaluate
// an already-captured in-memory score snapshot without re-reading policy or
// tzdata while the publish commit is pending.
type PreparedEvidencePolicy struct {
	ctx businessContext
}

func PrepareEvidencePolicy(policy Policy) PreparedEvidencePolicy {
	return PreparedEvidencePolicy{ctx: businessContextForPolicy(policy)}
}

func (p PreparedEvidencePolicy) RefreshEvidence(n *NodeScore, now time.Time) {
	ctx := p.ctx
	n.businessContext = &ctx
	n.EvidenceTier = ctx.EvidenceTier
	n.refreshEvidenceWithContext(now)
}

// WindowProvenanceOK reports whether a stored window matches the captured
// policy provenance, including the tier-switch evidence generation.
func (p PreparedEvidencePolicy) WindowProvenanceOK(w BusinessWindow, binding string) bool {
	return windowProvenanceOK(w, p.ctx, binding)
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func reliableFailure(kind string) bool {
	return slices.Contains([]string{"TIMEOUT", "TLS", "RESET", "REFUSED"}, strings.ToUpper(kind))
}
