package quality

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
type BusinessWindow struct {
	At      int64  `json:"at"`
	Status  string `json:"status"`
	Target  string `json:"target,omitempty"`
	FirstMS int    `json:"first_ms,omitempty"`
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

func (s *Store) observeBusiness(ctx context.Context, n FeedNode, port int, exit string) BusinessHistory {
	binding := s.Binding(n)
	path := s.monitorSocket(binding)
	if exit == "" || path == "" || port < 1 || port > 65535 {
		return nil
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil
	}
	nonce := hex.EncodeToString(id[:])
	payload, _ := json.Marshal(challenge{nonce, binding, port})
	client := &http.Client{Timeout: 25 * time.Second, CheckRedirect: noRedirect, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://localhost/v1/measure", bytes.NewReader(payload))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16385))
	var a answer
	if err != nil || len(raw) > 16384 || json.Unmarshal(raw, &a) != nil || a.Nonce != nonce || !a.ControlOK || s.HashExitIP(a.ExitIP) != exit {
		return nil
	}
	return summarizeBusiness(a.Checks, time.Now())
}

func summarizeBusiness(checks map[string]checkResult, now time.Time) BusinessHistory {
	out := BusinessHistory{}
	for group, targets := range profiles {
		w := BusinessWindow{At: now.Unix(), Status: "ok"}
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

func mergeBusiness(prev *NodeScore, obs NodeObservation) BusinessHistory {
	out := BusinessHistory{}
	for group := range profiles {
		current := obs.Business[group]
		if len(current) != 1 {
			continue
		}
		w := current[0]
		var history []BusinessWindow
		if prev != nil && prev.ExitHash == obs.ExitHash && obs.ExitHash != "" && prev.CountryCF == obs.CountryCF && prev.ASN == obs.ASN {
			for _, prior := range prev.Business[group] {
				if prior.At > w.At {
					return nil
				}
				if w.At-prior.At <= horizon {
					history = append(history, prior)
				}
			}
		}
		// Repeated samples in one window cannot erase a failure or buy more votes.
		if l := len(history); l > 0 && w.At-history[l-1].At < spacing {
			prior := history[l-1]
			if prior.Status != "ok" && w.Status == "ok" {
				w = prior
			} else if prior.Status == "ok" && w.Status == "ok" {
				w.FirstMS = max(prior.FirstMS, w.FirstMS)
			}
			history[l-1] = w
		} else {
			history = append(history, w)
		}
		out[group] = history
	}
	return out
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
	var times []int
	var last int64
	var failedTarget string
	for _, w := range history {
		if last != 0 && w.At-last < spacing || latest-w.At > horizon || !slices.Contains(profiles[group], w.Target) {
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
		t := time.Unix(w.At, 0).UTC().Add(8 * time.Hour)
		minutes := t.Hour()*60 + t.Minute()
		a.Peak = a.Peak || minutes >= 1170 && minutes < 1410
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
		a.Reason = "缺少北京时间晚高峰样本"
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

func (n *NodeScore) RefreshEvidence(now time.Time) {
	n.Evidence = map[string]Assessment{}
	for group := range profiles {
		n.Evidence[group] = n.Assess(group, now)
	}
	n.BusinessReady = n.Evidence["ai_service"].Ready
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func reliableFailure(kind string) bool {
	return slices.Contains([]string{"TIMEOUT", "TLS", "RESET", "REFUSED"}, strings.ToUpper(kind))
}
