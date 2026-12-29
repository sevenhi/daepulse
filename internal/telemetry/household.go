package telemetry

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

// Keep only per-member counts. A bidirectional TCP connection can also be
// an error page or a failed session, never proof of a completed generation.
type counters struct{ up, down int64 }
type activity struct {
	Revision string         `json:"revision"`
	Moving   map[string]int `json:"moving"`
}

func (a *Adapter) householdCounts(raw map[string]any, group string, names map[string]string, rev string) (map[string]int, activity) {
	next := map[string]counters{}
	signal := activity{Revision: rev, Moving: map[string]int{}}
	out := map[string]int{}
	rows, _ := raw["tcp"].([]any)
	for _, row := range rows {
		c, ok := row.(map[string]any)
		if !ok || c["outbound"] != "ai_service" || c["state"] != "active" || c["chain_source"] != "evaluation" || c["pname"] != nil {
			continue
		}
		src, _ := c["src"].(string)
		host, _, err := net.SplitHostPort(src)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Unmap().IsPrivate() {
			continue
		}
		chain, _ := c["chain"].([]any)
		if len(chain) != 2 || chain[0] != group {
			continue
		}
		id, _ := chain[1].(string)
		if names[id] == "" || config.ToInt64(c["upload_bytes"], 0) <= 0 || config.ToInt64(c["download_bytes"], 0) <= 0 {
			continue
		}
		domain, _ := c["domain"].(string)
		domain = strings.TrimSuffix(strings.ToLower(domain), ".")
		for _, base := range []string{"chatgpt.com", "openai.com", "claude.ai", "anthropic.com", "gemini.google.com", "generativelanguage.googleapis.com", "daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com"} {
			if domain == base || strings.HasSuffix(domain, "."+base) {
				out[names[id]]++
				// Compare counters only within the same live connection. No addresses,
				// flow identifiers or byte totals leave process memory.
				cid, _ := c["id"].(string)
				instance, _ := raw["instance_id"].(string)
				if rev != "" && cid != "" && instance != "" {
					key := strings.Join([]string{instance, rev, id, cid}, "/")
					current := counters{config.ToInt64(c["upload_bytes"], 0), config.ToInt64(c["download_bytes"], 0)}
					prev, seen := a.previous[key]
					moving := seen && current.up-prev.up >= 128 && current.down-prev.down >= 4096
					if moving || config.ToInt64(c["upload_bytes_per_second"], 0) > 0 && config.ToInt64(c["download_bytes_per_second"], 0) > 0 {
						signal.Moving[id]++
					}
					next[key] = current
				}
				break
			}
		}
	}
	a.previous = next
	return out, signal
}

func (a *Adapter) observeHousehold(ctx context.Context, group string) (map[string]int, activity) {
	details, err := a.dae.GetGroup(ctx, group)
	if err != nil {
		a.previous = nil
		return nil, activity{}
	}
	names := map[string]string{}
	members, _ := details["members"].([]any)
	for _, v := range members {
		m, _ := v.(map[string]any)
		id, _ := m["id"].(string)
		name, _ := m["name"].(string)
		if id != "" && name != "" {
			names[id] = name
		}
	}
	raw, err := a.dae.GetConnections(ctx, 500)
	if err != nil {
		a.previous = nil
		return nil, activity{}
	}
	rev, _ := details["config_revision"].(string)
	return a.householdCounts(raw, group, names, rev)
}

// Count snapshots, not sessions: a long-lived connection may span many polls.
func (a *Adapter) HouseholdWindows() map[string]int {
	windows := map[string]int{}
	if !a.RuntimeConfig().Enabled || a.reportsDir() != "" {
		return windows
	}
	now := time.Now().UnixMilli()
	for _, s := range a.loadBuiltinSnapshots() {
		at := config.ToInt64(s["at"], 0)
		if at > now || now-at > 86400000 {
			continue
		}
		counts, _ := s["ai_lan_two_way"].(map[string]any)
		for name, v := range counts {
			if config.ToInt64(v, 0) > 0 {
				windows[name]++
			}
		}
	}
	return windows
}

// RecentActivity counts independent 30-minute intervals, keyed to a DAE
// generation and member. Legacy alias-only snapshots cannot prove movement.
func (a *Adapter) RecentActivity() map[string]int {
	if !a.RuntimeConfig().Enabled || a.reportsDir() != "" {
		return nil
	}
	return movingWindows(a.loadBuiltinSnapshots(), time.Now())
}
func movingWindows(snapshots []map[string]any, now time.Time) map[string]int {
	last := map[string]int64{}
	result := map[string]int{}
	for _, s := range snapshots {
		at := config.ToInt64(s["at"], 0)
		if at > now.UnixMilli() || at < now.Add(-24*time.Hour).UnixMilli() {
			continue
		}
		record, _ := s["ai_activity"].(map[string]any)
		rev, _ := record["revision"].(string)
		moving, _ := record["moving"].(map[string]any)
		if rev == "" {
			continue
		}
		for id, n := range moving {
			key := rev + "/" + id
			if id != "" && config.ToInt64(n, 0) > 0 && at-last[key] >= 1800000 {
				result[key]++
				last[key] = at
			}
		}
	}
	return result
}
