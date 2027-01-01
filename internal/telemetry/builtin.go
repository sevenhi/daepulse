package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

const (
	defaultIntervalMinutes = 10
	minIntervalMinutes     = 5
	maxIntervalMinutes     = 120
	maxBuiltinSnapshots    = 1100
)

// RuntimeConfig persists built-in telemetry toggle and schedule interval in <dataDir>/telemetry/config.json.
type RuntimeConfig struct {
	Enabled         bool `json:"enabled"`
	IntervalMinutes int  `json:"interval_minutes"`
}

type builtinTarget struct {
	service  string
	host     string
	url      string
	method   string
	expected int
}

var builtinTargets = []builtinTarget{
	{service: "control", host: "www.baidu.com/", url: "https://www.baidu.com/", method: http.MethodHead, expected: 200},
	{service: "gstatic", host: "www.gstatic.com/generate_204", url: "https://www.gstatic.com/generate_204", method: http.MethodGet, expected: 204},
	{service: "google", host: "www.google.com/generate_204", url: "https://www.google.com/generate_204", method: http.MethodGet, expected: 204},
	{service: "gemini", host: "gemini.google.com/", url: "https://gemini.google.com/", method: http.MethodHead, expected: 200},
	{service: "chatgpt", host: "chatgpt.com/", url: "https://chatgpt.com/", method: http.MethodHead, expected: 200},
	{service: "openai_api", host: "api.openai.com/v1/models", url: "https://api.openai.com/v1/models", method: http.MethodGet, expected: 401},
	{service: "openai_auth", host: "auth.openai.com/", url: "https://auth.openai.com/", method: http.MethodHead, expected: 200},
	{service: "agy", host: "daily-cloudcode-pa.googleapis.com/", url: "https://daily-cloudcode-pa.googleapis.com/", method: http.MethodHead, expected: 404},
}

func clampInterval(m int) int {
	if m < minIntervalMinutes {
		return defaultIntervalMinutes
	}
	if m > maxIntervalMinutes {
		return maxIntervalMinutes
	}
	return m
}

func (a *Adapter) builtinDir() string {
	if a.dataDir == "" {
		return ""
	}
	return filepath.Join(a.dataDir, "telemetry")
}

func (a *Adapter) runtimeConfigPath() string {
	if d := a.builtinDir(); d != "" {
		return filepath.Join(d, "config.json")
	}
	return ""
}

func (a *Adapter) snapshotsPath() string {
	if d := a.builtinDir(); d != "" {
		return filepath.Join(d, "snapshots.jsonl")
	}
	return ""
}

func (a *Adapter) loadRuntimeConfig() RuntimeConfig {
	rc := RuntimeConfig{
		Enabled:         a.cfg.Enabled && a.reportsDir() == "",
		IntervalMinutes: defaultIntervalMinutes,
	}
	p := a.runtimeConfigPath()
	if p == "" {
		return rc
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return rc
	}
	var saved RuntimeConfig
	if json.Unmarshal(raw, &saved) != nil {
		return rc
	}
	saved.IntervalMinutes = clampInterval(saved.IntervalMinutes)
	return saved
}

func (a *Adapter) saveRuntimeConfig(rc RuntimeConfig) error {
	p := a.runtimeConfigPath()
	if p == "" {
		return nil
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rc, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "config-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, p)
}

func (a *Adapter) RuntimeConfig() RuntimeConfig {
	a.rcMu.RLock()
	defer a.rcMu.RUnlock()
	return a.rc
}

func (a *Adapter) SetRuntimeConfig(ctx context.Context, enabled bool, intervalMinutes int) (RuntimeConfig, error) {
	a.rcMu.Lock()
	prev := a.rc
	next := prev
	next.Enabled = enabled
	if intervalMinutes > 0 {
		next.IntervalMinutes = clampInterval(intervalMinutes)
	}
	if err := a.saveRuntimeConfig(next); err != nil {
		a.rcMu.Unlock()
		return prev, err
	}
	a.rc = next
	a.rcMu.Unlock()

	select {
	case a.resetCh <- struct{}{}:
	default:
	}

	if next.Enabled && !prev.Enabled && a.reportsDir() == "" {
		snaps := a.loadBuiltinSnapshots()
		needImmediate := len(snaps) == 0
		if !needImmediate {
			lastAt := config.ToInt64(snaps[len(snaps)-1]["at"], 0)
			if time.Since(time.UnixMilli(lastAt)) > 60*time.Second {
				needImmediate = true
			}
		}
		if needImmediate {
			a.rcMu.RLock()
			stopped := a.stopped
			if !stopped {
				a.wg.Add(1)
			}
			a.rcMu.RUnlock()
			if !stopped {
				go func() {
					defer a.wg.Done()
					cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					_ = a.RunBuiltinCheck(cctx)
				}()
			}
		}
	}
	return next, nil
}

func (a *Adapter) Start() {
	if a.reportsDir() != "" {
		return
	}
	a.rcMu.Lock()
	if a.stopped {
		a.rcMu.Unlock()
		return
	}
	a.wg.Add(1)
	a.rcMu.Unlock()
	go func() {
		defer a.wg.Done()
		for {
			rc := a.RuntimeConfig()
			wait := time.Duration(clampInterval(rc.IntervalMinutes)) * time.Minute
			timer := time.NewTimer(wait)
			select {
			case <-a.stopCh:
				timer.Stop()
				return
			case <-a.resetCh:
				timer.Stop()
				continue
			case <-timer.C:
				if a.RuntimeConfig().Enabled && a.reportsDir() == "" {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					_ = a.RunBuiltinCheck(ctx)
					cancel()
				}
			}
		}
	}()
}

func (a *Adapter) Stop() {
	a.rcMu.Lock()
	if !a.stopped {
		a.stopped = true
		close(a.stopCh)
	}
	a.rcMu.Unlock()
	a.wg.Wait()
}

func (a *Adapter) RunBuiltinCheck(ctx context.Context) error {
	a.refreshMu.Lock()
	if a.refreshing {
		a.refreshMu.Unlock()
		return nil
	}
	a.refreshing = true
	a.refreshMu.Unlock()
	defer func() {
		a.refreshMu.Lock()
		a.refreshing = false
		a.refreshMu.Unlock()
	}()

	now := time.Now().In(cstLoc)
	atMs := now.UnixMilli()

	// 1. Concurrent HTTPS anonymous probes
	sites := make([]map[string]any, len(builtinTargets))
	var wg sync.WaitGroup
	httpCli := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for i, tg := range builtinTargets {
		wg.Add(1)
		go func(idx int, t builtinTarget) {
			defer wg.Done()
			t0 := time.Now()
			rctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(rctx, t.method, t.url, nil)
			if err != nil {
				sites[idx] = map[string]any{"host": t.host, "code": 0, "ms": 0, "expected": t.expected}
				return
			}
			req.Header.Set("User-Agent", "DaePulse-Telemetry/1.0")
			resp, err := httpCli.Do(req)
			ms := time.Since(t0).Milliseconds()
			if err != nil {
				sites[idx] = map[string]any{"host": t.host, "code": 0, "ms": ms, "expected": t.expected}
				return
			}
			_ = resp.Body.Close()
			sites[idx] = map[string]any{"host": t.host, "code": resp.StatusCode, "ms": ms, "expected": t.expected}
		}(i, tg)
	}

	// 2. Quick DNS checks
	dnsUDP, dnsTCP, dnsPTR := false, false, false
	wg.Add(1)
	go func() {
		defer wg.Done()
		dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		udpRes := &net.Resolver{PreferGo: false}
		if addrs, err := udpRes.LookupHost(dctx, "www.baidu.com"); err == nil && len(addrs) > 0 {
			dnsUDP = true
		}
		tcpRes := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			},
		}
		if addrs, err := tcpRes.LookupHost(dctx, "www.baidu.com"); err == nil && len(addrs) > 0 {
			dnsTCP = true
		}
		if names, err := udpRes.LookupAddr(dctx, "223.5.5.5"); err == nil && len(names) > 0 {
			dnsPTR = true
		}
	}()

	// 3. Optional DAE active groups snapshot
	var household map[string]int
	var active activity
	groups := []map[string]any{}
	if a.dae != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			gl, err := a.dae.GetGroups(gctx)
			if err != nil {
				return
			}
			for _, g := range gl {
				if id, ok := g["id"].(string); ok && g["name"] == "ai_service" {
					household, active = a.observeHousehold(gctx, id)
				}
				sel, _ := g["selection"].(map[string]any)
				tcpName, _ := sel["tcp_member_name"].(string)
				udpName, _ := sel["udp_member_name"].(string)
				if tcpName == "" {
					tcpName = "—"
				}
				if udpName == "" {
					udpName = "—"
				}
				groups = append(groups, map[string]any{
					"name":         config.RedactString(fmt.Sprint(g["name"]), true, 80),
					"member_count": config.ToInt64(g["member_count"], 0),
					"tcp":          config.RedactString(tcpName, true, 120),
					"udp":          config.RedactString(udpName, true, 120),
				})
			}
		}()
	}

	wg.Wait()

	snap := map[string]any{
		"at":             atMs,
		"since":          atMs,
		"groups":         groups,
		"ai_lan_two_way": household,
		"ai_activity":    active,
		"lan":            map[string]any{"available_mb": nil, "conn_pct": nil, "google_rule": nil, "v6_route": nil},
		"dns":            map[string]bool{"PTR": dnsPTR, "TCP": dnsTCP, "UDP": dnsUDP},
		"app":            map[string]any{},
		"sites":          sites,
		"sample":         map[string]any{"done": nil, "planned": nil, "continuous": true, "latest": now.Format(time.RFC3339), "source": "builtin"},
	}
	return a.appendBuiltinSnapshot(snap)
}

func (a *Adapter) loadBuiltinSnapshots() []map[string]any {
	p := a.snapshotsPath()
	if p == "" {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()

	cutoff := time.Now().UnixMilli() - 7*86400000
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		if config.ToInt64(m["at"], 0) < cutoff {
			continue
		}
		out = append(out, m)
	}
	if len(out) > maxBuiltinSnapshots {
		out = out[len(out)-maxBuiltinSnapshots:]
	}
	return out
}

func (a *Adapter) appendBuiltinSnapshot(snap map[string]any) error {
	p := a.snapshotsPath()
	if p == "" {
		return nil
	}
	a.snapMu.Lock()
	defer a.snapMu.Unlock()

	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	snaps := a.loadBuiltinSnapshots()
	snaps = append(snaps, snap)
	if len(snaps) > maxBuiltinSnapshots {
		snaps = snaps[len(snaps)-maxBuiltinSnapshots:]
	}
	tmp, err := os.CreateTemp(dir, "snapshots-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)
	enc := json.NewEncoder(tmp)
	for _, s := range snaps {
		if err := enc.Encode(s); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, p)
}

func (a *Adapter) builtinSummary(nodeResolver func(string) string) map[string]any {
	rc := a.RuntimeConfig()
	now := time.Now().In(cstLoc)
	if !rc.Enabled {
		return map[string]any{
			"enabled":          false,
			"available":        false,
			"builtin":          true,
			"can_toggle":       true,
			"interval_minutes": rc.IntervalMinutes,
			"expected":         ExpectedTargets,
		}
	}
	snaps := a.loadBuiltinSnapshots()
	aiHist := []map[string]any{}
	for _, chk := range snaps {
		gl, ok := chk["groups"].([]any)
		if !ok {
			continue
		}
		for _, gi := range gl {
			g, ok := gi.(map[string]any)
			if !ok || g["name"] != "ai_service" {
				continue
			}
			tcp := fmt.Sprint(g["tcp"])
			udp := fmt.Sprint(g["udp"])
			if nodeResolver != nil {
				if r := nodeResolver(tcp); r != "" {
					tcp = r
				}
				if r := nodeResolver(udp); r != "" {
					udp = r
				}
			}
			aiHist = append(aiHist, map[string]any{"at": chk["at"], "tcp": tcp, "udp": udp})
		}
	}
	if len(aiHist) > 80 {
		aiHist = aiHist[len(aiHist)-80:]
	}
	var current any
	if len(snaps) > 0 {
		current = snaps[len(snaps)-1]
	}
	return map[string]any{
		"enabled":          true,
		"available":        len(snaps) > 0,
		"builtin":          true,
		"can_toggle":       true,
		"interval_minutes": rc.IntervalMinutes,
		"generated_at":     now.UnixMilli(),
		"snapshot_count":   len(snaps),
		"current":          current,
		"ai_history":       aiHist,
		"expected":         ExpectedTargets,
	}
}

func (a *Adapter) builtinProbes() map[string]any {
	rc := a.RuntimeConfig()
	now := time.Now().In(cstLoc)
	if !rc.Enabled {
		return map[string]any{"enabled": false, "builtin": true, "probes": []any{}, "expected": ExpectedTargets}
	}
	snaps := a.loadBuiltinSnapshots()
	cutoff := now.UnixMilli() - 7*86400000
	out := []map[string]any{}
	for _, chk := range snaps {
		ts := config.ToInt64(chk["at"], 0)
		if ts < cutoff {
			continue
		}
		sites, ok := chk["sites"].([]any)
		if !ok {
			continue
		}
		for _, si := range sites {
			st, ok := si.(map[string]any)
			if !ok {
				continue
			}
			host := fmt.Sprint(st["host"])
			name, ok := siteMap[host]
			if !ok {
				continue
			}
			out = append(out, map[string]any{
				"at":      ts,
				"service": name,
				"ms":      config.ToInt64(st["ms"], 0),
				"code":    config.ToInt64(st["code"], 0),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ai, aj := config.ToInt64(out[i]["at"], 0), config.ToInt64(out[j]["at"], 0)
		if ai != aj {
			return ai < aj
		}
		return fmt.Sprint(out[i]["service"]) < fmt.Sprint(out[j]["service"])
	})
	var since any
	if len(snaps) > 0 {
		since = snaps[0]["at"]
	}
	return map[string]any{
		"enabled":      true,
		"builtin":      true,
		"generated_at": now.UnixMilli(),
		"since":        since,
		"expected":     ExpectedTargets,
		"probes":       out,
	}
}
