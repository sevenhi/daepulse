package dae

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string { return e.Message }

type EndpointInfo struct {
	APIURL     string `json:"api_url"`
	HostHeader string `json:"host_header,omitempty"`
	APISecret  string `json:"-"`
}

type DetectCandidate struct {
	APIURL     string `json:"api_url"`
	HostHeader string `json:"host_header,omitempty"`
	Label      string `json:"label"`
	Reachable  bool   `json:"reachable"`
	Version    string `json:"version,omitempty"`
	GroupCount int    `json:"group_count,omitempty"`
	Error      string `json:"error,omitempty"`
}

type Client struct {
	mu            sync.RWMutex
	apiURL        string
	hostHeader    string
	apiSecret     string
	timeout       time.Duration
	nodeCacheTTL  time.Duration
	httpClient    *http.Client
	streamClient  *http.Client
	nodesFetchMu  sync.Mutex
	nodesCache    []map[string]any
	nodeMap       map[string]map[string]any
	nodesCachedAt time.Time
	nodesObserved string
	groupMap      map[string]string
}

func NewClient(apiURL, hostHeader, apiSecret string, timeoutSec float64, nodeCacheTTLSec int) *Client {
	if timeoutSec <= 0 {
		timeoutSec = 6
	}
	if nodeCacheTTLSec < 10 {
		nodeCacheTTLSec = 60
	}
	transport := &http.Transport{
		Proxy:               nil, // never hijack loopback DAE API via system HTTP_PROXY
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
	}
	return &Client{
		apiURL:       strings.TrimRight(strings.TrimSpace(apiURL), "/"),
		hostHeader:   strings.TrimSpace(hostHeader),
		apiSecret:    strings.TrimSpace(apiSecret),
		timeout:      time.Duration(timeoutSec * float64(time.Second)),
		nodeCacheTTL: time.Duration(nodeCacheTTLSec) * time.Second,
		httpClient:   &http.Client{Transport: transport, Timeout: time.Duration(timeoutSec * float64(time.Second))},
		streamClient: &http.Client{Transport: transport, Timeout: 0},
		nodeMap:      map[string]map[string]any{},
		groupMap:     map[string]string{},
	}
}

func (c *Client) Endpoint() EndpointInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return EndpointInfo{APIURL: c.apiURL, HostHeader: c.hostHeader, APISecret: c.apiSecret}
}

func (c *Client) UpdateEndpoint(apiURL, hostHeader, apiSecret string) {
	c.mu.Lock()
	c.apiURL = strings.TrimRight(strings.TrimSpace(apiURL), "/")
	c.hostHeader = strings.TrimSpace(hostHeader)
	c.apiSecret = strings.TrimSpace(apiSecret)
	c.nodesCache = nil
	c.nodeMap = map[string]map[string]any{}
	c.nodesCachedAt = time.Time{}
	c.groupMap = map[string]string{}
	c.mu.Unlock()
}

func (c *Client) doRequest(ctx context.Context, method, path string, query url.Values, body any, customTimeout time.Duration) ([]byte, error) {
	c.mu.RLock()
	baseURL := c.apiURL
	hostHdr := c.hostHeader
	secret := c.apiSecret
	c.mu.RUnlock()

	fullURL := baseURL + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	if customTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, customTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return nil, &APIError{StatusCode: 500, Code: "invalid_url", Message: err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	if hostHdr != "" {
		req.Host = hostHdr
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		code := "unreachable"
		status := 502
		if ctx.Err() == context.DeadlineExceeded {
			code = "timeout"
			status = 504
		}
		return nil, &APIError{StatusCode: status, Code: code, Message: fmt.Sprintf("DAE API %s: %v", code, err)}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &APIError{StatusCode: 502, Code: "read_error", Message: err.Error()}
	}
	if resp.StatusCode >= 400 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Code: "upstream_error", Message: fmt.Sprintf("DAE API HTTP %d", resp.StatusCode)}
		var env struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && env.Error.Message != "" {
			if env.Error.Code != "" {
				apiErr.Code = env.Error.Code
			}
			apiErr.Message = env.Error.Message
		} else if len(data) > 0 {
			s := string(data)
			if len(s) > 240 {
				s = s[:240]
			}
			apiErr.Message = s
		}
		return nil, apiErr
	}
	return data, nil
}

func (c *Client) getJSON(ctx context.Context, method, path string, query url.Values, body any, dst any, timeout time.Duration) error {
	data, err := c.doRequest(ctx, method, path, query, body, timeout)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 || dst == nil {
		return nil
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return &APIError{StatusCode: 502, Code: "invalid_response", Message: "Invalid JSON from DAE API " + path}
	}
	return nil
}

func (c *Client) GetVersion(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/version", nil, nil, &out, 0)
	return out, err
}

func (c *Client) GetCapabilities(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/capabilities", nil, nil, &out, 0)
	return out, err
}

func (c *Client) GetRuntime(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/runtime", nil, nil, &out, 0)
	return out, err
}

func (c *Client) GetTrafficHistory(ctx context.Context, windowSeconds, maxPoints int) (map[string]any, error) {
	q := url.Values{}
	q.Set("window_seconds", fmt.Sprintf("%d", clamp(windowSeconds, 60, 3600)))
	q.Set("max_points", fmt.Sprintf("%d", clamp(maxPoints, 10, 180)))
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/runtime/traffic/history", q, nil, &out, 0)
	return out, err
}

func (c *Client) GetMemoryHistory(ctx context.Context, windowSeconds, maxPoints int) (map[string]any, error) {
	q := url.Values{}
	q.Set("window_seconds", fmt.Sprintf("%d", clamp(windowSeconds, 60, 3600)))
	q.Set("max_points", fmt.Sprintf("%d", clamp(maxPoints, 10, 180)))
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/runtime/memory/history", q, nil, &out, 0)
	return out, err
}

func (c *Client) GetOutbounds(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/runtime/outbounds", nil, nil, &out, 0)
	return out, err
}

func (c *Client) GetDirectStats(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/runtime/direct-stats", nil, nil, &out, 0)
	return out, err
}

func (c *Client) GetGroups(ctx context.Context) ([]map[string]any, error) {
	var out []map[string]any
	if err := c.getJSON(ctx, http.MethodGet, "/groups", nil, nil, &out, 0); err != nil {
		return nil, err
	}
	gm := make(map[string]string, len(out))
	for _, g := range out {
		id := strVal(g["id"])
		name := strVal(g["name"])
		if id != "" {
			gm[id] = name
		}
	}
	c.mu.Lock()
	c.groupMap = gm
	c.mu.Unlock()
	return out, nil
}

func (c *Client) GetGroup(ctx context.Context, groupID string) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/groups/"+url.PathEscape(groupID), nil, nil, &out, 0)
	return out, err
}

func (c *Client) SetGroupSelection(ctx context.Context, groupID, memberID, network string) (map[string]any, error) {
	var out map[string]any
	body := map[string]any{"member_id": memberID, "network": network}
	err := c.getJSON(ctx, http.MethodPut, "/groups/"+url.PathEscape(groupID)+"/selection", nil, body, &out, 0)
	return out, err
}

func (c *Client) GetAllNodes(ctx context.Context, forceRefresh bool) ([]map[string]any, string, error) {
	c.mu.RLock()
	if !forceRefresh && len(c.nodesCache) > 0 && time.Since(c.nodesCachedAt) < c.nodeCacheTTL {
		nodes, obs := c.nodesCache, c.nodesObserved
		c.mu.RUnlock()
		return nodes, obs, nil
	}
	c.mu.RUnlock()

	c.nodesFetchMu.Lock()
	defer c.nodesFetchMu.Unlock()

	c.mu.RLock()
	if !forceRefresh && len(c.nodesCache) > 0 && time.Since(c.nodesCachedAt) < c.nodeCacheTTL {
		nodes, obs := c.nodesCache, c.nodesObserved
		c.mu.RUnlock()
		return nodes, obs, nil
	}
	c.mu.RUnlock()

	collected := []map[string]any{}
	seen := map[string]struct{}{}
	cursor := ""
	observedAt := ""
	for i := 0; i < 30; i++ {
		q := url.Values{}
		q.Set("limit", "200")
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var page map[string]any
		if err := c.getJSON(ctx, http.MethodGet, "/nodes", q, nil, &page, 10*time.Second); err != nil {
			return nil, "", err
		}
		if obs := strVal(page["observed_at"]); obs != "" {
			observedAt = obs
		}
		if items, ok := page["nodes"].([]any); ok {
			for _, raw := range items {
				if m, ok := raw.(map[string]any); ok {
					collected = append(collected, m)
				}
			}
		}
		nxt := strVal(page["next_cursor"])
		if nxt == "" {
			break
		}
		if _, dup := seen[nxt]; dup {
			break
		}
		seen[nxt] = struct{}{}
		cursor = nxt
	}

	nm := make(map[string]map[string]any, len(collected))
	for _, n := range collected {
		if id := strVal(n["id"]); id != "" {
			nm[id] = n
		}
	}
	c.mu.Lock()
	c.nodesCache = collected
	c.nodeMap = nm
	c.nodesCachedAt = time.Now()
	c.nodesObserved = observedAt
	c.mu.Unlock()
	return collected, observedAt, nil
}

func (c *Client) CachedTCPHealth(id string) any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return SummarizeNodeHealth(c.nodeMap[id]["health"])["tcp4"]
}

func (c *Client) ResolveMemberName(memberID string) string {
	if memberID == "" {
		return "—"
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if name, ok := c.groupMap[memberID]; ok && name != "" {
		return name
	}
	if n, ok := c.nodeMap[memberID]; ok {
		if name := strVal(n["name"]); name != "" {
			return name
		}
	}
	return memberID
}

func (c *Client) ResolveChain(raw any) []map[string]string {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return []map[string]string{}
	}
	out := make([]map[string]string, 0, len(list))
	for _, item := range list {
		id := strVal(item)
		out = append(out, map[string]string{"id": id, "name": c.ResolveMemberName(id)})
	}
	return out
}

func (c *Client) GetConnections(ctx context.Context, limit int) (map[string]any, error) {
	q := url.Values{"limit": {fmt.Sprintf("%d", clamp(limit, 10, 1000))}}
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/connections", q, nil, &out, 0)
	return out, err
}

func (c *Client) CloseConnection(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodDelete, "/connections/"+url.PathEscape(id), nil, nil, &out, 0)
	return out, err
}

func (c *Client) CloseConnectionsBulk(ctx context.Context, connType, src string, closeAll bool) (map[string]any, error) {
	q := url.Values{}
	if connType == "tcp" || connType == "udp" {
		q.Set("type", connType)
	}
	if src != "" {
		q.Set("src", src)
	}
	if closeAll {
		q.Set("all", "true")
	}
	var out map[string]any
	err := c.getJSON(ctx, http.MethodDelete, "/connections", q, nil, &out, 0)
	return out, err
}

func (c *Client) GetFlows(ctx context.Context, limit int) (map[string]any, error) {
	q := url.Values{"limit": {fmt.Sprintf("%d", clamp(limit, 10, 1000))}}
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/flows", q, nil, &out, 0)
	return out, err
}

func (c *Client) GetDNSLog(ctx context.Context, limit int) (map[string]any, error) {
	q := url.Values{"limit": {fmt.Sprintf("%d", clamp(limit, 10, 1000))}}
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/dns/log", q, nil, &out, 0)
	return out, err
}

func (c *Client) GetDNSCache(ctx context.Context, limit int) (map[string]any, error) {
	q := url.Values{"limit": {fmt.Sprintf("%d", clamp(limit, 10, 1000))}}
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/dns/cache", q, nil, &out, 0)
	return out, err
}

func (c *Client) FlushDNSCache(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodPost, "/dns/cache/flush", nil, map[string]any{}, &out, 0)
	return out, err
}

func (c *Client) GetDNSRules(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/dns/rules", nil, nil, &out, 0)
	return out, err
}

func (c *Client) QueryDNS(ctx context.Context, domain, cacheMode string) (map[string]any, error) {
	mode := "normal"
	if cacheMode == "bypass" {
		mode = "bypass"
	}
	var out map[string]any
	err := c.getJSON(ctx, http.MethodPost, "/dns/query", nil, map[string]any{
		"domain":     strings.TrimSpace(domain),
		"cache_mode": mode,
	}, &out, 10*time.Second)
	return out, err
}

func (c *Client) GetRules(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/rules", nil, nil, &out, 0)
	return out, err
}

func (c *Client) TraceRouting(ctx context.Context, input map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodPost, "/routing/trace", nil, map[string]any{"input": input}, &out, 10*time.Second)
	return out, err
}

func (c *Client) CreateProbe(ctx context.Context, body map[string]any) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodPost, "/probes", nil, body, &out, 15*time.Second)
	return out, err
}

func (c *Client) GetOperation(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, http.MethodGet, "/operations/"+url.PathEscape(id), nil, nil, &out, 0)
	return out, err
}

func (c *Client) ProxySSE(ctx context.Context, path string, onLine func(string)) error {
	c.mu.RLock()
	baseURL := c.apiURL
	hostHdr := c.hostHeader
	secret := c.apiSecret
	c.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	if hostHdr != "" {
		req.Host = hostHdr
	}
	resp, err := c.streamClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return &APIError{StatusCode: resp.StatusCode, Code: "sse_error", Message: fmt.Sprintf("SSE HTTP %d", resp.StatusCode)}
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		onLine(sc.Text())
	}
	return sc.Err()
}

// DetectCandidates probes configured, loopback, and common tunnel DAE endpoints in parallel.
func DetectCandidates(ctx context.Context, currentURL, currentHostHeader, secret string) []DetectCandidate {
	type spec struct {
		url   string
		host  string
		label string
	}
	specs := []spec{}
	seen := map[string]bool{}
	add := func(u, h, label string) {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u == "" {
			return
		}
		key := u + "|" + h
		if seen[key] {
			return
		}
		seen[key] = true
		specs = append(specs, spec{url: u, host: h, label: label})
	}
	add(currentURL, currentHostHeader, "当前配置")
	add("http://127.0.0.1:9527/api/v1", "", "本机 DAE (9527)")
	add("http://127.0.0.1:19527/api/v1", "127.0.0.1:9527", "SSH 隧道 (19527)")

	out := make([]DetectCandidate, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, s spec) {
			defer wg.Done()
			res := DetectCandidate{APIURL: s.url, HostHeader: s.host, Label: s.label}
			tc := NewClient(s.url, s.host, secret, 2.0, 60)
			ver, err := tc.GetVersion(ctx)
			if err != nil {
				res.Error = err.Error()
				out[idx] = res
				return
			}
			res.Reachable = true
			if eng, ok := ver["engine"].(map[string]any); ok {
				res.Version = strVal(eng["version"])
			}
			if groups, err := tc.GetGroups(ctx); err == nil {
				res.GroupCount = len(groups)
			}
			out[idx] = res
		}(i, sp)
	}
	wg.Wait()
	return out
}

func NormalizeRuntime(raw map[string]any) map[string]any {
	life := mapVal(raw["lifecycle"])
	gen := mapVal(raw["generation"])
	dp := mapVal(raw["datapath"])
	ebpf := mapVal(dp["ebpf"])
	tr := mapVal(raw["traffic"])
	conns := mapVal(tr["connections"])
	byt := mapVal(tr["bytes"])
	rates := mapVal(tr["rates"])
	rev := strVal(gen["config_revision"])
	if len(rev) > 12 {
		rev = rev[:12]
	}
	var revOut any
	if rev != "" {
		revOut = rev
	}
	return map[string]any{
		"observed_at":     raw["observed_at"],
		"instance_id":     raw["instance_id"],
		"state":           firstNonEmpty(strVal(life["state"]), "unknown"),
		"started_at":      life["started_at"],
		"uptime_seconds":  config.ToInt64(life["uptime_seconds"], 0),
		"generation_id":   gen["active_id"],
		"config_revision": revOut,
		"activated_at":    gen["activated_at"],
		"datapath_kind":   dp["kind"],
		"datapath_state":  dp["state"],
		"datapath_health": ebpf["health"],
		"connections": map[string]int64{
			"tcp":   config.ToInt64(conns["tcp"], 0),
			"udp":   config.ToInt64(conns["udp"], 0),
			"total": config.ToInt64(conns["total"], 0),
		},
		"bytes": map[string]int64{
			"upload":   config.ToInt64(byt["upload"], 0),
			"download": config.ToInt64(byt["download"], 0),
		},
		"rates": map[string]int64{
			"window_seconds": config.ToInt64(rates["window_seconds"], 1),
			"upload_bps":     config.ToInt64(rates["upload_bytes_per_second"], 0),
			"download_bps":   config.ToInt64(rates["download_bytes_per_second"], 0),
		},
	}
}

func SummarizeNodeHealth(raw any) map[string]any {
	slots := map[string]any{}
	list, ok := raw.([]any)
	if !ok {
		return slots
	}
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tr := strVal(m["transport"])
		ver := ""
		switch strVal(m["ip_version"]) {
		case "ipv4":
			ver = "4"
		case "ipv6":
			ver = "6"
		}
		key := tr + ver
		if key != "tcp4" && key != "udp4" && key != "tcp6" && key != "udp6" {
			continue
		}
		slots[key] = map[string]any{
			"state":         firstNonEmpty(strVal(m["state"]), "unknown"),
			"latency_ms":    roundOpt(m["latency_ms"]),
			"moving_avg_ms": roundOpt(m["moving_avg_ms"]),
			"avg10_ms":      roundOpt(m["avg10_ms"]),
			"observed_at":   m["observed_at"],
			"error":         m["error"],
		}
	}
	return slots
}

func roundOpt(v any) any {
	f, ok := config.ToFloat64(v)
	if !ok {
		return nil
	}
	return math.Round(f*10) / 10
}

func mapVal(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
