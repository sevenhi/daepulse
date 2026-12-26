package quality

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type NodeObservation struct {
	Name          string
	Provider      string
	Proto         string
	Alive         bool
	LatencyMS     int
	P95MS         int
	CountryCF     string
	CountryIPInfo string
	ASN           string
	ExitHash      string
	AIReady       bool
	StreamReady   bool
	ErrorKind     string
	CheckedAt     string
}

func freeLocalPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func cloneMap(src map[string]any) map[string]any {
	cp := make(map[string]any, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp
}

// RunMihomoBatch evaluates a single batch via a temporary mihomo process + DSCP relay.
func RunMihomoBatch(ctx context.Context, corePath string, dscp int, store *Store, policy Policy, batch []FeedNode) ([]NodeObservation, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	relay := NewRelayPool(ctx, dscp)
	defer relay.Close()

	tmpDir, err := os.MkdirTemp("", "daepulse-pq-*")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	proxies := make([]map[string]any, 0, len(batch))
	listeners := make([]map[string]any, 0, len(batch))
	nodePorts := make(map[string]int, len(batch))

	for i, n := range batch {
		upstream := net.JoinHostPort(n.Server, strconv.Itoa(n.Port))
		rHost, rPort, err := relay.Add(upstream)
		if err != nil {
			return nil, fmt.Errorf("relay setup failed: %w", err)
		}
		lp, err := freeLocalPort()
		if err != nil {
			return nil, err
		}
		pCopy := cloneMap(n.Raw)
		pCopy["server"] = rHost
		pCopy["port"] = rPort
		proxies = append(proxies, pCopy)
		listeners = append(listeners, map[string]any{
			"name":  fmt.Sprintf("l_%d", i),
			"type":  "http",
			"port":  lp,
			"proxy": n.Name,
		})
		nodePorts[n.Name] = lp
	}

	cfgData, err := yaml.Marshal(map[string]any{
		"allow-lan":  false,
		"bind-address": "127.0.0.1",
		"mode":       "rule",
		"log-level":  "silent",
		"ipv6":       false,
		"proxies":    proxies,
		"listeners":  listeners,
		"rules":      []string{"MATCH,DIRECT"},
	})
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(cfgPath, cfgData, 0o600); err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, corePath, "-d", tmpDir, "-f", cfgPath)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 mihomo 失败: %w", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	firstPort := nodePorts[batch[0].Name]
	ready := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", firstPort), 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		return nil, fmt.Errorf("mihomo 监听端口启动超时")
	}

	excluded := map[string]bool{}
	for _, cc := range policy.ExcludedAICountries {
		excluded[strings.ToUpper(strings.TrimSpace(cc))] = true
	}

	nowStr := time.Now().Format(time.RFC3339)
	results := make([]NodeObservation, len(batch))
	var wg sync.WaitGroup
	for i, n := range batch {
		wg.Add(1)
		go func(idx int, node FeedNode, port int) {
			defer wg.Done()
			results[idx] = probeSingleNode(ctx, node, port, store, excluded, nowStr)
		}(i, n, nodePorts[n.Name])
	}
	wg.Wait()
	return results, nil
}

func makeProxyClient(port int, timeout time.Duration) *http.Client {
	pu, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(pu),
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: timeout,
		},
		Timeout: timeout,
	}
}

func timedReq(ctx context.Context, client *http.Client, method, target string, readLimit int64) (code int, ms int, body []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return 0, 0, nil, err
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	ms = int(time.Since(t0).Milliseconds())
	if err != nil {
		return 0, ms, nil, err
	}
	defer resp.Body.Close()
	if readLimit > 0 {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, readLimit))
	}
	return resp.StatusCode, ms, body, nil
}

func classifyErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "TIMEOUT"
	case strings.Contains(s, "tls") || strings.Contains(s, "certificate") || strings.Contains(s, "handshake"):
		return "TLS"
	case strings.Contains(s, "reset"):
		return "RESET"
	case strings.Contains(s, "refused"):
		return "REFUSED"
	default:
		return "ERR"
	}
}

func probeSingleNode(ctx context.Context, node FeedNode, port int, store *Store, excludedAI map[string]bool, checkedAt string) NodeObservation {
	obs := NodeObservation{
		Name:      node.Name,
		Provider:  node.Provider,
		Proto:     node.Proto,
		CheckedAt: checkedAt,
	}

	// Stage 1: fast alive & latency check
	c1 := makeProxyClient(port, 6*time.Second)
	code, ms, _, err := timedReq(ctx, c1, http.MethodGet, "https://cp.cloudflare.com/generate_204", 0)
	if err != nil || (code != 204 && code != 200) {
		obs.ErrorKind = classifyErr(err)
		if obs.ErrorKind == "" && code > 0 {
			obs.ErrorKind = fmt.Sprintf("HTTP_%d", code)
		}
		return obs
	}
	obs.Alive = true
	samples := []int{ms}

	// Stage 2A: Cloudflare trace (country + HMAC exit hash)
	c2 := makeProxyClient(port, 8*time.Second)
	if code, tms, body, err := timedReq(ctx, c2, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", 4096); err == nil && code == 200 {
		samples = append(samples, tms)
		for _, line := range strings.Split(string(body), "\n") {
			if strings.HasPrefix(line, "loc=") {
				obs.CountryCF = strings.ToUpper(strings.TrimSpace(line[4:]))
			} else if strings.HasPrefix(line, "ip=") && store != nil {
				obs.ExitHash = store.HashExitIP(strings.TrimSpace(line[3:]))
			}
		}
	}

	// Stage 2A+: IPinfo best-effort second source + ASN
	cInfo := makeProxyClient(port, 5*time.Second)
	if code, _, body, err := timedReq(ctx, cInfo, http.MethodGet, "https://ipinfo.io/json", 4096); err == nil && code == 200 {
		var info struct {
			Country string `json:"country"`
			Org     string `json:"org"`
		}
		if json.Unmarshal(body, &info) == nil {
			obs.CountryIPInfo = strings.ToUpper(strings.TrimSpace(info.Country))
			if strings.HasPrefix(info.Org, "AS") {
				if sp := strings.IndexByte(info.Org, ' '); sp > 0 {
					obs.ASN = info.Org[:sp]
				} else {
					obs.ASN = info.Org
				}
			}
		}
	}

	// Stage 2B: Streaming probe (YouTube 204)
	if code, tms, _, err := timedReq(ctx, c2, http.MethodGet, "https://www.youtube.com/generate_204", 0); err == nil && code == 204 {
		obs.StreamReady = true
		samples = append(samples, tms)
	}

	// Stage 2C: AI probes (skip if primary country is excluded)
	aiEligible := obs.CountryCF != "" && !excludedAI[obs.CountryCF] && (obs.CountryIPInfo == "" || !excludedAI[obs.CountryIPInfo])
	if aiEligible {
		okGPT, okAPI, okGemini, okCC := false, false, false, false
		if code, tms, _, err := timedReq(ctx, c2, http.MethodHead, "https://chatgpt.com/", 0); err == nil && (code == 200 || code == 301 || code == 302) {
			okGPT = true
			samples = append(samples, tms)
		}
		if code, tms, _, err := timedReq(ctx, c2, http.MethodHead, "https://api.openai.com/v1/models", 0); err == nil && (code == 401 || code == 200) {
			okAPI = true
			samples = append(samples, tms)
		}
		if code, tms, _, err := timedReq(ctx, c2, http.MethodHead, "https://gemini.google.com/", 0); err == nil && (code == 200 || code == 301 || code == 302) {
			okGemini = true
			samples = append(samples, tms)
		}
		if code, tms, _, err := timedReq(ctx, c2, http.MethodHead, "https://daily-cloudcode-pa.googleapis.com/", 0); err == nil && (code == 404 || code == 401 || code == 200) {
			okCC = true
			samples = append(samples, tms)
		}
		obs.AIReady = okGPT && okAPI && okGemini && okCC
	}

	obs.LatencyMS, obs.P95MS = calcStats(samples)
	return obs
}

func calcStats(vals []int) (p50 int, p95 int) {
	if len(vals) == 0 {
		return 0, 0
	}
	cp := append([]int(nil), vals...)
	for i := 1; i < len(cp); i++ {
		for j := i; j > 0 && cp[j-1] > cp[j]; j-- {
			cp[j-1], cp[j] = cp[j], cp[j-1]
		}
	}
	p50 = cp[len(cp)/2]
	idx := (95 * len(cp)) / 100
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	p95 = cp[idx]
	return p50, p95
}
