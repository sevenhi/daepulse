package subscriptions

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

const maxSubscriptionBytes = 10 * 1024 * 1024

// FetchURL downloads and parses a subscription URL without leaking raw URLs/tokens in errors.
func FetchURL(ctx context.Context, rawURL string) (string, []ParsedNode, error) {
	return fetchSource(ctx, rawURL, nil)
}

type Usage struct {
	Remaining *int64 `json:"remaining_bytes,omitempty"`
	Expires   int64  `json:"expires_at,omitempty"`
}

func parseUsage(header string) *Usage {
	values := map[string]int64{}
	for _, field := range strings.Split(header, ";") {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err == nil && n >= 0 {
			values[strings.TrimSpace(strings.ToLower(k))] = n
		}
	}
	u := &Usage{}
	if exp := values["expire"]; exp > 0 && exp <= 253402300799 {
		u.Expires = exp
	}
	up, okUp := values["upload"]
	down, okDown := values["download"]
	if total := values["total"]; total > 0 && okUp && okDown {
		left := max(0, max(0, total-up)-down)
		u.Remaining = &left
	}
	if u.Remaining == nil && u.Expires == 0 {
		return nil
	}
	return u
}

func fetchSource(ctx context.Context, rawURL string, usage **Usage) (string, []ParsedNode, error) {
	format, nodes, _, err := fetchSourceTracked(ctx, rawURL, usage)
	return format, nodes, err
}

func fetchSourceTracked(ctx context.Context, rawURL string, usage **Usage) (string, []ParsedNode, int, error) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return "", nil, 0, fmt.Errorf("订阅地址不能为空")
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return "", nil, 0, fmt.Errorf("订阅地址必须以 http:// 或 https:// 开头")
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", nil, 0, fmt.Errorf("订阅地址格式无效")
	}
	req.Header.Set("User-Agent", "DaePulse/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, 0, fmt.Errorf("拉取订阅失败: %s", config.RedactString(err.Error(), true, 160))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, 0, fmt.Errorf("订阅源返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes))
	if err != nil {
		return "", nil, 0, fmt.Errorf("读取订阅内容失败")
	}
	if usage != nil {
		*usage = parseUsage(resp.Header.Get("Subscription-Userinfo"))
	}
	return parseContentDetailed(body)
}

func probeHTTP(ctx context.Context, targetURL string, okFn func(code int) bool) (bool, int64) {
	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false, 0
	}
	req.Header.Set("User-Agent", "DaePulse-Check/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return false, time.Since(start).Milliseconds()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return okFn(resp.StatusCode), time.Since(start).Milliseconds()
}

// CheckConnectivity runs parallel 3-target connectivity probes (Direct CN / Proxy / AI).
func CheckConnectivity(ctx context.Context) ConnectivityResult {
	res := ConnectivityResult{CheckedAt: time.Now().Format(time.RFC3339)}
	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		ok, ms := probeHTTP(ctx, "https://connectivitycheck.platform.hicloud.com/generate_204", func(c int) bool {
			return c >= 200 && c < 400
		})
		if !ok {
			ok, ms = probeHTTP(ctx, "https://www.baidu.com", func(c int) bool {
				return c >= 200 && c < 400
			})
		}
		res.DirectOK, res.DirectMS = ok, ms
	}()

	go func() {
		defer wg.Done()
		ok, ms := probeHTTP(ctx, "https://cp.cloudflare.com/generate_204", func(c int) bool {
			return c == 200 || c == 204
		})
		res.ProxyOK, res.ProxyMS = ok, ms
	}()

	go func() {
		defer wg.Done()
		ok, ms := probeHTTP(ctx, "https://api.openai.com/v1/models", func(c int) bool {
			return c == 200 || c == 401
		})
		if !ok {
			ok, ms = probeHTTP(ctx, "https://gemini.google.com", func(c int) bool {
				return c == 200 || c == 301 || c == 302
			})
		}
		res.AIOK, res.AIMS = ok, ms
	}()

	wg.Wait()
	switch {
	case res.DirectOK && res.ProxyOK && res.AIOK:
		res.Summary = "全部连通（国内直连、国际代理、AI 服务均正常）"
	case res.DirectOK && res.ProxyOK:
		res.Summary = "基础代理正常，但 AI 服务访问受限"
	case res.DirectOK:
		res.Summary = "仅国内直连正常，国际代理暂不可达"
	default:
		res.Summary = "网络连接异常，请检查本机与网关状态"
	}
	return res
}
