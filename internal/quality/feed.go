package quality

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const maxFeedBytes = 10 * 1024 * 1024

var allowedProtos = map[string]bool{
	"ss":        true,
	"vless":     true,
	"anytls":    true,
	"vmess":     true,
	"trojan":    true,
	"hysteria2": true,
	"tuic":      true,
}

// FeedNode holds a validated proxy definition in memory only; never serialized to logs or UI.
type FeedNode struct {
	SourceID string
	URI      string
	Name     string
	Provider string
	Proto    string
	Server   string
	Port     int
	Raw      map[string]any
}

func FetchSubStoreNodes(ctx context.Context, rawURL string) ([]FeedNode, error) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return nil, fmt.Errorf("未配置 Sub-Store 订阅地址")
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return nil, fmt.Errorf("订阅地址必须以 http:// 或 https:// 开头")
	}
	transport := &http.Transport{Proxy: nil} // LAN Sub-Store should not be hijacked by system proxy
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "DaePulse-Quality/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取订阅失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("拉取订阅返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
	if err != nil {
		return nil, fmt.Errorf("读取订阅内容失败: %w", err)
	}
	return ParseClashMetaYAML(body)
}

func ParseClashMetaYAML(data []byte) ([]FeedNode, error) {
	var root struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("订阅 YAML 解析失败: %w", err)
	}
	if len(root.Proxies) == 0 {
		return nil, fmt.Errorf("订阅中未找到 proxies 列表（请使用 ?target=ClashMeta 格式）")
	}

	seen := map[string]bool{}
	nodes := make([]FeedNode, 0, len(root.Proxies))
	for _, p := range root.Proxies {
		name, _ := p["name"].(string)
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		if dp, _ := p["dialer-proxy"].(string); dp != "" {
			continue
		}
		proto, _ := p["type"].(string)
		proto = strings.ToLower(strings.TrimSpace(proto))
		if !allowedProtos[proto] {
			continue
		}
		server, _ := p["server"].(string)
		server = strings.TrimSpace(server)
		port := intFromAny(p["port"])
		if server == "" || port <= 0 || port >= 65536 {
			continue
		}
		provider := ""
		if idx := strings.IndexByte(name, '_'); idx > 0 && idx <= 12 {
			provider = name[:idx]
		}
		seen[name] = true
		nodes = append(nodes, FeedNode{
			Name:     name,
			Provider: provider,
			Proto:    proto,
			Server:   server,
			Port:     port,
			Raw:      p,
		})
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("未解析到可用节点")
	}
	return nodes, nil
}

func intFromAny(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	default:
		return 0
	}
}
