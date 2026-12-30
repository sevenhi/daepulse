package quality

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func intField(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func boolField(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch x := v.(type) {
			case bool:
				return x
			case string:
				return strings.EqualFold(x, "true") || x == "1"
			}
		}
	}
	return false
}

func strSliceField(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{strings.TrimSpace(x)}
	default:
		return nil
	}
}

func buildSingBoxTLS(raw map[string]any, forceEnabled bool) map[string]any {
	enabled := forceEnabled || boolField(raw, "tls")
	if !enabled {
		return nil
	}
	tls := map[string]any{"enabled": true}
	if sni := strField(raw, "servername", "sni", "peer"); sni != "" {
		tls["server_name"] = sni
	}
	if boolField(raw, "skip-cert-verify", "insecure") {
		tls["insecure"] = true
	}
	if alpn := strSliceField(raw, "alpn"); len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if fp := strField(raw, "client-fingerprint", "fp"); fp != "" {
		tls["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		}
	}
	if ro, ok := raw["reality-opts"].(map[string]any); ok {
		pk := strField(ro, "public-key", "public_key")
		if pk != "" {
			reality := map[string]any{
				"enabled":    true,
				"public_key": pk,
			}
			if sid := strField(ro, "short-id", "short_id"); sid != "" {
				reality["short_id"] = sid
			}
			tls["reality"] = reality
			if _, hasUTLS := tls["utls"]; !hasUTLS {
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
			}
		}
	}
	return tls
}

func buildSingBoxTransport(raw map[string]any) map[string]any {
	netType := strings.ToLower(strField(raw, "network"))
	switch netType {
	case "ws":
		tr := map[string]any{"type": "ws"}
		if wo, ok := raw["ws-opts"].(map[string]any); ok {
			if p := strField(wo, "path"); p != "" {
				tr["path"] = p
			}
			if hdrs, ok := wo["headers"].(map[string]any); ok && len(hdrs) > 0 {
				tr["headers"] = hdrs
			}
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if goOpts, ok := raw["grpc-opts"].(map[string]any); ok {
			if sn := strField(goOpts, "grpc-service-name", "service_name"); sn != "" {
				tr["service_name"] = sn
			}
		}
		return tr
	case "h2", "http":
		tr := map[string]any{"type": "http"}
		if ho, ok := raw["h2-opts"].(map[string]any); ok {
			if p := strField(ho, "path"); p != "" {
				tr["path"] = p
			}
			if h := strSliceField(ho, "host"); len(h) > 0 {
				tr["host"] = h
			}
		}
		return tr
	default:
		return nil
	}
}

// BuildSingBoxOutbound converts a ClashMeta-style FeedNode map into a sing-box outbound JSON object.
func BuildSingBoxOutbound(n FeedNode, tag, relayHost string, relayPort int) (map[string]any, error) {
	raw := n.Raw
	if raw == nil {
		return nil, fmt.Errorf("missing raw node parameters")
	}
	proto := strings.ToLower(strings.TrimSpace(n.Proto))
	if proto == "" {
		proto = strings.ToLower(strField(raw, "type"))
	}

	switch proto {
	case "vless":
		uuid := strField(raw, "uuid")
		if uuid == "" {
			return nil, fmt.Errorf("vless missing uuid")
		}
		ob := map[string]any{
			"type":        "vless",
			"tag":         tag,
			"server":      relayHost,
			"server_port": relayPort,
			"uuid":        uuid,
		}
		if flow := strField(raw, "flow"); flow != "" {
			ob["flow"] = flow
		}
		if pe := strField(raw, "packet-encoding"); pe != "" {
			ob["packet_encoding"] = pe
		}
		if tls := buildSingBoxTLS(raw, false); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildSingBoxTransport(raw); tr != nil {
			ob["transport"] = tr
		}
		return ob, nil

	case "anytls":
		pw := strField(raw, "password")
		if pw == "" {
			return nil, fmt.Errorf("anytls missing password")
		}
		ob := map[string]any{
			"type":        "anytls",
			"tag":         tag,
			"server":      relayHost,
			"server_port": relayPort,
			"password":    pw,
		}
		if tls := buildSingBoxTLS(raw, true); tls != nil {
			ob["tls"] = tls
		}
		return ob, nil

	case "ss", "shadowsocks":
		method := strField(raw, "cipher", "method")
		pw := strField(raw, "password")
		if method == "" || pw == "" {
			return nil, fmt.Errorf("shadowsocks missing cipher or password")
		}
		ob := map[string]any{
			"type":        "shadowsocks",
			"tag":         tag,
			"server":      relayHost,
			"server_port": relayPort,
			"method":      method,
			"password":    pw,
		}
		plugin := strings.ToLower(strField(raw, "plugin"))
		if plugin == "obfs" || plugin == "simple-obfs" || plugin == "obfs-local" {
			ob["plugin"] = "obfs-local"
			if po, ok := raw["plugin-opts"].(map[string]any); ok {
				var parts []string
				if mode := strField(po, "mode"); mode != "" {
					parts = append(parts, "obfs="+mode)
				}
				if host := strField(po, "host"); host != "" {
					parts = append(parts, "obfs-host="+host)
				}
				if len(parts) > 0 {
					ob["plugin_opts"] = strings.Join(parts, ";")
				}
			}
		}
		return ob, nil

	case "trojan":
		pw := strField(raw, "password")
		if pw == "" {
			return nil, fmt.Errorf("trojan missing password")
		}
		ob := map[string]any{
			"type":        "trojan",
			"tag":         tag,
			"server":      relayHost,
			"server_port": relayPort,
			"password":    pw,
		}
		if tls := buildSingBoxTLS(raw, true); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildSingBoxTransport(raw); tr != nil {
			ob["transport"] = tr
		}
		return ob, nil

	case "vmess":
		uuid := strField(raw, "uuid")
		if uuid == "" {
			return nil, fmt.Errorf("vmess missing uuid")
		}
		sec := strField(raw, "cipher", "security")
		if sec == "" {
			sec = "auto"
		}
		ob := map[string]any{
			"type":        "vmess",
			"tag":         tag,
			"server":      relayHost,
			"server_port": relayPort,
			"uuid":        uuid,
			"security":    sec,
			"alter_id":    intField(raw, "alterId"),
		}
		if tls := buildSingBoxTLS(raw, false); tls != nil {
			ob["tls"] = tls
		}
		if tr := buildSingBoxTransport(raw); tr != nil {
			ob["transport"] = tr
		}
		return ob, nil

	case "hysteria2", "hy2":
		pw := strField(raw, "password")
		if pw == "" {
			return nil, fmt.Errorf("hysteria2 missing password")
		}
		ob := map[string]any{
			"type":        "hysteria2",
			"tag":         tag,
			"server":      relayHost,
			"server_port": relayPort,
			"password":    pw,
		}
		if obfs := strField(raw, "obfs"); obfs != "" {
			ob["obfs"] = map[string]any{
				"type":     obfs,
				"password": strField(raw, "obfs-password"),
			}
		}
		if tls := buildSingBoxTLS(raw, true); tls != nil {
			ob["tls"] = tls
		}
		return ob, nil

	case "tuic":
		uuid := strField(raw, "uuid")
		pw := strField(raw, "password")
		if uuid == "" {
			return nil, fmt.Errorf("tuic missing uuid")
		}
		ob := map[string]any{
			"type":        "tuic",
			"tag":         tag,
			"server":      relayHost,
			"server_port": relayPort,
			"uuid":        uuid,
			"password":    pw,
		}
		if cc := strField(raw, "congestion-controller", "congestion_control"); cc != "" {
			ob["congestion_control"] = cc
		}
		if tls := buildSingBoxTLS(raw, true); tls != nil {
			ob["tls"] = tls
		}
		return ob, nil

	default:
		return nil, fmt.Errorf("unsupported protocol: %s", proto)
	}
}

// RunSingBoxBatch evaluates a batch of nodes via an isolated temporary sing-box process + DSCP relay.
func RunSingBoxBatch(ctx context.Context, corePath string, dscp int, store *Store, policy Policy, batch []FeedNode) ([]NodeObservation, error) {
	results, err := runSingBoxOnce(ctx, corePath, dscp, store, policy, batch)
	if ctx.Err() == nil && errors.Is(err, errCoreStartup) {
		log.Print("quality: sing-box 启动异常，重新分配端口并重试本批次")
		return runSingBoxOnce(ctx, corePath, dscp, store, policy, batch)
	}
	return results, err
}

var errCoreStartup = errors.New("sing-box 启动异常")

func runSingBoxOnce(ctx context.Context, corePath string, dscp int, store *Store, policy Policy, batch []FeedNode) ([]NodeObservation, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	relay := NewRelayPool(ctx, dscp)
	defer relay.Close()
	var ports batchPorts
	defer ports.release()

	tmpDir, err := os.MkdirTemp("", "daepulse-sb-*")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	nowStr := time.Now().Format(time.RFC3339)
	results := make([]NodeObservation, len(batch))
	inbounds := make([]map[string]any, 0, len(batch))
	outbounds := []map[string]any{{"type": "direct", "tag": "direct"}}
	rules := make([]map[string]any, 0, len(batch))

	type runnable struct {
		idx  int
		node FeedNode
		port int
	}
	var runList []runnable

	for i, n := range batch {
		upstream := net.JoinHostPort(n.Server, strconv.Itoa(n.Port))
		rHost, rPort, err := relay.Add(upstream)
		if err != nil {
			results[i] = NodeObservation{Name: n.Name, Provider: n.Provider, Proto: n.Proto, ErrorKind: "RELAY", CheckedAt: nowStr}
			continue
		}
		tag := fmt.Sprintf("out_%d", i)
		ob, err := BuildSingBoxOutbound(n, tag, rHost, rPort)
		if err != nil {
			results[i] = NodeObservation{Name: n.Name, Provider: n.Provider, Proto: n.Proto, ErrorKind: "UNSUPPORTED", CheckedAt: nowStr}
			continue
		}
		lp, err := ports.reserve()
		if err != nil {
			results[i] = NodeObservation{Name: n.Name, Provider: n.Provider, Proto: n.Proto, ErrorKind: "PORT", CheckedAt: nowStr}
			continue
		}
		inTag := fmt.Sprintf("in_%d", i)
		inbounds = append(inbounds, map[string]any{
			"type":        "http",
			"tag":         inTag,
			"listen":      "127.0.0.1",
			"listen_port": lp,
		})
		outbounds = append(outbounds, ob)
		rules = append(rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": tag,
		})
		runList = append(runList, runnable{idx: i, node: n, port: lp})
	}

	if len(runList) == 0 {
		return results, nil
	}

	cfgData, err := json.Marshal(map[string]any{
		"log":       map[string]any{"level": "error", "disabled": true},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     map[string]any{"rules": rules, "final": "direct"},
	})
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgPath, cfgData, 0o600); err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, corePath, "run", "-c", cfgPath)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	ports.release()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 sing-box 失败: %w", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { _ = cmd.Process.Kill(); <-done }()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for _, item := range runList {
		for {
			conn, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", item.port), 250*time.Millisecond)
			if e == nil {
				_ = conn.Close()
				break
			}
			select {
			case <-done:
				return nil, fmt.Errorf("%w: 内核提前退出", errCoreStartup)
			case <-deadline.C:
				return nil, fmt.Errorf("%w: 监听端口超时", errCoreStartup)
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(120 * time.Millisecond):
			}
		}
	}
	excluded := map[string]bool{}
	for _, cc := range policy.ExcludedAICountries {
		excluded[strings.ToUpper(strings.TrimSpace(cc))] = true
	}

	var wg sync.WaitGroup
	for _, item := range runList {
		wg.Add(1)
		go func(r runnable) {
			defer wg.Done()
			results[r.idx] = probeSingleNode(ctx, r.node, r.port, store, excluded, nowStr, "sing-box", policy)
		}(item)
	}
	wg.Wait()
	select {
	case <-done:
		return nil, fmt.Errorf("sing-box 评测期间退出，丢弃本批次")
	default:
	}
	return results, nil
}
