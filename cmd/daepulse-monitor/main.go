// Opt-in, local business-test companion. Never started by the dashboard.
// Operators supply authorised test endpoints and limited test accounts.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type target struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Marker  string            `json:"marker"`
	End     string            `json:"end"`
	SHA     string            `json:"sha256"`
}
type plan struct {
	Binding string            `json:"binding"`
	Targets map[string]target `json:"targets"`
}
type result struct {
	Outcome string `json:"outcome"`
	First   int64  `json:"first_ms"`
	Total   int64  `json:"total_ms"`
	Done    bool   `json:"stream_done"`
}

func ai(name string) bool {
	switch name {
	case "ChatGPT", "OpenAI", "Claude", "Gemini", "Cloud Code":
		return true
	}
	return false
}
func valid(name string, t target) bool {
	u, err := url.Parse(t.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	switch name {
	case "range", "checksum", "segment":
		d, err := hex.DecodeString(t.SHA)
		return err == nil && len(d) == 32 && (name != "range" || t.Headers["Range"] != "")
	case "web", "login", "manifest":
		return t.Marker != ""
	default:
		return ai(name) && t.Marker != "" && t.End != "" && t.End != t.Marker && t.Body != "" && len(t.Headers) > 0
	}
}

func request(ctx context.Context, c *http.Client, name string, t target) result {
	unknown := result{Outcome: "unknown"}
	if !valid(name, t) {
		return unknown
	}
	method := "GET"
	if t.Body != "" {
		method = "POST"
	}
	r, err := http.NewRequestWithContext(ctx, method, t.URL, strings.NewReader(t.Body))
	if err != nil {
		return unknown
	}
	for k, v := range t.Headers {
		r.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := c.Do(r)
	if err != nil {
		if ctx.Err() == nil && os.IsTimeout(err) {
			return result{Outcome: "timeout"}
		}
		return unknown
	}
	defer resp.Body.Close()
	expected := 200
	if name == "range" {
		expected = 206
	}
	if resp.StatusCode != expected {
		return unknown
	}
	if name == "range" && !strings.HasPrefix(resp.Header.Get("Content-Range"), "bytes ") {
		return unknown
	}
	const limit = 512 * 1024
	// Require positive content and an explicit terminal event, not HTTP headers.
	var body bytes.Buffer
	first := int64(0)
	buf := make([]byte, 8192)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if body.Len()+n > limit {
				return unknown
			}
			body.Write(buf[:n])
			if first == 0 && (t.Marker == "" || bytes.Contains(body.Bytes(), []byte(t.Marker))) {
				first = max(1, time.Since(start).Milliseconds())
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			if ctx.Err() == nil && first > 0 {
				return result{Outcome: "interrupted"}
			}
			return unknown
		}
	}
	if body.Len() == 0 || first == 0 {
		return unknown
	}
	if ai(name) {
		if typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || typ != "text/event-stream" {
			return unknown
		}
		seen, done := false, false
		for _, line := range strings.Split(body.String(), "\n") {
			value, isData := strings.CutPrefix(line, "data:")
			if !isData {
				continue
			}
			if strings.Contains(value, t.End) {
				done = seen
				break
			}
			if strings.Contains(value, t.Marker) {
				seen = true
			}
		}
		if !done {
			return result{Outcome: "interrupted"}
		}
	}
	if t.SHA != "" && !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(body.Bytes())), t.SHA) {
		return unknown
	}
	return result{"ok", first, max(first, time.Since(start).Milliseconds()), ai(name)}
}

func exit(ctx context.Context, c *http.Client) string {
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/cdn-cgi/trace", nil)
	r, e := c.Do(req)
	if e != nil {
		return ""
	}
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 4096))
	if e != nil || r.StatusCode != 200 {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if s, ok := strings.CutPrefix(line, "ip="); ok {
			if ip, e := netip.ParseAddr(strings.TrimSpace(s)); e == nil {
				return ip.String()
			}
		}
	}
	return ""
}

func (p plan) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var ch struct {
		Nonce   string `json:"nonce"`
		Binding string `json:"binding"`
		Port    int    `json:"proxy_port"`
	}
	if r.Method != "POST" || r.URL.Path != "/v1/measure" || json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&ch) != nil || len(ch.Nonce) != 32 || ch.Binding != p.Binding || ch.Port < 1024 || ch.Port > 65535 {
		w.WriteHeader(400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 23*time.Second)
	defer cancel()
	proxy, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", ch.Port))
	c := &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true, TLSHandshakeTimeout: 6 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	before := exit(ctx, c)
	if before == "" {
		w.WriteHeader(503)
		return
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	checks := map[string]result{}
	for name, t := range p.Targets {
		wg.Add(1)
		go func() { defer wg.Done(); res := request(ctx, c, name, t); mu.Lock(); checks[name] = res; mu.Unlock() }()
	}
	wg.Wait()
	if after := exit(ctx, c); after != before {
		w.WriteHeader(503)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"nonce": ch.Nonce, "control_ok": true, "exit_ip": before, "checks": checks})
}

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("usage: daepulse-monitor QUALITY_DIR PRIVATE_PLAN.json")
	}
	st, err := os.Lstat(os.Args[2])
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 65536 {
		return fmt.Errorf("expected private plan (0600)")
	}
	dir, err := os.Lstat(os.Args[1])
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("expected private directory (0700)")
	}
	raw, err := os.ReadFile(os.Args[2])
	var p plan
	if err != nil || json.Unmarshal(raw, &p) != nil || len(p.Targets) == 0 {
		return fmt.Errorf("invalid plan")
	}
	if b, err := hex.DecodeString(p.Binding); err != nil || len(b) != 32 {
		return fmt.Errorf("invalid binding")
	}
	for name, t := range p.Targets {
		if !valid(name, t) {
			return fmt.Errorf("invalid target")
		}
	}
	path := filepath.Join(os.Args[1], "monitor-"+p.Binding[:16]+".sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	srv := http.Server{Handler: p, ReadTimeout: 3 * time.Second, WriteTimeout: 25 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if e := srv.Serve(ln); e != http.ErrServerClosed {
		return e
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
