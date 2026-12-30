package quality

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sliceBTLSCert(t *testing.T, dnsNames []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

var sliceBAllHosts = []string{
	"chatgpt.com",
	"api.openai.com",
	"gemini.google.com",
	"daily-cloudcode-pa.googleapis.com",
	"claude.ai",
}

func sliceBStartTLSServer(t *testing.T, handler http.Handler, dnsNames []string, roots *x509.CertPool) (*httptest.Server, *http.Client) {
	t.Helper()
	cert, pool := sliceBTLSCert(t, dnsNames)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	if roots != nil {
		pool = roots
	}
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	return srv, &http.Client{Transport: tr, Timeout: 3 * time.Second}
}

const (
	sliceBHTMLChatGPT = "<!doctype html><html><head><title>ChatGPT</title></head><body><main><button>Ask ChatGPT</button></main></body></html>"
	sliceBHTMLGemini  = "<!doctype html><html><head><title>Gemini</title></head><body><main><button>Ask Gemini</button></main></body></html>"
	sliceBHTMLClaude  = "<!doctype html><html><head><title>Claude</title></head><body><main><button>Message Claude</button></main></body></html>"
	sliceBOpenAIAuth  = `{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}`
	sliceBCloudAuth   = `{"error":{"status":"UNAUTHENTICATED","code":401}}`
	sliceBCloud404    = `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}`
)

func TestSliceBBuiltinReachabilityFixedEndpointsNoCredentialsAndAllFivePass(t *testing.T) {
	want := map[string]string{
		"ChatGPT":    "https://chatgpt.com/",
		"OpenAI":     "https://api.openai.com/v1/models",
		"Gemini":     "https://gemini.google.com/",
		"Cloud Code": "https://daily-cloudcode-pa.googleapis.com/",
		"Claude":     "https://claude.ai/",
	}
	if len(fixedBuiltinServiceSpecs) != 5 {
		t.Fatalf("expected 5 fixed specs, got %d", len(fixedBuiltinServiceSpecs))
	}
	for _, spec := range fixedBuiltinServiceSpecs {
		if spec.URL != want[spec.Name] {
			t.Fatalf("spec %s URL=%q want fixed %q", spec.Name, spec.URL, want[spec.Name])
		}
		if !strings.HasPrefix(spec.URL, "https://") || strings.Contains(spec.URL, "@") || strings.Contains(spec.URL, "?") || strings.Contains(spec.URL, "#") {
			t.Fatalf("fixed spec %s has unsafe endpoint %q", spec.Name, spec.URL)
		}
	}

	var mu sync.Mutex
	seen := map[string]int{}
	var badHeaders []string
	var active, maxActive int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&active, 1)
		for {
			prev := atomic.LoadInt32(&maxActive)
			if cur <= prev || atomic.CompareAndSwapInt32(&maxActive, prev, cur) {
				break
			}
		}
		defer atomic.AddInt32(&active, -1)
		time.Sleep(10 * time.Millisecond)

		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen[r.Host]++
		if r.Method != http.MethodGet || len(body) != 0 || r.Host == "" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
			r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("User-Agent") != "DaePulse-Reachability/1.0" {
			badHeaders = append(badHeaders, r.Method+" "+r.Host+" ua="+r.Header.Get("User-Agent"))
		}
		mu.Unlock()

		switch r.Host {
		case "chatgpt.com":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, sliceBHTMLChatGPT)
		case "api.openai.com":
			if r.URL.Path != "/v1/models" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, sliceBOpenAIAuth)
		case "gemini.google.com":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, sliceBHTMLGemini)
		case "daily-cloudcode-pa.googleapis.com":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, sliceBCloudAuth)
		case "claude.ai":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, sliceBHTMLClaude)
		default:
			http.Error(w, "unexpected host", http.StatusBadRequest)
		}
	})
	_, client := sliceBStartTLSServer(t, handler, sliceBAllHosts, nil)
	cfg := builtinProbeConfig{Timeout: 2 * time.Second, Concurrency: 2, RateInterval: 15 * time.Millisecond, Retries: 0, BodyLimit: builtinReachabilityBodyLimit}
	start := time.Now()
	report := probeBuiltinReachabilityWithClient(context.Background(), client, fixedBuiltinServiceSpecs, cfg)
	elapsed := time.Since(start)

	if !report.AllReachable || report.StreamDone {
		t.Fatalf("expected all reachable with StreamDone=false: %+v", report)
	}
	if report.Capability != BuiltinReachabilityCapabilityNote || !strings.Contains(report.Capability, "StreamDone 恒为 false") {
		t.Fatalf("capability disclosure missing: %q", report.Capability)
	}
	for _, name := range BuiltinReachabilityServices {
		r, ok := report.Services[name]
		if !ok || !r.Reachable || r.StatusCode == 0 || r.Reason != "ok" {
			t.Fatalf("service %s result wrong: %+v", name, r)
		}
		mu.Lock()
		n := seen[map[string]string{
			"ChatGPT":    "chatgpt.com",
			"OpenAI":     "api.openai.com",
			"Gemini":     "gemini.google.com",
			"Cloud Code": "daily-cloudcode-pa.googleapis.com",
			"Claude":     "claude.ai",
		}[name]]
		mu.Unlock()
		if n != 1 {
			t.Fatalf("service %s expected one request, got %d", name, n)
		}
	}
	if len(badHeaders) > 0 {
		t.Fatalf("requests carried forbidden method/body/credentials/UA: %v", badHeaders)
	}
	if maxActive > 2 {
		t.Fatalf("concurrency bound exceeded: max concurrent=%d want<=2", maxActive)
	}
	if elapsed < 50*time.Millisecond {
		t.Fatalf("rate limiter did not visibly pace requests: elapsed=%v", elapsed)
	}

	// Use actual five-service TLS responses for three peak windows and an
	// independent repeat, without making any external connections.
	pol := sliceAPolicy()
	pol.EvidenceTier = EvidenceTierBuiltinReachability
	pol.EvidenceTierConfirmed = true
	startAt := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	var score NodeScore
	for i := 0; i < 4; i++ {
		if i > 0 {
			report = probeBuiltinReachabilityWithClient(context.Background(), client, fixedBuiltinServiceSpecs, cfg)
		}
		at := startAt.Add(time.Duration(min(i, 2)) * time.Hour)
		if i == 3 {
			at = at.Add(5 * time.Minute)
		}
		obs := sliceBBuiltinObs(pol, at, sliceABinding(), "session", report)
		if i == 3 {
			score.ApplyAIRecheck(&obs)
		} else if i == 0 {
			score = ApplyObservation(nil, obs, pol)
		} else {
			score = ApplyObservation(&score, obs, pol)
		}
		score.RefreshEvidenceWithPolicy(at, pol)
		if a := score.Evidence["ai_service"]; a.Windows != min(i+1, 3) || (i >= 2 && (!a.Ready || !a.Peak)) {
			t.Fatalf("round %d: %+v", i, a)
		}
	}
	if score.AIRepeat != "passed" || !BuiltinReachabilityAllPassing(score.BuiltinRepeatChecks) {
		t.Fatal("formal repeat failed")
	}

	checks := map[string]bool{}
	for name, r := range report.Services {
		checks[name] = r.Reachable
	}
	if !BuiltinReachabilityAllPassing(checks) {
		t.Fatal("all five passing checks must satisfy BuiltinReachabilityAllPassing")
	}
	checks["Extra"] = true
	if BuiltinReachabilityAllPassing(checks) {
		t.Fatal("extra service name must fail closed")
	}
	delete(checks, "Extra")
	checks["Claude"] = false
	if BuiltinReachabilityAllPassing(checks) {
		t.Fatal("any failing service must fail BuiltinReachabilityAllPassing")
	}

	// Cloning must never allow a forged StreamDone=true to escape.
	forged := *report
	forged.StreamDone = true
	if cloneBuiltinReport(&forged).StreamDone {
		t.Fatal("cloneBuiltinReport must force StreamDone=false")
	}
	if report.StreamDone {
		t.Fatal("built-in report must never claim StreamDone")
	}
}

func sliceBDoRequest(t *testing.T, handler http.Handler, spec builtinServiceSpec, mutate func(*builtinProbeConfig)) BuiltinServiceResult {
	t.Helper()
	_, client := sliceBStartTLSServer(t, handler, sliceBAllHosts, nil)
	cfg := builtinProbeConfig{Timeout: 2 * time.Second, Concurrency: 1, Retries: 0, BodyLimit: builtinReachabilityBodyLimit}
	if mutate != nil {
		mutate(&cfg)
	}
	res, _ := doBuiltinRequest(context.Background(), client, spec, cfg)
	return res
}

func TestSliceBBuiltinReachabilityRejectsErrorChallengeGeo4514295xxRedirectAndTruncation(t *testing.T) {
	chatGPT := fixedBuiltinServiceSpecs[0]
	writeHTML := func(code int, body string, headers map[string]string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		})
	}
	cases := []struct {
		name       string
		handler    http.Handler
		mutate     func(*builtinProbeConfig)
		wantReason string
	}{
		{name: "429_rate_limited", handler: writeHTML(429, sliceBHTMLChatGPT, nil), wantReason: "rate_limited"},
		{name: "451_region_blocked", handler: writeHTML(451, sliceBHTMLChatGPT, nil), wantReason: "region_blocked"},
		{name: "500_upstream_error", handler: writeHTML(500, "internal error", nil), wantReason: "upstream_error"},
		{name: "503_upstream_error", handler: writeHTML(503, sliceBHTMLChatGPT, nil), wantReason: "upstream_error"},
		{name: "3xx_redirect_rejected_no_follow", handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://evil.example/steal")
			w.WriteHeader(http.StatusFound)
		}), wantReason: "redirect_rejected"},
		{name: "cf_mitigated_header", handler: writeHTML(200, sliceBHTMLChatGPT, map[string]string{"cf-mitigated": "challenge"}), wantReason: "waf_challenge"},
		{name: "cf_chl_header", handler: writeHTML(200, sliceBHTMLChatGPT, map[string]string{"cf-chl-bypass": "1"}), wantReason: "waf_challenge"},
		{name: "challenge_html_body", handler: writeHTML(200, "<!doctype html><html><head></head><body>Just a moment... checking your browser chatgpt</body></html>", nil), wantReason: "waf_challenge"},
		{name: "region_block_html_body", handler: writeHTML(200, "<!doctype html><html><head></head><body>ChatGPT not available in your country</body></html>", nil), wantReason: "region_blocked"},
		{name: "unexpected_html_error_page", handler: writeHTML(200, "<!doctype html><html><head></head><body>Service maintenance</body></html>", nil), wantReason: "unexpected_response"},
		{name: "truncated_missing_closing_html", handler: writeHTML(200, "<!doctype html><html><head></head><body>chatgpt", nil), wantReason: "truncated_response"},
		{name: "unparseable_non_html_prefix", handler: writeHTML(200, "not html chatgpt </html>", nil), wantReason: "unparseable_response"},
		{name: "html_service_json_content_type", handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"chatgpt":true}`)
		}), wantReason: "unexpected_content_type"},
		{name: "empty_body", handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(200)
		}), wantReason: "empty_response"},
		{name: "content_length_mismatch_truncated", handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("test server cannot hijack")
				return
			}
			conn, buf, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 4096\r\n\r\n<!doctype html><html><head></head><body>chatgpt</body></html>")
			_ = buf.Flush()
		}), wantReason: "truncated_response"},
		{name: "body_too_large_decompressed_limit", handler: writeHTML(200, "<!doctype html><html><head></head><body>"+strings.Repeat("chatgpt ", 80)+"</body></html>", nil), mutate: func(c *builtinProbeConfig) { c.BodyLimit = 128 }, wantReason: "body_too_large"},
		{name: "timeout_bounded", handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(300 * time.Millisecond):
			}
		}), mutate: func(c *builtinProbeConfig) { c.Timeout = 40 * time.Millisecond }, wantReason: "timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := sliceBDoRequest(t, tc.handler, chatGPT, tc.mutate)
			if res.Reachable {
				t.Fatalf("response must be rejected: %+v", res)
			}
			if res.Reason != tc.wantReason {
				t.Fatalf("reason=%q want=%q result=%+v", res.Reason, tc.wantReason, res)
			}
		})
	}

	// Redirect must not issue a second cross-origin request.
	var requests int32
	redirectHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		w.Header().Set("Location", "https://example.org/elsewhere")
		w.WriteHeader(http.StatusMovedPermanently)
	})
	res := sliceBDoRequest(t, redirectHandler, chatGPT, nil)
	if res.Reachable || res.Reason != "redirect_rejected" || atomic.LoadInt32(&requests) != 1 {
		t.Fatalf("redirect must be rejected without following: res=%+v requests=%d", res, requests)
	}
}

func TestSliceBBuiltinReachabilityPerServiceAllowlistsNotStatusOnly(t *testing.T) {
	openAISpec := fixedBuiltinServiceSpecs[1]
	cloudSpec := fixedBuiltinServiceSpecs[3]

	// Explicit structured allowlists: status code alone is never sufficient.
	openAIJSON := func(code int, body string) BuiltinServiceResult {
		return sliceBDoRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}), openAISpec, nil)
	}
	if r := openAIJSON(401, sliceBOpenAIAuth); !r.Reachable || r.Reason != "ok" {
		t.Fatalf("openai structured auth rejection must be allowed: %+v", r)
	}
	if r := openAIJSON(401, `{"error":{"type":"other","message":"not an auth shape"}}`); r.Reachable || r.Reason != "unexpected_response" {
		t.Fatalf("openai 401 alone must not be allowed: %+v", r)
	}
	if r := openAIJSON(401, `not-json`); r.Reachable || r.Reason != "unparseable_response" {
		t.Fatalf("openai invalid JSON must fail: %+v", r)
	}
	if r := openAIJSON(200, `{"object":"list","data":[]}`); !r.Reachable {
		t.Fatalf("openai 200 list allowlist failed: %+v", r)
	}
	if r := openAIJSON(200, `{"object":"not-list","data":[]}`); r.Reachable || r.Reason != "unexpected_response" {
		t.Fatalf("openai unknown 200 shape must fail: %+v", r)
	}

	cloudJSON := func(code int, body string) BuiltinServiceResult {
		return sliceBDoRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}), cloudSpec, nil)
	}
	if r := cloudJSON(404, sliceBCloud404); r.Reachable {
		t.Fatalf("cloud code structured 404 must fail: %+v", r)
	}
	if r := cloudJSON(404, `{"error":{"code":404,"status":"OTHER","message":"x"}}`); r.Reachable || r.Reason != "unexpected_response" {
		t.Fatalf("cloud code 404 alone must not be allowed: %+v", r)
	}
	if r := cloudJSON(401, `{"error":{"status":"UNAUTHENTICATED","code":401}}`); !r.Reachable {
		t.Fatalf("cloud code structured 401 allowlist failed: %+v", r)
	}
	if r := cloudJSON(401, `{"ok":true}`); r.Reachable || r.Reason != "unexpected_response" {
		t.Fatalf("cloud code 401 without error allowlist must fail: %+v", r)
	}
	if r := cloudJSON(200, `{"ok":true}`); !r.Reachable {
		t.Fatalf("cloud code non-empty 200 JSON allowlist failed: %+v", r)
	}
	if r := cloudJSON(200, `{}`); r.Reachable || r.Reason != "unexpected_response" {
		t.Fatalf("cloud code empty object must fail: %+v", r)
	}
	// Direct HTML validator checks for the other services.
	gValidator := validateBuiltinHTML([]string{"gemini"})
	if ok, reason := gValidator(200, http.Header{"Content-Type": []string{"text/html"}}, []byte("<!doctype html><html><head><title>Gemini</title></head><body><button>Ask <span>Gemini</span></button></body></html>"), "text/html"); !ok {
		t.Fatalf("gemini allowlist failed: %s", reason)
	}
	if ok, reason := gValidator(200, http.Header{"Content-Type": []string{"text/html"}}, []byte("<!doctype html><html><head><title>Other</title></head><body>Other</body></html>"), "text/html"); ok || reason != "unexpected_response" {
		t.Fatalf("gemini unknown HTML page must fail: ok=%v reason=%q", ok, reason)
	}
	cValidator := validateBuiltinHTML([]string{"claude", "anthropic"})
	if ok, reason := cValidator(200, http.Header{"Content-Type": []string{"text/html"}}, []byte("<!doctype html><html><head><title>Claude</title></head><body><a href='/chat'>Message Claude</a></body></html>"), "text/html"); !ok {
		t.Fatalf("claude allowlist failed: %s", reason)
	}
	if ok, reason := cValidator(200, http.Header{"Content-Type": []string{"text/html"}}, []byte("<!doctype html><html><head><title>Claude</title></head><body>Claude truncated"), "text/html"); ok || reason != "truncated_response" {
		t.Fatalf("claude truncated HTML must fail: ok=%v reason=%q", ok, reason)
	}
}

func TestSliceBBuiltinReachabilityVerifiesTLSAndHostname(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, sliceBHTMLChatGPT)
	})
	// Cert valid only for chatgpt.com.
	_, client := sliceBStartTLSServer(t, handler, []string{"chatgpt.com"}, nil)
	res, _ := doBuiltinRequest(context.Background(), client, fixedBuiltinServiceSpecs[0], builtinProbeConfig{Timeout: 2 * time.Second, BodyLimit: builtinReachabilityBodyLimit})
	if !res.Reachable {
		t.Fatalf("valid TLS cert/hostname should pass: %+v", res)
	}
	// Same trusted cert but wrong hostname for api.openai.com must fail TLS.
	badHost, _ := doBuiltinRequest(context.Background(), client, fixedBuiltinServiceSpecs[1], builtinProbeConfig{Timeout: 2 * time.Second, BodyLimit: builtinReachabilityBodyLimit})
	if badHost.Reachable || badHost.Reason != "tls_error" {
		t.Fatalf("hostname mismatch must fail TLS verification: %+v", badHost)
	}
	// Untrusted root pool must fail certificate verification.
	untrusted, untrustedClient := sliceBStartTLSServer(t, handler, []string{"chatgpt.com"}, x509.NewCertPool())
	_ = untrusted
	badRoot, _ := doBuiltinRequest(context.Background(), untrustedClient, fixedBuiltinServiceSpecs[0], builtinProbeConfig{Timeout: 2 * time.Second, BodyLimit: builtinReachabilityBodyLimit})
	if badRoot.Reachable || badRoot.Reason != "tls_error" {
		t.Fatalf("untrusted certificate must fail TLS verification: %+v", badRoot)
	}
}

func TestSliceBBuiltinReachabilityRetriesBounded(t *testing.T) {
	var attempts int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n == 1 {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, sliceBHTMLChatGPT)
	})
	_, client := sliceBStartTLSServer(t, handler, sliceBAllHosts, nil)
	cfg := builtinProbeConfig{Timeout: 2 * time.Second, Concurrency: 1, Retries: 1, RateInterval: 0, BodyLimit: builtinReachabilityBodyLimit}
	report := probeBuiltinReachabilityWithClient(context.Background(), client, fixedBuiltinServiceSpecs[:1], cfg)
	if r := report.Services["ChatGPT"]; !r.Reachable || r.Reason != "ok" {
		t.Fatalf("retry should recover first transient network failure: %+v", r)
	}
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("retry attempts=%d want exactly 2 (1 retry)", got)
	}
	if report.StreamDone || report.AllReachable {
		t.Fatalf("single-service probe report must have StreamDone=false and AllReachable=false: %+v", report)
	}
}

func sliceBBuiltinReport(at time.Time, failName, failReason string) *BuiltinReachabilityReport {
	services := map[string]BuiltinServiceResult{}
	for _, name := range BuiltinReachabilityServices {
		services[name] = BuiltinServiceResult{Name: name, Reachable: true, StatusCode: 200, MS: 120, Reason: "ok"}
	}
	if failName != "" {
		services[failName] = BuiltinServiceResult{Name: failName, Reachable: false, Reason: failReason}
	}
	return newBuiltinReport(at, services)
}

func sliceBBuiltinObs(pol Policy, at time.Time, binding, token string, report *BuiltinReachabilityReport) NodeObservation {
	checks := map[string]bool{}
	details := map[string]ProbeDetail{}
	for _, name := range BuiltinReachabilityServices {
		r := report.Services[name]
		checks[name] = r.Reachable
		details[name] = ProbeDetail{Code: r.StatusCode, MS: r.MS}
	}
	return NodeObservation{
		Name: "candidate", Alive: true, LatencyMS: 180, P95MS: 400,
		AIReady: report.AllReachable, StreamReady: true, ExitHash: "E1",
		CountryCF: "US", CountryIPInfo: "US", ASN: "AS1",
		CheckedAt: at.Format(time.RFC3339), Binding: binding, HistoryBinding: token,
		BusinessObserved: true, Business: summarizeBuiltinBusiness(report, at, pol, binding),
		BuiltinReachability: report, Checks: checks, Details: details,
	}
}

func TestSliceBBuiltinEndToEndThreeWindowsAndRepeatRequiresFiveServices(t *testing.T) {
	pol := sliceAPolicy()
	pol.EvidenceTier = EvidenceTierBuiltinReachability
	pol.EvidenceTierConfirmed = true
	binding := sliceABinding()
	token := "session-builtin"
	// 19:30, 20:30, 21:30 Asia/Shanghai on the same day (within 72h, peak).
	t1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	t3 := t2.Add(time.Hour)
	var n NodeScore
	for i, at := range []time.Time{t1, t2, t3} {
		report := sliceBBuiltinReport(at, "", "")
		obs := sliceBBuiltinObs(pol, at, binding, token, report)
		if i == 0 {
			n = ApplyObservation(nil, obs, pol)
		} else {
			n = ApplyObservation(&n, obs, pol)
		}
	}
	n.RefreshEvidenceWithPolicy(t3, pol)
	if n.EvidenceTier != EvidenceTierBuiltinReachability {
		t.Fatalf("evidence tier=%q", n.EvidenceTier)
	}
	if n.BuiltinReachability == nil || !n.BuiltinReachability.AllReachable || n.BuiltinReachability.StreamDone {
		t.Fatalf("builtin report state wrong: %+v", n.BuiltinReachability)
	}
	a := n.Evidence["ai_service"]
	if !a.Ready || a.Windows != 3 || !a.Peak || a.P95 <= 0 {
		t.Fatalf("builtin tier should become ready after 3 peak windows: %+v business=%+v", a, n.Business["ai_service"])
	}
	if len(n.Business["ai_service"]) != 3 || n.Business["ai_service"][0].EvidenceTier != EvidenceTierBuiltinReachability || n.Business["ai_service"][0].ProbeRules != BuiltinReachabilityProbeRules {
		t.Fatalf("builtin windows provenance wrong: %+v", n.Business["ai_service"])
	}
	if !BuiltinReachabilityAllPassing(n.Checks) {
		t.Fatalf("initial checks wrong: %+v", n.Checks)
	}

	// Same-round repeat must pass only when all five pass again and never
	// claims StreamDone.
	rep := sliceBBuiltinObs(pol, t3.Add(5*time.Minute), binding, token, sliceBBuiltinReport(t3.Add(5*time.Minute), "", ""))
	if got := repeatStatus(n, rep); got != "passed" {
		t.Fatalf("clean same-round builtin repeat status=%q", got)
	}
	partial := rep
	partial.Checks = map[string]bool{"ChatGPT": true, "OpenAI": true, "Gemini": true, "Cloud Code": true, "Claude": false}
	if got := repeatStatus(n, partial); got != "failed" {
		t.Fatalf("partial builtin repeat must fail: %q", got)
	}
	forged := rep
	forged.BuiltinReachability = sliceBBuiltinReport(t3, "", "")
	forged.BuiltinReachability.StreamDone = true
	if got := repeatStatus(n, forged); got != "failed" {
		t.Fatalf("forged StreamDone=true repeat must fail: %q", got)
	}
	missing := rep
	missing.BuiltinReachability = nil
	if got := repeatStatus(n, missing); got != "failed" {
		t.Fatalf("missing builtin report repeat must fail: %q", got)
	}

	// A failed round records an honest failure window, not a streaming success.
	failed := sliceBBuiltinObs(pol, t3.Add(2*time.Hour), binding, token, sliceBBuiltinReport(t3.Add(2*time.Hour), "Claude", "waf_challenge"))
	n2 := ApplyObservation(&n, failed, pol)
	n2.RefreshEvidenceWithPolicy(t3.Add(2*time.Hour), pol)
	last := n2.Business["ai_service"][len(n2.Business["ai_service"])-1]
	if last.Status == "ok" || last.Target != "Claude" || n2.Evidence["ai_service"].Ready {
		t.Fatalf("failed builtin round must not count as ok: window=%+v a=%+v", last, n2.Evidence["ai_service"])
	}
}

func TestSliceBBuiltinAndMonitorWindowsCannotBeSplicedOrActivatedByTierSwitch(t *testing.T) {
	monitorPol := sliceAPolicy()
	builtinPol := sliceAPolicy()
	builtinPol.EvidenceTier = EvidenceTierBuiltinReachability
	builtinPol.EvidenceTierConfirmed = true
	binding := sliceABinding()
	token := "session-tier-isolation"
	t1 := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	t3 := t2.Add(time.Hour)

	// Build a fully ready monitor score (3 windows) using the existing helper.
	healthy := healthyChecks()
	var mon NodeScore
	for i, at := range []time.Time{t1, t2, t3} {
		obs := sliceAObs(at, healthy, "E1", binding, token, true, true)
		if i == 0 {
			mon = ApplyObservation(nil, obs, monitorPol)
		} else {
			mon = ApplyObservation(&mon, obs, monitorPol)
		}
	}
	mon.RefreshEvidenceWithPolicy(t3, monitorPol)
	if !mon.Evidence["ai_service"].Ready || mon.Evidence["ai_service"].Windows != 3 || len(mon.Business["ai_service"]) != 3 {
		t.Fatalf("monitor fixture not ready: %+v windows=%d", mon.Evidence["ai_service"], len(mon.Business["ai_service"]))
	}
	// Switching policy to builtin must not activate old monitor votes.
	mon.RefreshEvidenceWithPolicy(t3, builtinPol)
	if mon.Evidence["ai_service"].Ready || mon.Evidence["ai_service"].Windows != 0 {
		t.Fatalf("builtin policy must reject monitor windows: %+v", mon.Evidence["ai_service"])
	}
	// Feeding a simulated monitor round into builtin policy must drop prior
	// monitor windows and never merge into builtin history.
	obsMon := sliceAObs(t3.Add(time.Minute), healthy, "E1", binding, token, true, true)
	switched := ApplyObservation(&mon, obsMon, builtinPol)
	switched.RefreshEvidenceWithPolicy(t3.Add(time.Minute), builtinPol)
	if switched.BusinessReady || len(switched.Business["ai_service"]) != 0 {
		t.Fatalf("builtin tier must never accept monitor windows: ready=%v business=%+v", switched.BusinessReady, switched.Business["ai_service"])
	}

	// Build a builtin score, then switch to monitor and feed a monitor round;
	// prior builtin windows must not become votes.
	var bi NodeScore
	for i, at := range []time.Time{t1, t2, t3} {
		obs := sliceBBuiltinObs(builtinPol, at, binding, token, sliceBBuiltinReport(at, "", ""))
		if i == 0 {
			bi = ApplyObservation(nil, obs, builtinPol)
		} else {
			bi = ApplyObservation(&bi, obs, builtinPol)
		}
	}
	bi.RefreshEvidenceWithPolicy(t3, monitorPol)
	if bi.Evidence["ai_service"].Ready || bi.Evidence["ai_service"].Windows != 0 {
		t.Fatalf("monitor policy must reject builtin windows: %+v", bi.Evidence["ai_service"])
	}
	obsMonitor := sliceAObs(t3.Add(time.Minute), healthy, "E1", binding, token, true, true)
	switched2 := ApplyObservation(&bi, obsMonitor, monitorPol)
	switched2.RefreshEvidenceWithPolicy(t3.Add(time.Minute), monitorPol)
	if len(switched2.Business["ai_service"]) != 1 || switched2.Evidence["ai_service"].Windows != 1 {
		t.Fatalf("tier switch must start fresh, got windows=%d business=%+v", switched2.Evidence["ai_service"].Windows, switched2.Business["ai_service"])
	}
}

func TestSliceBProbeRulesAndCapabilityNotesHonest(t *testing.T) {
	if ProbeRulesForTier(EvidenceTierMonitorStreaming) != BusinessProbeRules || ProbeRulesForTier(EvidenceTierBuiltinReachability) != BuiltinReachabilityProbeRules || BusinessProbeRules == BuiltinReachabilityProbeRules {
		t.Fatal("probe rules must be distinct per tier")
	}
	if !strings.Contains(EvidenceCapabilityNote(EvidenceTierBuiltinReachability), "匿名可达") || !strings.Contains(EvidenceCapabilityNote(EvidenceTierBuiltinReachability), "StreamDone 恒为 false") {
		t.Fatalf("builtin capability note not honest: %s", EvidenceCapabilityNote(EvidenceTierBuiltinReachability))
	}
	unknown := Policy{Timezone: "Asia/Shanghai", EvidenceTier: "made_up"}
	tier, warn := ResolveEvidenceTier(unknown)
	if tier != EvidenceTierMonitorStreaming || !strings.Contains(warn, "auto-publish is blocked") {
		t.Fatalf("unknown tier must fail closed with blocking warning: tier=%q warn=%q", tier, warn)
	}
	if !strings.Contains(EvidenceCapabilityNote(EvidenceTierMonitorStreaming), "daepulse-monitor") {
		t.Fatalf("monitor capability note must mention monitor dependency: %s", EvidenceCapabilityNote(EvidenceTierMonitorStreaming))
	}
	base := sliceAPolicy()
	base.EvidenceTier = EvidenceTierBuiltinReachability
	if tier, warn := ResolveEvidenceTier(base); tier != EvidenceTierBuiltinReachability || !strings.Contains(warn, "requires explicit admin acknowledgement") {
		t.Fatalf("unconfirmed builtin must warn/block auto publish: tier=%q warn=%q", tier, warn)
	}
	base.EvidenceTierConfirmed = true
	if tier, warn := ResolveEvidenceTier(base); tier != EvidenceTierBuiltinReachability || !strings.Contains(warn, "StreamDone=false") {
		t.Fatalf("confirmed builtin must retain honest weaker-evidence warning: tier=%q warn=%q", tier, warn)
	}
}
