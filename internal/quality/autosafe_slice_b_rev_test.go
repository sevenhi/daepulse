package quality

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

func TestSliceBBuiltinProbeRejectsFalsePositiveCounterexamplesIndividually(t *testing.T) {
	gem := validateBuiltinHTML([]string{"gemini"})
	cla := validateBuiltinHTML([]string{"claude", "anthropic"})
	htmlHeader := http.Header{"Content-Type": []string{"text/html"}}
	jsonHeader := http.Header{"Content-Type": []string{"application/json"}}

	type counterexample struct {
		name      string
		service   string
		validator func(int, http.Header, []byte, string) (bool, string)
		code      int
		header    http.Header
		mediaType string
		body      string
	}
	cases := []counterexample{
		{
			name: "gemini 200 access denied with brand word", service: "Gemini", validator: gem, code: 200, header: htmlHeader, mediaType: "text/html",
			body: `<!doctype html><html><head><title>Gemini</title></head><body>Access denied - Gemini</body></html>`,
		},
		{
			name: "gemini 200 captcha with brand word", service: "Gemini", validator: gem, code: 200, header: htmlHeader, mediaType: "text/html",
			body: `<!doctype html><html><head><title>Gemini</title></head><body>Please complete the CAPTCHA to continue to Gemini</body></html>`,
		},
		{
			name: "claude 200 access denied", service: "Claude", validator: cla, code: 200, header: htmlHeader, mediaType: "text/html",
			body: `<!doctype html><html><head><title>Claude</title></head><body>Access denied. Claude requires JavaScript.</body></html>`,
		},
		{
			name: "claude 200 blocked marker", service: "Claude", validator: cla, code: 200, header: htmlHeader, mediaType: "text/html",
			body: `<!doctype html><html><head><title>Claude</title></head><body>Request blocked by Claude security</body></html>`,
		},
		{
			name: "gemini 200 region marker", service: "Gemini", validator: gem, code: 200, header: htmlHeader, mediaType: "text/html",
			body: `<!doctype html><html><head><title>Gemini</title></head><body>Gemini unsupported_country_region_territory</body></html>`,
		},
		{
			name: "gemini 200 brand only in body no title structure", service: "Gemini", validator: gem, code: 200, header: htmlHeader, mediaType: "text/html",
			body: `<!doctype html><html><head><title>Just a moment...</title></head><body>Ask Gemini</body></html>`,
		},
		{
			name: "openai 401 invalid_request_error with unsupported region code", service: "OpenAI", validator: validateBuiltinOpenAI, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"unsupported_country_region_territory"}}`,
		},
		{
			name: "openai 401 invalid_request_error with region message", service: "OpenAI", validator: validateBuiltinOpenAI, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"message":"Unsupported country, region, or territory","type":"invalid_request_error","code":"invalid_api_key"}}`,
		},
		{
			name: "openai 401 access denied alongside auth code", service: "OpenAI", validator: validateBuiltinOpenAI, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"message":"Access denied","type":"invalid_request_error","code":"api_key_invalid"}}`,
		},
		{
			name: "openai 401 permission denied alongside auth code", service: "OpenAI", validator: validateBuiltinOpenAI, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"message":"Permission denied","type":"authentication_error","code":"invalid_api_key"}}`,
		},
		{
			name: "openai 401 captcha challenge alongside auth code", service: "OpenAI", validator: validateBuiltinOpenAI, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"message":"CAPTCHA required","type":"invalid_request_error","code":"invalid_api_key"}}`,
		},
		{
			name: "openai 401 contradictory extra field", service: "OpenAI", validator: validateBuiltinOpenAI, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"},"status":"ok"}`,
		},
		{
			name: "openai 401 non-auth error type", service: "OpenAI", validator: validateBuiltinOpenAI, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"message":"Incorrect API key provided","type":"server_error","code":"invalid_api_key"}}`,
		},
		{
			name: "openai 200 non-empty error object", service: "OpenAI", validator: validateBuiltinOpenAI, code: 200, header: jsonHeader, mediaType: "application/json",
			body: `{"object":"list","data":[],"error":{"message":"Access denied"}}`,
		},
		{
			name: "openai 200 extra contradictory field", service: "OpenAI", validator: validateBuiltinOpenAI, code: 200, header: jsonHeader, mediaType: "application/json",
			body: `{"object":"list","data":[],"message":"captcha"}`,
		},
		{
			name: "cloudcode 200 non-empty error object with ok", service: "Cloud Code", validator: validateBuiltinCloudCode, code: 200, header: jsonHeader, mediaType: "application/json",
			body: `{"ok":true,"error":{"message":"Access denied"}}`,
		},
		{
			name: "cloudcode 200 non-empty error object without marker", service: "Cloud Code", validator: validateBuiltinCloudCode, code: 200, header: jsonHeader, mediaType: "application/json",
			body: `{"ok":true,"error":{"message":"something failed"}}`,
		},
		{
			name: "cloudcode 200 non-empty error code with positive status", service: "Cloud Code", validator: validateBuiltinCloudCode, code: 200, header: jsonHeader, mediaType: "application/json",
			body: `{"status":"ok","error":{"code":403}}`,
		},
		{
			name: "cloudcode 401 permission denied", service: "Cloud Code", validator: validateBuiltinCloudCode, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"code":401,"message":"denied","status":"PERMISSION_DENIED"}}`,
		},
		{
			name: "cloudcode 401 unauthenticated with forbidden marker", service: "Cloud Code", validator: validateBuiltinCloudCode, code: 401, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"code":401,"message":"Request blocked","status":"UNAUTHENTICATED"}}`,
		},
		{
			name: "cloudcode 404 not found with region marker", service: "Cloud Code", validator: validateBuiltinCloudCode, code: 404, header: jsonHeader, mediaType: "application/json",
			body: `{"error":{"code":404,"message":"unsupported_country_region_territory","status":"NOT_FOUND"}}`,
		},
		{
			name: "cloudcode 200 region status", service: "Cloud Code", validator: validateBuiltinCloudCode, code: 200, header: jsonHeader, mediaType: "application/json",
			body: `{"status":"region_blocked"}`,
		},
		{
			name: "cloudcode 200 captcha marker alongside healthy", service: "Cloud Code", validator: validateBuiltinCloudCode, code: 200, header: jsonHeader, mediaType: "application/json",
			body: `{"status":"healthy","message":"captcha required"}`,
		},
	}

	pol := sliceAPolicy()
	pol.EvidenceTier = EvidenceTierBuiltinReachability
	pol.EvidenceTierConfirmed = true
	binding := sliceABinding()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := tc.validator(tc.code, tc.header, []byte(tc.body), tc.mediaType)
			if ok || reason == "" {
				t.Fatalf("counterexample must be rejected: ok=%v reason=%q body=%s", ok, reason, tc.body)
			}
			// A rejected service must never produce an ok window or count toward
			// the three-window readiness requirement.
			report := sliceBBuiltinReport(now, tc.service, reason)
			if report.AllReachable {
				t.Fatalf("report must not be all-reachable with rejected %s", tc.service)
			}
			ns := NodeScore{
				Name: "counterexample", Alive: true, Binding: binding, HistoryBinding: "token-counterexample",
				LastCheckedAt: now.Format(time.RFC3339), ExitHash: "E1",
				CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", AIReady: true, AIStreak: 3,
				Business: summarizeBuiltinBusiness(report, now, pol, binding),
			}
			for _, w := range ns.Business["ai_service"] {
				if w.Status == "ok" {
					t.Fatalf("rejected service produced an ok business window: %+v", w)
				}
			}
			ns.RefreshEvidenceWithPolicy(now, pol)
			if ns.Evidence["ai_service"].Windows != 0 {
				t.Fatalf("rejected service counted toward windows: %+v business=%+v", ns.Evidence["ai_service"], ns.Business["ai_service"])
			}
		})
	}

	// Positive controls ensure strict validation did not break valid responses.
	if ok, reason := gem(200, htmlHeader, []byte(sliceBHTMLGemini), "text/html"); !ok {
		t.Fatalf("valid gemini fixture rejected: %s", reason)
	}
	if ok, reason := cla(200, htmlHeader, []byte(sliceBHTMLClaude), "text/html"); !ok {
		t.Fatalf("valid claude fixture rejected: %s", reason)
	}
	if ok, reason := validateBuiltinOpenAI(401, jsonHeader, []byte(sliceBOpenAIAuth), "application/json"); !ok {
		t.Fatalf("valid openai auth rejection rejected: %s", reason)
	}
	if ok, reason := validateBuiltinOpenAI(200, jsonHeader, []byte(`{"object":"list","data":[]}`), "application/json"); !ok {
		t.Fatalf("valid openai 200 rejected: %s", reason)
	}
	if ok, reason := validateBuiltinCloudCode(401, jsonHeader, []byte(sliceBCloudAuth), "application/json"); !ok {
		t.Fatalf("valid cloud 401 rejected: %s", reason)
	}
	if ok, reason := validateBuiltinCloudCode(200, jsonHeader, []byte(`{"status":"healthy"}`), "application/json"); !ok {
		t.Fatalf("valid cloud 200 rejected: %s", reason)
	}
}

func TestSliceBFormalBuiltinSamplingAndRecheckRejectStructuredContradictions(t *testing.T) {
	pol := sliceAPolicy()
	pol.EvidenceTier = EvidenceTierBuiltinReachability
	pol.EvidenceTierConfirmed = true
	binding := sliceABinding()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	token := "formal-contradiction-token"

	type formalCase struct {
		name       string
		host       string
		service    string
		statusCode int
		contentTyp string
		body       string
	}
	cases := []formalCase{
		{"cloud_not_found", "daily-cloudcode-pa.googleapis.com", "Cloud Code", 404, "application/json", sliceBCloud404},
		{"cloud_404_quota", "daily-cloudcode-pa.googleapis.com", "Cloud Code", 404, "application/json", `{"error":{"code":404,"status":"NOT_FOUND","message":"Quota exceeded"}}`},
		{"cloud_404_object", "daily-cloudcode-pa.googleapis.com", "Cloud Code", 404, "application/json", `{"error":{"code":404,"status":"NOT_FOUND","message":{"text":"x"}}}`},
		{"gemini_area", "gemini.google.com", "Gemini", 200, "text/html", `<html><head><title>Gemini</title></head><body>Gemini is not available in your area</body></html>`},
		{"claude_restricted", "claude.ai", "Claude", 200, "text/html", `<html><head><title>Claude</title></head><body>Claude 403 Access restricted</body></html>`},
		{"claude_http_403", "claude.ai", "Claude", 403, "text/html", sliceBHTMLClaude},
		{"gemini_http_403", "gemini.google.com", "Gemini", 403, "text/html", sliceBHTMLGemini},
		{"chatgpt_http_403", "chatgpt.com", "ChatGPT", 403, "text/html", sliceBHTMLChatGPT},
		{"brand_only", "gemini.google.com", "Gemini", 200, "text/html", `<html><head><title>Gemini</title></head><body>Gemini<script>Ask Gemini</script></body></html>`},
		{"invalid_order", "claude.ai", "Claude", 200, "text/html", `<html><body>Message Claude</body><head><title>Claude</title></head></html>`},
		{"gemini_location", "gemini.google.com", "Gemini", 200, "text/html", `<html><head><title>Gemini</title></head><body>Gemini is not available in your location</body></html>`},
		{"claude_gateway", "claude.ai", "Claude", 200, "text/html", `<html><head><title>Claude</title></head><body>Claude 502 Bad Gateway</body></html>`},
		{"cloud_quota", "daily-cloudcode-pa.googleapis.com", "Cloud Code", 401, "application/json", `{"error":{"status":"UNAUTHENTICATED","code":401,"message":"Quota exceeded"}}`},
		{"cloud_duplicate", "daily-cloudcode-pa.googleapis.com", "Cloud Code", 200, "application/json", `{"ok":false,"ok":true}`},
		{"nested_duplicate", "daily-cloudcode-pa.googleapis.com", "Cloud Code", 401, "application/json", `{"error":{"status":"DOWN","status":"UNAUTHENTICATED","code":401}}`},
		{"array_duplicate", "api.openai.com", "OpenAI", 200, "application/json", `{"object":"list","data":[{"id":null,"id":"model"}]}`},
		{"brand_internal_server_error", "gemini.google.com", "Gemini", 200, "text/html", `<html><head><title>Gemini</title></head><body>Internal Server Error</body></html>`},
		{"auth_server_error", "api.openai.com", "OpenAI", 401, "application/json", `{"error":{"message":"Missing API key","type":"invalid_request_error","code":"server_error"}}`},
		{"cloud_negative_success", "daily-cloudcode-pa.googleapis.com", "Cloud Code", 200, "application/json", `{"ok":true,"success":false,"code":503}`},
		{
			name: "brand_title_service_unavailable", host: "gemini.google.com", service: "Gemini",
			statusCode: http.StatusOK, contentTyp: "text/html; charset=utf-8",
			body: `<!doctype html><html><head><title>Gemini</title></head><body><h1>Service Unavailable</h1><p>Gemini is temporarily unavailable</p></body></html>`,
		},
		{
			name: "brand_title_access_denied_tag_split", host: "gemini.google.com", service: "Gemini",
			statusCode: http.StatusOK, contentTyp: "text/html; charset=utf-8",
			body: `<!doctype html><html><head><title>Gemini</title></head><body><p>Access <b>denied</b> - Gemini</p></body></html>`,
		},
		{
			name: "openai_401_invalid_request_missing_key_insufficient_quota", host: "api.openai.com", service: "OpenAI",
			statusCode: http.StatusUnauthorized, contentTyp: "application/json",
			body: `{"error":{"message":"Missing API key","type":"invalid_request_error","code":"insufficient_quota"}}`,
		},
		{
			name: "openai_200_list_with_null_model", host: "api.openai.com", service: "OpenAI",
			statusCode: http.StatusOK, contentTyp: "application/json",
			body: `{"object":"list","data":[null]}`,
		},
		{
			name: "cloudcode_200_ok_true_ready_false_status_down", host: "daily-cloudcode-pa.googleapis.com", service: "Cloud Code",
			statusCode: http.StatusOK, contentTyp: "application/json",
			body: `{"ok":true,"ready":false,"status":"down"}`,
		},
	}

	for name, content := range map[string]string{
		"prefixed_dialog":         "<dialog v-bind:open=false><button>Ask Gemini</button></dialog>",
		"prefixed_details":        "<details x:open=false><summary>Help</summary><button>Ask Gemini</button></details>",
		"prefixed_href":           `<a x:href="/chat">Ask Gemini</a>`,
		"prefixed_type":           `<input x:type="submit" value="Ask Gemini">`,
		"prefixed_value":          `<input type="submit" x:value="Ask Gemini">`,
		"native_hidden":           `<button hidden x:hidden="false">Ask Gemini</button>`,
		"closed_dialog":           "<dialog><button>Ask Gemini</button></dialog>",
		"collapsed_details":       "<details><summary>Help</summary><button>Ask Gemini</button></details>",
		"popover":                 "<div popover><button>Ask Gemini</button></div>",
		"popover_control":         "<button popover=manual>Ask Gemini</button>",
		"popover_summary":         "<details popover=auto><summary><button>Ask Gemini</button></summary></details>",
		"second_summary":          "<details><summary hidden>Help</summary><summary><button>Ask Gemini</button></summary></details>",
		"indirect_summary":        "<details><div><summary><button>Ask Gemini</button></summary></div></details>",
		"hidden_summary_ancestor": "<div hidden><details><summary><button>Ask Gemini</button></summary></details></div>",
		"closed_dialog_summary":   "<dialog><details><summary><button>Ask Gemini</button></summary></details></dialog>",
		"outer_collapsed":         "<details><summary>Help</summary><details open><summary><button>Ask Gemini</button></summary></details></details>",
		"inner_collapsed":         "<details open><details><summary>Help</summary><button>Ask Gemini</button></details></details>",
		"hidden_label":            "<button>Ask <span popover>Gemini</span></button>",

		"prose":               "You cannot ask Gemini from this country.",
		"noncontrol":          "<div>Ask Gemini</div>",
		"negative_button":     "<button>You cannot ask Gemini from this country.</button>",
		"hidden":              "<button hidden>Ask Gemini</button>",
		"disabled":            "<button disabled>Ask Gemini</button>",
		"aria_hidden":         `<button aria-hidden="true">Ask Gemini</button>`,
		"ancestor_hidden":     "<section hidden><button>Ask Gemini</button></section>",
		"ancestor_disabled":   "<fieldset disabled><button>Ask Gemini</button></fieldset>",
		"ancestor_aria":       "<div aria-hidden=true><button>Ask Gemini</button></div>",
		"ancestor_display":    `<main style="display: none"><button>Ask Gemini</button></main>`,
		"ancestor_visibility": `<div style="visibility:hidden"><button>Ask Gemini</button></div>`,
		"descendant_hidden":   "<button>Ask <span hidden>Gemini</span></button>",
		"descendant_disabled": "<button><span disabled>Ask Gemini</span></button>",
		"descendant_aria":     "<button><span aria-hidden=true>Ask Gemini</span></button>",
		"descendant_style":    `<button><span style="display:none">Ask Gemini</span></button>`,
	} {
		cases = append(cases, formalCase{name, "gemini.google.com", "Gemini", 200, "text/html", "<html><head><title>Gemini</title></head><body>" + content + "</body></html>"})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host == tc.host {
					w.Header().Set("Content-Type", tc.contentTyp)
					w.WriteHeader(tc.statusCode)
					_, _ = io.WriteString(w, tc.body)
					return
				}
				switch r.Host {
				case "chatgpt.com":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, sliceBHTMLChatGPT)
				case "api.openai.com":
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
			cfg := builtinProbeConfig{Timeout: 2 * time.Second, Concurrency: 1, Retries: 0, BodyLimit: builtinReachabilityBodyLimit}
			report := probeBuiltinReachabilityWithClient(context.Background(), client, fixedBuiltinServiceSpecs, cfg)
			if report.AllReachable || report.StreamDone {
				t.Fatalf("formal report must fail closed with StreamDone=false: %+v", report)
			}
			svc := report.Services[tc.service]
			if svc.Reachable || svc.Reason == "" || svc.Reason == "ok" {
				t.Fatalf("formal sampling must reject %s: %+v", tc.service, svc)
			}
			// The same formal report is the sole input to business-window
			// summarization, observation application and same-round recheck.
			obs := sliceBBuiltinObs(pol, now, binding, token, report)
			if obs.AIReady || obs.Checks[tc.service] {
				t.Fatalf("observation must carry failed service check: %+v", obs.Checks)
			}
			n := ApplyObservation(nil, obs, pol)
			n.RefreshEvidenceWithPolicy(now, pol)
			if n.Evidence["ai_service"].Windows != 0 || n.BusinessReady {
				t.Fatalf("rejected counterexample counted %d windows / business ready=%v: %+v business=%+v",
					n.Evidence["ai_service"].Windows, n.BusinessReady, n.Evidence["ai_service"], n.Business["ai_service"])
			}
			for _, w := range n.Business["ai_service"] {
				if w.Status == "ok" {
					t.Fatalf("rejected counterexample produced an ok window: %+v", w)
				}
			}

			// Build a clean prior-round score and run the recheck path against
			// the failed formal observation (both raw and with forged AIReady).
			cleanReport := sliceBBuiltinReport(now.Add(-time.Hour), "", "")
			cleanObs := sliceBBuiltinObs(pol, now.Add(-time.Hour), binding, token, cleanReport)
			prev := ApplyObservation(nil, cleanObs, pol)
			prev.EvidenceTier = EvidenceTierBuiltinReachability
			prev.Checks = map[string]bool{}
			for name, ok := range cleanObs.Checks {
				prev.Checks[name] = ok
			}
			if !BuiltinReachabilityAllPassing(prev.Checks) {
				t.Fatalf("clean checks fixture wrong: %+v", prev.Checks)
			}
			prev.ExitHash, prev.CountryCF, prev.CountryIPInfo, prev.ASN = obs.ExitHash, obs.CountryCF, obs.CountryIPInfo, obs.ASN
			prev.AIReady = true
			if got := repeatStatus(prev, obs); got != "failed" {
				t.Fatalf("same-round recheck must fail on counterexample, got %q", got)
			}
			forgedObs := obs
			forgedObs.AIReady = true
			if got := repeatStatus(prev, forgedObs); got != "failed" {
				t.Fatalf("same-round recheck must fail on failed builtin checks even with AIReady=true, got %q", got)
			}
		})
	}
}

func TestSliceBEvidenceGenerationRoundtripPreventsResurrection(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir, config.QualityConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	polM := st.Policy()
	polM.Enabled = true
	polM.Timezone = "Asia/Shanghai"
	polM.PublishMode = "auto_safe"
	polM.EvidenceTier = EvidenceTierMonitorStreaming
	if err := st.SavePolicy(polM); err != nil {
		t.Fatal(err)
	}
	polM = st.Policy()
	genM := polM.EvidenceGeneration
	if genM == 0 {
		t.Fatal("default policy generation must be > 0")
	}
	binding := sliceABinding()
	token := st.HistoryBinding()
	t1 := time.Date(2026, 12, 25, 19, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	t3 := t2.Add(time.Hour)
	healthy := healthyChecks()
	var nA NodeScore
	for i, at := range []time.Time{t1, t2} {
		obs := sliceAObs(at, healthy, "E1", binding, token, true, true)
		if i == 0 {
			nA = ApplyObservation(nil, obs, polM)
		} else {
			nA = ApplyObservation(&nA, obs, polM)
		}
	}
	nA.RefreshEvidenceWithPolicy(t2, polM)
	if nA.Evidence["ai_service"].Windows != 2 || len(nA.Business["ai_service"]) != 2 {
		t.Fatalf("A(2) fixture wrong: evidence=%+v windows=%d", nA.Evidence["ai_service"], len(nA.Business["ai_service"]))
	}
	if err := st.SaveScores(map[string]NodeScore{nA.Name: nA}); err != nil {
		t.Fatal(err)
	}

	// A -> B -> A with no evaluation while at B; each tier change bumps the
	// monotonic generation, so the old A(2) history is unprovable.
	polB := st.Policy()
	polB.EvidenceTier = EvidenceTierBuiltinReachability
	polB.EvidenceTierConfirmed = true
	if err := st.SavePolicy(polB); err != nil {
		t.Fatal(err)
	}
	genB := st.Policy().EvidenceGeneration
	if genB != genM+1 {
		t.Fatalf("tier change A->B generation=%d want %d", genB, genM+1)
	}
	polA2 := st.Policy()
	polA2.EvidenceTier = EvidenceTierMonitorStreaming
	if err := st.SavePolicy(polA2); err != nil {
		t.Fatal(err)
	}
	polA2 = st.Policy()
	if polA2.EvidenceGeneration != genM+2 {
		t.Fatalf("tier change B->A generation=%d want %d", polA2.EvidenceGeneration, genM+2)
	}

	// Re-evaluating the stored old score under A after the roundtrip must not
	// resurrect A(2).
	stale := nA
	stale.RefreshEvidenceWithPolicy(t3, polA2)
	if stale.Evidence["ai_service"].Windows != 0 || stale.Evidence["ai_service"].Ready {
		t.Fatalf("roundtrip resurrected old A(2) windows: %+v", stale.Evidence["ai_service"])
	}

	// A new single observation after returning to A starts from 1, not 3.
	obsA := sliceAObs(t3, healthy, "E1", binding, token, true, true)
	after := ApplyObservation(&nA, obsA, polA2)
	after.RefreshEvidenceWithPolicy(t3, polA2)
	if len(after.Business["ai_service"]) != 1 || after.Evidence["ai_service"].Windows != 1 || after.Evidence["ai_service"].Ready {
		t.Fatalf("roundtrip must restart at 1 window, not ready: windows=%d business=%+v evidence=%+v", len(after.Business["ai_service"]), after.Business["ai_service"], after.Evidence["ai_service"])
	}

	// Generation is persisted with the policy and reloads identically.
	stReload, err := OpenStore(dir, config.QualityConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := stReload.Policy().EvidenceGeneration; got != polA2.EvidenceGeneration {
		t.Fatalf("persisted generation=%d want %d", got, polA2.EvidenceGeneration)
	}
}

func TestSliceBInFlightOldRoundDiscardedAfterTierSwitch(t *testing.T) {
	dir := t.TempDir()
	m, err := NewManager(dir, config.QualityConfig{Enabled: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := m.Store()
	oldPol := st.Policy()
	oldPol.Enabled = true
	oldPol.Timezone = "Asia/Shanghai"
	oldPol.EvidenceTier = EvidenceTierMonitorStreaming
	if err := st.SavePolicy(oldPol); err != nil {
		t.Fatal(err)
	}
	oldPol = st.Policy()
	oldGen := oldPol.EvidenceGeneration
	marker := NodeScore{Name: "keep-current", Alive: true, AIReady: true}
	if err := st.SaveScores(map[string]NodeScore{marker.Name: marker}); err != nil {
		t.Fatal(err)
	}
	staleScores := map[string]NodeScore{
		"stale-old-round": {Name: "stale-old-round", Alive: true, AIReady: true, RunID: "old-round"},
	}
	// A tier switch happens while the old round is still in flight.
	newPol := st.Policy()
	newPol.EvidenceTier = EvidenceTierBuiltinReachability
	newPol.EvidenceTierConfirmed = true
	if err := st.SavePolicy(newPol); err != nil {
		t.Fatal(err)
	}
	if st.Policy().EvidenceGeneration == oldGen {
		t.Fatal("tier switch did not advance generation")
	}
	if err := m.saveRoundScores(oldPol, staleScores); !errors.Is(err, ErrEvidenceGenerationChanged) {
		t.Fatalf("stale in-flight save err=%v want ErrEvidenceGenerationChanged", err)
	}
	if err := st.SaveScoresIfGeneration(staleScores, oldGen); !errors.Is(err, ErrEvidenceGenerationChanged) {
		t.Fatalf("stale direct save err=%v want ErrEvidenceGenerationChanged", err)
	}
	got := st.ScoresMap()
	if len(got) != 1 {
		t.Fatalf("stale round wrote scores: %+v", got)
	}
	if _, ok := got[marker.Name]; !ok {
		t.Fatalf("stale round overwrote current scores: %+v", got)
	}
	if _, ok := got["stale-old-round"]; ok {
		t.Fatalf("stale old round must be discarded: %+v", got)
	}

	// A fresh round captured after the switch is allowed to persist.
	freshPol := st.Policy()
	freshScores := map[string]NodeScore{"fresh-new-round": {Name: "fresh-new-round", Alive: true, RunID: "new-round"}}
	if err := m.saveRoundScores(freshPol, freshScores); err != nil {
		t.Fatalf("current-generation round rejected: %v", err)
	}
	if _, ok := st.ScoresMap()["fresh-new-round"]; !ok {
		t.Fatalf("current-generation round not saved: %+v", st.ScoresMap())
	}
}

func TestSliceBLegacyPolicyWithoutGenerationDiscardsUnprovableWindows(t *testing.T) {
	dir := t.TempDir()
	qDir := filepath.Join(dir, "quality")
	if err := os.MkdirAll(qDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyPolicy := `{"enabled":true,"publish_mode":"auto_safe","timezone":"Asia/Shanghai","evidence_tier":"builtin_reachability","evidence_tier_confirmed":true}`
	if err := os.WriteFile(filepath.Join(qDir, "policy.json"), []byte(legacyPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyScores := []storedScore{{
		NodeScore: NodeScore{Name: "legacy-node"},
		Key:       strings.Repeat("c", 64),
		Windows: BusinessHistory{"ai_service": []BusinessWindow{{
			At: 1, Status: "ok", Target: "ChatGPT", FirstMS: 100,
			Schema: BusinessWindowSchema, EvidenceTier: EvidenceTierBuiltinReachability,
			ProbeRules: BuiltinReachabilityProbeRules,
		}}},
	}}
	rawScores, err := json.Marshal(legacyScores)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(qDir, "scores.json"), rawScores, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := OpenStore(dir, config.QualityConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if st.Policy().EvidenceGeneration != 1 {
		t.Fatalf("legacy policy generation=%d want 1", st.Policy().EvidenceGeneration)
	}
	sc, ok := st.ScoresMap()["legacy-node"]
	if !ok {
		t.Fatal("legacy score missing")
	}
	if len(sc.Business["ai_service"]) != 0 {
		t.Fatalf("legacy unprovable windows must be discarded on load: %+v", sc.Business["ai_service"])
	}
}

func TestBuiltinVisibleDisclosureControls(t *testing.T) {
	validate := validateBuiltinHTML([]string{"gemini"})
	for name, content := range map[string]string{
		"dialog_false":        "<dialog open=false><button>Ask Gemini</button></dialog>",
		"details_false":       "<details open=false><summary>Help</summary><button>Ask Gemini</button></details>",
		"native_first":        "<dialog open x:open=false><button>Ask Gemini</button></dialog>",
		"prefixed_first":      "<details x:open=false open><button>Ask Gemini</button></details>",
		"prefixed_visibility": `<button x:hidden x:disabled x:popover x:aria-hidden="true" x:style="display:none">Ask Gemini</button>`,

		"ordinary":             "<button>Ask Gemini</button>",
		"open_dialog":          "<dialog open><button>Ask Gemini</button></dialog>",
		"open_details":         "<details open><summary>Help</summary><button>Ask Gemini</button></details>",
		"first_direct_summary": "<details><p>Hidden</p><summary><span><button>Ask Gemini</button></span></summary></details>",
		"nested_summary":       "<dialog open><details><summary><details><summary><button>Ask Gemini</button></summary></details></summary></details></dialog>",
		"visible_sibling":      "<div popover><button>Help</button></div><button>Ask Gemini</button>",
	} {
		t.Run(name, func(t *testing.T) {
			doc := "<html><head><title>Gemini</title></head><body>" + content + "</body></html>"
			if ok, reason := validate(http.StatusOK, nil, []byte(doc), "text/html"); !ok {
				t.Fatalf("visible control rejected: %s", reason)
			}
		})
	}
}
