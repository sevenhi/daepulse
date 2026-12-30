package quality

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// BuiltinReachabilityProbeRules identifies windows created by the built-in
// anonymous reachability probes. It is intentionally distinct from the local
// monitor_streaming rules so windows can never be spliced across tiers.
const BuiltinReachabilityProbeRules = "builtin-reachability-v1"

// BuiltinReachabilityCapabilityNote is the mandatory honest disclosure for
// builtin_reachability. This tier only proves anonymous reachability and never
// proves login, model invocation or streaming success (StreamDone is false).
const BuiltinReachabilityCapabilityNote = "仅证明 5 项服务的匿名可达性，不代表登录、模型调用或流式响应；StreamDone 恒为 false"

const (
	builtinReachabilityBodyLimit    = 128 * 1024
	builtinReachabilityTimeout      = 8 * time.Second
	builtinReachabilityConcurrency  = 2
	builtinReachabilityRateInterval = 80 * time.Millisecond
	builtinReachabilityRetries      = 1
	builtinReachabilityRetryBackoff = 80 * time.Millisecond
)

// BuiltinReachabilityServices is the fixed ordered list of the five services.
var BuiltinReachabilityServices = []string{"ChatGPT", "OpenAI", "Gemini", "Cloud Code", "Claude"}

type BuiltinServiceResult struct {
	Name       string `json:"name"`
	Reachable  bool   `json:"reachable"`
	StatusCode int    `json:"status_code,omitempty"`
	MS         int    `json:"ms,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// BuiltinReachabilityReport is non-sensitive diagnostic output for the
// built-in probe. StreamDone is always false and is serialized explicitly.
type BuiltinReachabilityReport struct {
	Services     map[string]BuiltinServiceResult `json:"services,omitempty"`
	AllReachable bool                            `json:"all_reachable"`
	StreamDone   bool                            `json:"stream_done"`
	CheckedAt    string                          `json:"checked_at,omitempty"`
	Capability   string                          `json:"capability"`
}

type builtinServiceSpec struct {
	Name      string
	URL       string
	Validator func(code int, header http.Header, body []byte, mediaType string) (bool, string)
}

// fixedBuiltinServiceSpecs are the only production endpoints. They are fixed
// HTTPS URLs with no user-controlled host, query, credentials or payload.
var fixedBuiltinServiceSpecs = []builtinServiceSpec{
	{Name: "ChatGPT", URL: "https://chatgpt.com/", Validator: validateBuiltinHTML([]string{"chatgpt", "openai"})},
	{Name: "OpenAI", URL: "https://api.openai.com/v1/models", Validator: validateBuiltinOpenAI},
	{Name: "Gemini", URL: "https://gemini.google.com/", Validator: validateBuiltinHTML([]string{"gemini"})},
	{Name: "Cloud Code", URL: "https://daily-cloudcode-pa.googleapis.com/", Validator: validateBuiltinCloudCode},
	{Name: "Claude", URL: "https://claude.ai/", Validator: validateBuiltinHTML([]string{"claude", "anthropic"})},
}

type builtinProbeConfig struct {
	Timeout      time.Duration
	RateInterval time.Duration
	Concurrency  int
	Retries      int
	BodyLimit    int64
}

func defaultBuiltinProbeConfig() builtinProbeConfig {
	return builtinProbeConfig{
		Timeout:      builtinReachabilityTimeout,
		RateInterval: builtinReachabilityRateInterval,
		Concurrency:  builtinReachabilityConcurrency,
		Retries:      builtinReachabilityRetries,
		BodyLimit:    builtinReachabilityBodyLimit,
	}
}

func cloneBuiltinReport(src *BuiltinReachabilityReport) *BuiltinReachabilityReport {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Services = make(map[string]BuiltinServiceResult, len(src.Services))
	for k, v := range src.Services {
		cp.Services[k] = v
	}
	cp.StreamDone = false // hard invariant: built-in tier never claims streaming success
	return &cp
}

func newBuiltinReport(checkedAt time.Time, results map[string]BuiltinServiceResult) *BuiltinReachabilityReport {
	cp := make(map[string]BuiltinServiceResult, len(results))
	all := len(results) == len(BuiltinReachabilityServices)
	for k, v := range results {
		cp[k] = v
		if !v.Reachable {
			all = false
		}
	}
	for _, name := range BuiltinReachabilityServices {
		if v, ok := cp[name]; !ok || !v.Reachable {
			all = false
		}
	}
	return &BuiltinReachabilityReport{
		Services:     cp,
		AllReachable: all,
		StreamDone:   false,
		CheckedAt:    checkedAt.Format(time.RFC3339),
		Capability:   BuiltinReachabilityCapabilityNote,
	}
}

// BuiltinReachabilityAllPassing verifies the explicit five-service allowlist
// result map. Extra or missing service names fail closed.
func BuiltinReachabilityAllPassing(checks map[string]bool) bool {
	if len(checks) != len(BuiltinReachabilityServices) {
		return false
	}
	for _, name := range BuiltinReachabilityServices {
		if !checks[name] {
			return false
		}
	}
	return true
}

func builtinMediaType(header http.Header) string {
	raw := header.Get("Content-Type")
	if raw == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(mt))
}

var builtinChallengeMarkers = []string{
	"just a moment...",
	"checking your browser",
	"verify you are human",
	"verify your identity",
	"attention required",
	"challenge-platform",
	"cf-chl",
	"cf-challenge",
	"enable javascript and cookies to continue",
	"unusual traffic from your computer",
	"security check",
	"bot detection",
	"are you a robot",
	"captcha",
	"recaptcha",
	"hcaptcha",
	"turnstile",
}

var builtinUnavailableMarkers = []string{
	"internal server error", "server_error", "service unavailable",
	"service_unavailable",
	"service is unavailable",
	"temporarily unavailable", "bad gateway", "gateway timeout", "gateway time-out", "proxy error", "application error", "server error", "error 500", "error 502", "error 503", "error 504", "service outage", "something went wrong", "temporarily down", "not available right now", "currently unavailable",
}

var builtinForbiddenMarkers = []string{
	"access restricted", "403 forbidden", "access denied",
	"access to this page has been denied",
	"permission denied",
	"permission_denied",
	"access_denied",
	"forbidden",
	"blocked",
	"you have been blocked",
	"request blocked",
	"error 1020",
	"suspicious activity",
	"rate limit",
	"too many requests",
}

var builtinRegionMarkers = []string{
	"unsupported_country_region_territory",
	"unsupported country",
	"unsupported_country",
	"unsupported region",
	"unsupported_region",
	"unsupported territory",
	"territory not supported",
	"country, region, or territory not supported",
	"country, region or territory not supported",
	"not available in your area", "unavailable in your area", "not available in your location", "unavailable in your location", "not supported in your location", "not available in this location", "not available in this region", "unavailable in your region", "location not supported", "not available in your country",
	"not available in your region",
	"region not supported",
	"country not supported",
	"unavailable in your country",
	"service not available in your region",
	"not supported in your country",
	"not supported in your region",
	"access from your region is restricted",
	"geo-blocked",
	"geo blocked",
	"geoblocked",
	"geo restricted",
	"regional restrictions",
}

func builtinTextReject(lower string) (string, bool) {
	for _, m := range builtinChallengeMarkers {
		if strings.Contains(lower, m) {
			return "waf_challenge", true
		}
	}
	for _, m := range builtinRegionMarkers {
		if strings.Contains(lower, m) {
			return "region_blocked", true
		}
	}
	for _, m := range builtinUnavailableMarkers {
		if strings.Contains(lower, m) {
			return "unexpected_response", true
		}
	}
	for _, m := range builtinForbiddenMarkers {
		if strings.Contains(lower, m) {
			return "access_denied", true
		}
	}
	return "", false
}

// builtinVisibleText removes markup tags and decodes entities so block phrases
// split across inline tags (for example "Access <b>denied</b>") are detected
// the same as plain text.
func builtinVisibleText(raw string) string {
	var b strings.Builder
	inTag := false
	for _, r := range raw {
		switch {
		case r == '<':
			inTag = true
			b.WriteByte(' ')
		case r == '>' && inTag:
			inTag = false
			b.WriteByte(' ')
		case !inTag:
			b.WriteRune(r)
		}
	}
	s := html.UnescapeString(b.String())
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func builtinTextRejectAny(raw string) (string, bool) {
	if reason, bad := builtinTextReject(strings.ToLower(raw)); bad {
		return reason, true
	}
	visible := builtinVisibleText(raw)
	if visible != strings.ToLower(raw) {
		if reason, bad := builtinTextReject(visible); bad {
			return reason, true
		}
	}
	return "", false
}

func builtinContentReject(body []byte) (string, bool) {
	return builtinTextRejectAny(string(body))
}

func builtinJSONValueReject(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return builtinTextRejectAny(x)
	case map[string]any:
		for k, item := range x {
			if reason, bad := builtinTextReject(strings.ToLower(k)); bad {
				return reason, true
			}
			if reason, bad := builtinJSONValueReject(item); bad {
				return reason, true
			}
		}
	case []any:
		for _, item := range x {
			if reason, bad := builtinJSONValueReject(item); bad {
				return reason, true
			}
		}
	}
	return "", false
}

func builtinNonEmptyJSONValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(x) != ""
	case bool:
		return x
	case float64:
		return x != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

func builtinOnlyKeys(obj map[string]any, allowed ...string) bool {
	allow := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		allow[k] = true
	}
	for k := range obj {
		if !allow[k] {
			return false
		}
	}
	return true
}

func builtinHeaderChallenge(header http.Header) bool {
	check := func(name, value string) bool {
		v := strings.ToLower(strings.TrimSpace(value))
		return v != "" && (strings.Contains(v, "challenge") || strings.Contains(v, "captcha") || strings.Contains(v, "managed"))
	}
	if check("cf-mitigated", header.Get("cf-mitigated")) {
		return true
	}
	if check("x-amzn-waf-action", header.Get("x-amzn-waf-action")) {
		return true
	}
	if check("x-vercel-mitigated", header.Get("x-vercel-mitigated")) {
		return true
	}
	for k := range header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "cf-chl-") {
			return true
		}
	}
	return false
}

func builtinRejectResponse(code int, header http.Header, body []byte) string {
	if builtinHeaderChallenge(header) {
		return "waf_challenge"
	}
	switch {
	case code == http.StatusForbidden:
		return "access_denied"
	case code == http.StatusTooManyRequests:
		return "rate_limited"
	case code == http.StatusUnavailableForLegalReasons:
		return "region_blocked"
	case code >= 500 && code <= 599:
		return "upstream_error"
	case code >= 300 && code < 400:
		return "redirect_rejected"
	}
	if reason, bad := builtinContentReject(body); bad {
		return reason
	}
	return ""
}

// Require a complete document and a visible, service-specific entry action.
// A brand in metadata, scripts, comments or an error page cannot establish reachability.
var builtinDocument = regexp.MustCompile(`(?s)^(?:<!doctype html>\s*)?<html(?:\s[^>]*)?>\s*<head(?:\s[^>]*)?>(.*?)</head>\s*<body(?:\s[^>]*)?>(.*?)</body>\s*</html>$`)
var builtinStructure = regexp.MustCompile(`</?(?:html|head|body|title)\b`)
var builtinTitle = regexp.MustCompile(`<title(?:\s[^>]*)?>([^<]+)</title>`)
var builtinHidden = regexp.MustCompile(`(?s)<!--.*?-->|<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>|<template\b[^>]*>.*?</template>`)
var builtinActions = map[string][]string{
	"chatgpt": {"ask chatgpt", "message chatgpt", "log in to chatgpt", "what can i help with?"},
	"gemini":  {"ask gemini", "chat with gemini", "sign in to gemini", "try gemini"},
	"claude":  {"message claude", "chat with claude", "log in to claude", "try claude"},
}

// Scan HTML tokens without rendering CSS or executing scripts. Only native
// controls with an exact visible action label count. RawToken lets us reject
// mismatched nesting rather than accepting a decoder's implicit closing tags.
func builtinControl(document, service string) bool {
	type frame struct {
		tag         string
		blocked     bool
		collapsed   bool
		seenSummary bool
	}
	d := xml.NewDecoder(strings.NewReader(document))
	d.Strict = false // HTML permits boolean and unquoted attributes.
	d.Entity = xml.HTMLEntity
	var stack []frame
	var label strings.Builder
	control, body := 0, 0
	found := false
	matches := func(text string) bool {
		return slices.Contains(builtinActions[service], strings.Join(strings.Fields(text), " "))
	}
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			return found && len(stack) == 0
		}
		if err != nil || len(stack) > 256 {
			return false
		}
		switch e := tok.(type) {
		case xml.StartElement:
			if e.Name.Space != "" {
				return false
			}
			tag := e.Name.Local
			blocked := false
			if len(stack) > 0 {
				parent := &stack[len(stack)-1]
				blocked = parent.blocked
				// Only the first direct summary escapes this details element's
				// collapse. It cannot lift a restriction from another ancestor.
				if parent.collapsed {
					if tag == "summary" && !parent.seenSummary {
						parent.seenSummary = true
					} else {
						blocked = true
					}
				}
			}
			attrs := map[string]string{}
			for _, a := range e.Attr {
				// RawToken splits prefixes from local names. A binding such as
				// v-bind:open neither supplies nor conflicts with native open.
				if a.Name.Space != "" {
					continue
				}
				k, v := a.Name.Local, strings.TrimSpace(strings.ToLower(a.Value))
				if _, dup := attrs[k]; dup {
					return false
				}
				attrs[k] = v
				switch k {
				case "hidden", "disabled", "inert", "popover":
					blocked = true
				case "aria-hidden", "aria-disabled":
					blocked = blocked || v == "true"
				case "style":
					style := strings.Join(strings.Fields(v), "")
					blocked = blocked || strings.Contains(style, "display:none") || strings.Contains(style, "visibility:hidden") || strings.Contains(style, "visibility:collapse")
				}
			}
			_, open := attrs["open"]
			switch tag {
			case "dialog":
				blocked = blocked || !open
			case "script", "style", "template", "noscript", "textarea", "select", "iframe", "object", "svg", "canvas", "title", "head":
				blocked = true
			}
			if tag == "body" {
				body = len(stack) + 1
			}
			if body != 0 && !blocked {
				switch {
				case tag == "button" || (tag == "a" && attrs["href"] != "" && !strings.HasPrefix(attrs["href"], "javascript:")):
					if control != 0 {
						return false
					}
					control = len(stack) + 1
					label.Reset()
				case tag == "input" && (attrs["type"] == "submit" || attrs["type"] == "button"):
					found = found || matches(attrs["value"])
				}
			}
			if !slices.Contains(xml.HTMLAutoClose, tag) {
				stack = append(stack, frame{tag: tag, blocked: blocked, collapsed: tag == "details" && !open})
			}
		case xml.CharData:
			if control > 0 && !stack[len(stack)-1].blocked && !stack[len(stack)-1].collapsed {
				label.Write(e)
			}
		case xml.EndElement:
			if slices.Contains(xml.HTMLAutoClose, e.Name.Local) {
				continue
			}
			if len(stack) == 0 || stack[len(stack)-1].tag != e.Name.Local {
				return false
			}
			if len(stack) == control {
				found = found || matches(label.String())
				control = 0
			}
			if len(stack) == body {
				body = 0
			}
			stack = stack[:len(stack)-1]
		}
	}
}

func validateBuiltinHTML(markers []string) func(code int, header http.Header, body []byte, mediaType string) (bool, string) {
	return func(code int, header http.Header, body []byte, mediaType string) (bool, string) {
		if code != http.StatusOK {
			return false, "unexpected_status"
		}
		if mediaType != "text/html" && mediaType != "application/xhtml+xml" {
			return false, "unexpected_content_type"
		}
		if reason, bad := builtinContentReject(body); bad {
			return false, reason
		}
		trimmed := strings.TrimSpace(strings.ToLower(string(body)))
		if trimmed == "" {
			return false, "empty_response"
		}
		if !strings.HasPrefix(trimmed, "<!doctype html") && !strings.HasPrefix(trimmed, "<html") {
			return false, "unparseable_response"
		}
		if !strings.Contains(trimmed, "</html>") {
			return false, "truncated_response"
		}
		document := builtinHidden.ReplaceAllString(trimmed, " ")
		parts := builtinDocument.FindStringSubmatch(document)
		if len(parts) != 3 || len(markers) == 0 || len(builtinStructure.FindAllStringIndex(document, 9)) != 8 {
			return false, "unexpected_response"
		}
		title := builtinTitle.FindStringSubmatch(parts[1])
		service := markers[0]
		if len(title) != 2 || !strings.Contains(title[1], service) {
			return false, "unexpected_response"
		}
		visible := builtinVisibleText(parts[2])
		if reason, bad := builtinTextReject(visible); bad {
			return false, reason
		}
		if builtinControl(document, service) {
			return true, ""
		}
		return false, "unexpected_response"
	}
}

// Check the original token stream before decoding into maps, where a later
// field would silently replace an earlier contradictory one.
func uniqueJSONValue(d *json.Decoder, depth int) bool {
	if depth > 64 {
		return false
	}
	token, err := d.Token()
	if err != nil {
		return false
	}
	delim, container := token.(json.Delim)
	if !container {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
		}
		if !uniqueJSONValue(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

func parseBuiltinJSONObject(mediaType string, body []byte) (map[string]any, bool, string) {
	if mediaType != "application/json" && mediaType != "application/problem+json" {
		return nil, false, "unexpected_content_type"
	}
	var obj map[string]any
	if !uniqueJSONValue(json.NewDecoder(bytes.NewReader(body)), 0) || json.Unmarshal(body, &obj) != nil || obj == nil {
		return nil, false, "unparseable_response"
	}
	return obj, true, ""
}

func validateBuiltinOpenAI(code int, header http.Header, body []byte, mediaType string) (bool, string) {
	obj, ok, reason := parseBuiltinJSONObject(mediaType, body)
	if !ok {
		return false, reason
	}
	if reason, bad := builtinContentReject(body); bad {
		return false, reason
	}
	if reason, bad := builtinJSONValueReject(obj); bad {
		return false, reason
	}
	switch code {
	case http.StatusUnauthorized:
		if !builtinOnlyKeys(obj, "error") {
			return false, "unexpected_response"
		}
		errObj, ok := obj["error"].(map[string]any)
		if !ok || !builtinOnlyKeys(errObj, "message", "type", "param", "code") {
			return false, "unexpected_response"
		}
		typ, typOK := errObj["type"].(string)
		codeVal, _ := errObj["code"].(string)
		msg, msgOK := errObj["message"].(string)
		if !typOK || !msgOK || strings.TrimSpace(typ) == "" || strings.TrimSpace(msg) == "" {
			return false, "unexpected_response"
		}
		typ = strings.ToLower(strings.TrimSpace(typ))
		msgLower := strings.ToLower(msg)
		codeLower := strings.ToLower(strings.TrimSpace(codeVal))
		if typ != "invalid_request_error" && typ != "authentication_error" {
			return false, "unexpected_response"
		}
		if errObj["param"] != nil || (errObj["code"] != nil && codeVal == "") {
			return false, "unexpected_response"
		}
		switch codeLower {
		case "", "invalid_api_key", "missing_api_key", "unauthorized", "authentication_error":
		default:
			return false, "unexpected_response"
		}
		switch strings.TrimSpace(strings.TrimRight(msgLower, ".")) {
		case "missing api key", "incorrect api key provided", "invalid api key", "you didn't provide an api key", "you didn't provide an api key. you need to provide your api key in an authorization header using bearer auth":
		default:
			return false, "unexpected_response"
		}
		return true, ""
	case http.StatusOK:
		if !builtinOnlyKeys(obj, "object", "data") {
			return false, "unexpected_response"
		}
		if _, hasErr := obj["error"]; hasErr {
			return false, "unexpected_response"
		}
		if obj["object"] == "list" {
			data, ok := obj["data"].([]any)
			if !ok {
				return false, "unexpected_response"
			}
			for _, rawItem := range data {
				item, ok := rawItem.(map[string]any)
				if !ok || item == nil || !builtinOnlyKeys(item, "id", "object", "owned_by", "created") {
					return false, "unexpected_response"
				}
				if _, hasErr := item["error"]; hasErr {
					return false, "unexpected_response"
				}
				id, ok := item["id"].(string)
				if !ok || strings.TrimSpace(id) == "" {
					return false, "unexpected_response"
				}
				if objField, hasObject := item["object"]; hasObject {
					modelObject, ok := objField.(string)
					if !ok || !strings.EqualFold(strings.TrimSpace(modelObject), "model") {
						return false, "unexpected_response"
					}
				}
			}
			return true, ""
		}
		return false, "unexpected_response"
	default:
		return false, "unexpected_status"
	}
}

func builtinPositiveStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "ok", "success", "healthy", "ready", "up", "available":
		return true
	default:
		return false
	}
}

func validateBuiltinCloudCode(code int, header http.Header, body []byte, mediaType string) (bool, string) {
	obj, ok, reason := parseBuiltinJSONObject(mediaType, body)
	if !ok {
		return false, reason
	}
	if reason, bad := builtinContentReject(body); bad {
		return false, reason
	}
	if reason, bad := builtinJSONValueReject(obj); bad {
		return false, reason
	}
	errObj, hasError := obj["error"].(map[string]any)
	switch code {
	case http.StatusNotFound:
		return false, "unexpected_response"
	case http.StatusUnauthorized:
		if !builtinOnlyKeys(obj, "error") || !hasError || !builtinOnlyKeys(errObj, "code", "message", "status") {
			return false, "unexpected_response"
		}
		status, _ := errObj["status"].(string)
		if !strings.EqualFold(strings.TrimSpace(status), "UNAUTHENTICATED") {
			return false, "unexpected_response"
		}
		if _, hasCode := errObj["code"]; hasCode && builtinJSONCode(errObj) != http.StatusUnauthorized {
			return false, "unexpected_response"
		}
		if msg, present := errObj["message"]; present {
			text, ok := msg.(string)
			if !ok {
				return false, "unexpected_response"
			}
			switch strings.TrimSuffix(strings.ToLower(strings.TrimSpace(text)), ".") {
			case "unauthenticated", "authentication required", "request is missing required authentication credential", "request had invalid authentication credentials", "invalid authentication credentials":
			default:
				return false, "unexpected_response"
			}
		}
		return true, ""
	case http.StatusOK:
		_, hasCode := obj["code"]
		if !builtinOnlyKeys(obj, "ok", "ready", "healthy", "available", "status", "success", "code") || (hasCode && builtinJSONCode(obj) != 200) {
			return false, "unexpected_response"
		}
		// Every present health indicator must agree positive. Any negative,
		// malformed or disagreeing status/ready/ok field rejects the response.
		positive := false
		if okVal, hasOK := obj["ok"]; hasOK {
			b, ok := okVal.(bool)
			if !ok || !b {
				return false, "unexpected_response"
			}
			positive = true
		}
		if status, hasStatus := obj["status"]; hasStatus {
			s, ok := status.(string)
			if !ok || !builtinPositiveStatus(s) {
				return false, "unexpected_response"
			}
			positive = true
		}
		if ready, hasReady := obj["ready"]; hasReady {
			b, ok := ready.(bool)
			if !ok || !b {
				return false, "unexpected_response"
			}
			positive = true
		}
		for _, key := range []string{"healthy", "available", "success"} {
			if val, has := obj[key]; has {
				b, ok := val.(bool)
				if !ok || !b {
					return false, "unexpected_response"
				}
				positive = true
			}
		}
		if !positive {
			return false, "unexpected_response"
		}
		return true, ""
	default:
		return false, "unexpected_status"
	}
}

func builtinJSONCode(errObj map[string]any) int {
	switch v := errObj["code"].(type) {
	case float64:
		if v != float64(int(v)) {
			return 0
		}
		return int(v)
	case int:
		return v
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

type builtinRateLimiter struct {
	mu       sync.Mutex
	last     time.Time
	interval time.Duration
}

func (l *builtinRateLimiter) wait(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.interval > 0 && !l.last.IsZero() {
		if wait := l.interval - time.Since(l.last); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	l.last = time.Now()
	return nil
}

func builtinErrReason(ctx context.Context, err error) (reason string, retryable bool) {
	if err == nil {
		return "", false
	}
	lower := strings.ToLower(err.Error())
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || osIsTimeout(err) ||
		strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline") {
		return "timeout", false
	}
	if strings.Contains(lower, "tls") || strings.Contains(lower, "x509") || strings.Contains(lower, "certificate") || strings.Contains(lower, "handshake") || strings.Contains(lower, "server name") {
		return "tls_error", false
	}
	if strings.Contains(lower, "reset") {
		return "network_reset", true
	}
	return "network_error", ctx.Err() == nil
}

func osIsTimeout(err error) bool {
	type timeout interface{ Timeout() bool }
	var t timeout
	return errors.As(err, &t) && t.Timeout()
}

func doBuiltinRequest(ctx context.Context, client *http.Client, spec builtinServiceSpec, cfg builtinProbeConfig) (BuiltinServiceResult, bool) {
	res := BuiltinServiceResult{Name: spec.Name}
	parsed, err := url.Parse(spec.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		res.Reason = "invalid_endpoint"
		return res, false
	}
	if spec.URL != parsed.String() || strings.Contains(parsed.RawQuery, "token") {
		res.Reason = "invalid_endpoint"
		return res, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		res.Reason = "invalid_request"
		return res, false
	}
	// No credentials, no cookies, no request payload, no caller supplied headers.
	req.Header = make(http.Header)
	req.Header.Set("User-Agent", "DaePulse-Reachability/1.0")
	req.Header.Del("Authorization")
	req.Header.Del("Cookie")

	c := *client
	c.CheckRedirect = noRedirect
	c.Jar = nil
	if c.Timeout == 0 || c.Timeout > cfg.Timeout {
		c.Timeout = cfg.Timeout
	}

	start := time.Now()
	resp, err := c.Do(req)
	res.MS = int(time.Since(start).Milliseconds())
	if err != nil {
		var retry bool
		res.Reason, retry = builtinErrReason(ctx, err)
		return res, retry
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode

	// HTTPS responses must have completed an authenticated TLS handshake and
	// must remain on the fixed host; redirects are never followed.
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || resp.TLS.HandshakeComplete == false {
		res.Reason = "tls_error"
		return res, false
	}
	if resp.Request == nil || resp.Request.URL == nil || !strings.EqualFold(resp.Request.URL.Hostname(), parsed.Hostname()) {
		res.Reason = "redirect_rejected"
		return res, false
	}
	if reason := builtinRejectResponse(resp.StatusCode, resp.Header, nil); reason != "" {
		res.Reason = reason
		return res, false
	}
	if resp.ContentLength > cfg.BodyLimit {
		res.Reason = "body_too_large"
		return res, false
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, cfg.BodyLimit+1))
	if readErr != nil {
		lower := strings.ToLower(readErr.Error())
		switch {
		case ctx.Err() != nil || errors.Is(readErr, context.DeadlineExceeded) || osIsTimeout(readErr):
			res.Reason = "timeout"
		case errors.Is(readErr, io.ErrUnexpectedEOF) || strings.Contains(lower, "unexpected eof") || strings.Contains(lower, "truncated"):
			res.Reason = "truncated_response"
		default:
			res.Reason = "body_read_error"
		}
		return res, false
	}
	if int64(len(body)) > cfg.BodyLimit {
		res.Reason = "body_too_large"
		return res, false
	}
	if resp.ContentLength >= 0 && int64(len(body)) < resp.ContentLength {
		res.Reason = "truncated_response"
		return res, false
	}
	if len(body) == 0 {
		res.Reason = "empty_response"
		return res, false
	}
	if reason := builtinRejectResponse(resp.StatusCode, resp.Header, body); reason != "" {
		res.Reason = reason
		return res, false
	}
	mediaType := builtinMediaType(resp.Header)
	ok, reason := spec.Validator(resp.StatusCode, resp.Header, body, mediaType)
	if !ok {
		res.Reason = reason
		return res, false
	}
	res.Reachable = true
	res.Reason = "ok"
	return res, false
}

func probeBuiltinReachabilityWithClient(ctx context.Context, client *http.Client, specs []builtinServiceSpec, cfg builtinProbeConfig) *BuiltinReachabilityReport {
	checkedAt := time.Now()
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 1
	}
	if cfg.BodyLimit <= 0 {
		cfg.BodyLimit = builtinReachabilityBodyLimit
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = builtinReachabilityTimeout
	}
	if cfg.Retries < 0 {
		cfg.Retries = 0
	}
	results := make(map[string]BuiltinServiceResult, len(specs))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, cfg.Concurrency)
	limiter := &builtinRateLimiter{interval: cfg.RateInterval}

	for _, spec := range specs {
		wg.Add(1)
		go func(spec builtinServiceSpec) {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				mu.Lock()
				results[spec.Name] = BuiltinServiceResult{Name: spec.Name, Reason: "timeout"}
				mu.Unlock()
				return
			}
			var out BuiltinServiceResult
			for attempt := 0; attempt <= cfg.Retries; attempt++ {
				if err := limiter.wait(ctx); err != nil {
					out = BuiltinServiceResult{Name: spec.Name, Reason: "timeout"}
					break
				}
				res, retryable := doBuiltinRequest(ctx, client, spec, cfg)
				out = res
				if !retryable || attempt == cfg.Retries || ctx.Err() != nil {
					break
				}
				timer := time.NewTimer(builtinReachabilityRetryBackoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					out = BuiltinServiceResult{Name: spec.Name, Reason: "timeout"}
					attempt = cfg.Retries
				case <-timer.C:
				}
			}
			mu.Lock()
			results[spec.Name] = out
			mu.Unlock()
		}(spec)
	}
	wg.Wait()
	return newBuiltinReport(checkedAt, results)
}

var builtinGlobalSlots = make(chan struct{}, 8)

func probeBuiltinReachability(ctx context.Context, client *http.Client) *BuiltinReachabilityReport {
	select {
	case builtinGlobalSlots <- struct{}{}:
		defer func() { <-builtinGlobalSlots }()
	case <-ctx.Done():
		return newBuiltinReport(time.Now(), map[string]BuiltinServiceResult{})
	}
	return probeBuiltinReachabilityWithClient(ctx, client, fixedBuiltinServiceSpecs, defaultBuiltinProbeConfig())
}

// summarizeBuiltinBusiness converts one built-in probe round into a single
// ai_service business window. Only all five services passing in that same
// round is "ok"; failures are recorded honestly and are never streaming votes.
func summarizeBuiltinBusiness(report *BuiltinReachabilityReport, at time.Time, policy Policy, binding string) BusinessHistory {
	if report == nil {
		return BusinessHistory{}
	}
	_, definition, tag := BusinessProvenance(policy, binding)
	status, target, firstMS := "unknown", "ChatGPT", 0
	allOK := true
	slowest := 0
	slowName := ""
	for _, name := range BuiltinReachabilityServices {
		r, ok := report.Services[name]
		if !ok {
			allOK = false
			status, target = "unknown", name
			break
		}
		if !r.Reachable {
			allOK = false
			status, target = builtinWindowStatus(r.Reason), name
			break
		}
		ms := max(1, r.MS)
		if slowest == 0 || ms > slowest {
			slowest, slowName = ms, name
		}
	}
	if allOK {
		status, target, firstMS = "ok", slowName, slowest
	}
	return BusinessHistory{
		"ai_service": []BusinessWindow{{
			At:                 at.Unix(),
			Status:             status,
			Target:             target,
			FirstMS:            firstMS,
			Schema:             BusinessWindowSchema,
			EvidenceTier:       EvidenceTierBuiltinReachability,
			ProbeRules:         BuiltinReachabilityProbeRules,
			WindowDefinition:   definition,
			BindingTag:         tag,
			EvidenceGeneration: evidenceGenerationForPolicy(policy),
		}},
	}
}

func builtinWindowStatus(reason string) string {
	switch reason {
	case "timeout":
		return "timeout"
	case "tls_error":
		return "tls"
	case "region_blocked", "redirect_rejected":
		return "region"
	case "network_reset":
		return "reset"
	case "upstream_error":
		return "unknown"
	case "waf_challenge", "rate_limited", "body_too_large", "truncated_response", "unparseable_response", "unexpected_response", "unexpected_status", "unexpected_content_type", "empty_response", "invalid_endpoint", "invalid_request", "body_read_error", "network_error":
		return "unknown"
	default:
		return "unknown"
	}
}
