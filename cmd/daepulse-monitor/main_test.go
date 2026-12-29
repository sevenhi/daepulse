package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFunctionalChecks(t *testing.T) {
	aiPlan := target{URL: "https://example.invalid/test", Headers: map[string]string{"Authorization": "test-only"}, Body: "{}", Marker: "expected output", End: "[DONE]"}
	const success = "data: expected output\n\ndata: [DONE]\n\n"
	for _, tc := range []struct {
		code              int
		body, ctype, want string
	}{
		{200, success, "text/event-stream", "ok"},
		{401, success, "text/event-stream", "unknown"},
		{429, success, "text/event-stream", "unknown"},
		{200, success, "text/html", "unknown"},
		{200, "data: expected output", "text/event-stream", "interrupted"},
		{200, "[DONE]", "text/event-stream", "unknown"},
		{200, "data: [DONE]\n\nexpected output", "text/event-stream", "interrupted"},
	} {
		client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "POST" || r.Header.Get("Authorization") != "test-only" {
				t.Fatal("missing auth")
			}
			return &http.Response{StatusCode: tc.code, Header: http.Header{"Content-Type": {tc.ctype}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		for _, name := range []string{"OpenAI", "Gemini", "Cloud Code", "Claude", "ChatGPT"} {
			got := request(context.Background(), client, name, aiPlan)
			if got.Outcome != tc.want || got.Done != (tc.want == "ok") {
				t.Fatal(name, tc, got)
			}
		}
	}
}
func TestPartialDownload(t *testing.T) {
	plan := target{URL: "https://example.invalid/test", Headers: map[string]string{"Range": "bytes=0-2"}, SHA: fmt.Sprintf("%x", sha256.Sum256([]byte("abc")))}
	for _, s := range []string{"abc", "ab", "abd"} {
		c := &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 206, Header: http.Header{"Content-Range": {"bytes 0-2/5"}}, Body: io.NopCloser(strings.NewReader(s))}, nil
		})}
		if (request(context.Background(), c, "range", plan).Outcome == "ok") != (s == "abc") {
			t.Fatal(s)
		}
	}
}
