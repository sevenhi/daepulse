package server

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
)

func multipartBundle(t *testing.T, parts [][2]string) (*http.Request, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		if err := mw.WriteField(p[0], p[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/system/upgrade/offline", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req, mw.FormDataContentType()
}

func TestReadBundleStrictPartsAndRawBinary(t *testing.T) {
	base := [][2]string{{"binary", "BIN\x00RAW"}, {"manifest", "MAN"}, {"signature", "SIG"}, {"recovery_auth", "A"}, {"recovery_auth_sig", "AS"}}
	part3 := base[:3]
	if _, status := readBundle(httptest.NewRecorder(), mustBundle(t, part3)); status != 400 {
		t.Fatalf("legacy 3-part bundle must be rejected with 400, got %d", status)
	}
	req, _ := multipartBundle(t, base)
	w := httptest.NewRecorder()
	parts, status := readBundle(w, req)
	if status != 0 || string(parts["binary"]) != "BIN\x00RAW" || string(parts["manifest"]) != "MAN" || string(parts["signature"]) != "SIG" || string(parts["recovery_auth"]) != "A" || string(parts["recovery_auth_sig"]) != "AS" {
		t.Fatalf("valid 5-part bundle rejected: status=%d parts=%v", status, parts)
	}
	cases := []struct {
		name  string
		parts [][2]string
		want  int
	}{
		{"legacy 3-part", part3, 400},
		{"missing recovery pair", base[:3], 400},
		{"lone recovery auth", append(append([][2]string{}, base...), [2]string{"recovery_auth", "A"}), 400},
		{"lone recovery sig", append(append([][2]string{}, base...), [2]string{"recovery_auth_sig", "AS"}), 400},
		{"missing recovery auth pair", [][2]string{{"binary", "B"}, {"manifest", "M"}, {"signature", "S"}, {"recovery_auth_sig", "AS"}}, 400},
		{"missing recovery sig pair", [][2]string{{"binary", "B"}, {"manifest", "M"}, {"signature", "S"}, {"recovery_auth", "A"}}, 400},
		{"empty recovery auth", [][2]string{{"binary", "B"}, {"manifest", "M"}, {"signature", "S"}, {"recovery_auth", ""}, {"recovery_auth_sig", "AS"}}, 400},
		{"empty recovery sig", [][2]string{{"binary", "B"}, {"manifest", "M"}, {"signature", "S"}, {"recovery_auth", "A"}, {"recovery_auth_sig", ""}}, 400},
		{"duplicate binary", append(append([][2]string{}, base...), [2]string{"binary", "AGAIN"}), 400},
		{"duplicate recovery auth", append(append([][2]string{}, base...), [2]string{"recovery_auth", "AGAIN"}), 400},
		{"unknown part", append(append([][2]string{}, base...), [2]string{"extra", "X"}), 400},
		{"missing signature", [][2]string{{"binary", "B"}, {"manifest", "M"}, {"recovery_auth", "A"}, {"recovery_auth_sig", "AS"}}, 400},
		{"empty manifest", [][2]string{{"binary", "B"}, {"manifest", ""}, {"signature", "S"}, {"recovery_auth", "A"}, {"recovery_auth_sig", "AS"}}, 400},
	}
	for _, tc := range cases {
		req, _ := multipartBundle(t, tc.parts)
		w := httptest.NewRecorder()
		if _, got := readBundle(w, req); got != tc.want {
			t.Fatalf("%s: got HTTP %d want %d", tc.name, got, tc.want)
		}
		_ = w
	}
	// Missing/invalid content type and content encoding are rejected.
	reqBadCT, _ := multipartBundle(t, base)
	reqBadCT.Header.Set("Content-Type", "application/json")
	if _, got := readBundle(httptest.NewRecorder(), reqBadCT); got != 400 {
		t.Fatalf("bad content type got %d", got)
	}
	reqCE, _ := multipartBundle(t, base)
	reqCE.Header.Set("Content-Encoding", "gzip")
	if _, got := readBundle(httptest.NewRecorder(), reqCE); got != 400 {
		t.Fatalf("content encoding got %d", got)
	}
	// Oversized Content-Length fails closed with 413 before reading.
	reqBig, _ := multipartBundle(t, base)
	reqBig.ContentLength = bundleLimit + 1
	if _, got := readBundle(httptest.NewRecorder(), reqBig); got != 413 {
		t.Fatalf("oversized content length got %d", got)
	}
}

func mustBundle(t *testing.T, parts [][2]string) *http.Request {
	t.Helper()
	req, _ := multipartBundle(t, parts)
	return req
}
