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
	base := [][2]string{{"binary", "BIN\x00RAW"}, {"manifest", "MAN"}, {"signature", "SIG"}}
	req, _ := multipartBundle(t, base)
	w := httptest.NewRecorder()
	parts, status := readBundle(w, req)
	if status != 0 || string(parts["binary"]) != "BIN\x00RAW" || string(parts["manifest"]) != "MAN" || string(parts["signature"]) != "SIG" {
		t.Fatalf("valid 3-part bundle rejected: status=%d parts=%v", status, parts)
	}
	req5, _ := multipartBundle(t, append(append([][2]string{}, base...), [2]string{"recovery_auth", "A"}, [2]string{"recovery_auth_sig", "AS"}))
	parts5, status5 := readBundle(httptest.NewRecorder(), req5)
	if status5 != 0 || string(parts5["recovery_auth"]) != "A" || string(parts5["recovery_auth_sig"]) != "AS" {
		t.Fatalf("valid 5-part bundle rejected: status=%d parts=%v", status5, parts5)
	}
	cases := []struct {
		name  string
		parts [][2]string
		want  int
	}{
		{"lone recovery auth", append(append([][2]string{}, base...), [2]string{"recovery_auth", "A"}), 400},
		{"lone recovery sig", append(append([][2]string{}, base...), [2]string{"recovery_auth_sig", "AS"}), 400},
		{"duplicate binary", append(append([][2]string{}, base...), [2]string{"binary", "AGAIN"}), 400},
		{"unknown part", append(append([][2]string{}, base...), [2]string{"extra", "X"}), 400},
		{"missing signature", [][2]string{{"binary", "B"}, {"manifest", "M"}}, 400},
		{"empty manifest", [][2]string{{"binary", "B"}, {"manifest", ""}, {"signature", "S"}}, 400},
	}
	for _, tc := range cases {
		req, _ := multipartBundle(t, tc.parts)
		if _, got := readBundle(httptest.NewRecorder(), req); got != tc.want {
			t.Fatalf("%s: got HTTP %d want %d", tc.name, got, tc.want)
		}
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
