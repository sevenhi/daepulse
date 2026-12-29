package quality

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBuildSingBoxOutboundProtocols(t *testing.T) {
	cases := []struct {
		name string
		node FeedNode
		want string
	}{
		{
			name: "vless-reality",
			node: FeedNode{
				Name: "SYNTH_SG", Proto: "vless", Server: "203.0.113.1", Port: 443,
				Raw: map[string]any{
					"type": "vless", "uuid": "11111111-2222-3333-4444-555555555555",
					"flow": "xtls-rprx-vision", "tls": true, "servername": "www.example.com",
					"client-fingerprint": "chrome",
					"reality-opts":       map[string]any{"public-key": "pubKEY123", "short-id": "abcd"},
				},
			},
			want: "vless",
		},
		{
			name: "anytls",
			node: FeedNode{
				Name: "SYNTH_EDGE1", Proto: "anytls", Server: "198.51.100.1", Port: 443,
				Raw: map[string]any{"type": "anytls", "password": "pw1", "sni": "edge.example.com"},
			},
			want: "anytls",
		},
		{
			name: "ss-obfs",
			node: FeedNode{
				Name: "TAG1", Proto: "ss", Server: "198.51.100.2", Port: 8388,
				Raw: map[string]any{
					"type": "ss", "cipher": "aes-256-gcm", "password": "pw2",
					"plugin": "simple-obfs", "plugin-opts": map[string]any{"mode": "http", "host": "cdn.example.com"},
				},
			},
			want: "shadowsocks",
		},
		{
			name: "trojan-ws",
			node: FeedNode{
				Name: "TR1", Proto: "trojan", Server: "198.51.100.3", Port: 443,
				Raw: map[string]any{"type": "trojan", "password": "pw3", "network": "ws", "ws-opts": map[string]any{"path": "/ws"}},
			},
			want: "trojan",
		},
		{
			name: "vmess-grpc",
			node: FeedNode{
				Name: "VM1", Proto: "vmess", Server: "198.51.100.4", Port: 443,
				Raw: map[string]any{"type": "vmess", "uuid": "22222222-3333-4444-5555-666666666666", "tls": true, "network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "svc"}},
			},
			want: "vmess",
		},
		{
			name: "hysteria2",
			node: FeedNode{
				Name: "HY1", Proto: "hy2", Server: "198.51.100.5", Port: 443,
				Raw: map[string]any{"type": "hysteria2", "password": "pw4", "obfs": "salamander", "obfs-password": "obf"},
			},
			want: "hysteria2",
		},
		{
			name: "tuic",
			node: FeedNode{
				Name: "TU1", Proto: "tuic", Server: "198.51.100.6", Port: 443,
				Raw: map[string]any{"type": "tuic", "uuid": "33333333-4444-5555-6666-777777777777", "password": "pw5"},
			},
			want: "tuic",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ob, err := BuildSingBoxOutbound(tc.node, "out_0", "127.0.0.1", 12345)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ob["type"] != tc.want {
				t.Fatalf("got type=%v want=%v", ob["type"], tc.want)
			}
			if ob["server"] != "127.0.0.1" || ob["server_port"] != 12345 {
				t.Fatalf("expected relay server:port, got %v:%v", ob["server"], ob["server_port"])
			}
			if tc.name == "vless-reality" {
				tls := ob["tls"].(map[string]any)
				real := tls["reality"].(map[string]any)
				if real["public_key"] != "pubKEY123" || real["short_id"] != "abcd" {
					t.Fatalf("unexpected reality config: %+v", real)
				}
			}
			if tc.name == "ss-obfs" {
				if ob["plugin"] != "obfs-local" || !strings.Contains(ob["plugin_opts"].(string), "obfs-host=cdn.example.com") {
					t.Fatalf("unexpected ss plugin opts: %+v", ob)
				}
			}
		})
	}
}

func TestCoreCatalogAndTarGzExtract(t *testing.T) {
	if _, ok := findCatalogEntry("sing-box"); !ok && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		t.Fatal("expected sing-box catalog entry for supported arch")
	}
	if _, ok := findCatalogEntry("mihomo"); !ok && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		t.Fatal("expected mihomo catalog entry for supported arch")
	}

	dir := t.TempDir()
	tgz := filepath.Join(dir, "sing-box.tar.gz")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	payload := []byte("#!/bin/sh\necho sing-box version 1.14.11\n")
	_ = tw.WriteHeader(&tar.Header{Name: "sing-box-1.14.11-linux-amd64/sing-box", Mode: 0o755, Size: int64(len(payload)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gw.Close()
	_ = os.WriteFile(tgz, buf.Bytes(), 0o600)

	dst := filepath.Join(dir, "out-bin")
	if err := extractTarGzBinary(tgz, "sing-box", dst); err != nil {
		t.Fatalf("extractTarGzBinary error: %v", err)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(payload) {
		t.Fatalf("unexpected extracted payload: %q", string(got))
	}
}

func TestBatchPortReservations(t *testing.T) {
	var ports batchPorts
	defer ports.release()
	used := map[int]bool{}
	for i := 0; i < 20; i++ {
		port, err := ports.reserve()
		if err != nil || used[port] {
			t.Fatal(port, err)
		}
		used[port] = true
		if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			ln.Close()
			t.Fatal("port prematurely released")
		}
	}
	ports.release()
	if len(ports) != 0 {
		t.Fatal("ports retained")
	}
}

func TestSingBoxStartupRetry(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("shell fixture")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "core")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho start >> \"$0.calls\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	_, err := RunSingBoxBatch(context.Background(), path, 0, nil, Policy{}, []FeedNode{{Name: "n", Proto: "anytls", Raw: map[string]any{"password": "fixture"}}})
	if !errors.Is(err, errCoreStartup) {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(path + ".calls")
	if err != nil || strings.Count(string(calls), "start") != 2 {
		t.Fatal("expected exactly one retry")
	}
}
