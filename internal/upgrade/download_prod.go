//go:build linux && !daepulse_vm_harness

package upgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var releaseTagRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// publicDownloadIP rejects loopback, RFC1918/private, link-local, ULA,
// multicast, unspecified and carrier-grade-NAT addresses. Used before dial and
// again on the connected socket so DNS rebinding cannot reach internal hosts.
func publicDownloadIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64.0.0/10 carrier-grade NAT (shared internal space).
		if v4[0] == 100 && v4[1]&0xc0 == 64 {
			return false
		}
		// 0.0.0.0/8 "this network".
		if v4[0] == 0 {
			return false
		}
	}
	return true
}

type lookupIPFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

var downloadLookupIP lookupIPFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

func safePublicDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if host == "" || port == "" {
		return nil, errors.New("invalid dial address")
	}
	dialAddr := addr
	if ip := net.ParseIP(host); ip != nil {
		if !publicDownloadIP(ip) {
			return nil, errors.New("refusing non-public download address")
		}
	} else {
		ips, lerr := downloadLookupIP(ctx, host)
		if lerr != nil {
			return nil, fmt.Errorf("resolve download host: %w", lerr)
		}
		var chosen net.IP
		for _, ip := range ips {
			if publicDownloadIP(ip.IP) {
				chosen = ip.IP
				break
			}
		}
		if chosen == nil {
			return nil, errors.New("refusing download host resolving only to non-public addresses")
		}
		// Dial the already-vetted IP directly so a second resolver call cannot
		// rebind the hostname to a loopback/private address.
		dialAddr = net.JoinHostPort(chosen.String(), port)
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, network, dialAddr)
	if err != nil {
		return nil, err
	}
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); !ok || !publicDownloadIP(ra.IP) {
		_ = conn.Close()
		return nil, errors.New("download peer connected to non-public address")
	}
	return conn, nil
}

func productionDownloadTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext:           safePublicDialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// validateDownloadHop verifies the scheme/host allowlist, TLS-only HTTPS and
// rejects literal/non-public IP destinations on every redirect hop.
func validateDownloadHop(u *url.URL) error {
	if u == nil || !allowed(u) || u.User != nil || u.Fragment != "" {
		return errors.New("download URL not allowed")
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && !publicDownloadIP(ip) {
		return errors.New("download URL targets non-public IP")
	}
	if host == "" || strings.ContainsAny(host, "/\\@") {
		return errors.New("invalid download host")
	}
	return nil
}

func validateRedirectLocation(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("invalid redirect location")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("invalid redirect location")
	}
	if err := validateDownloadHop(u); err != nil {
		return "", err
	}
	// Never allow userinfo, fragments or non-HTTPS hops.
	if u.User != nil || u.Fragment != "" || u.Scheme != "https" {
		return "", errors.New("invalid redirect location")
	}
	return u.String(), nil
}

// latestReleaseTag queries only the fixed trusted repository's latest release
// endpoint (no request-controlled URL). Redirects are refused outright.
func latestReleaseTag(ctx context.Context, tr http.RoundTripper) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	if err != nil || validateDownloadHop(req.URL) != nil {
		return "", errors.New("invalid release endpoint")
	}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirect denied for latest release lookup")
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("release lookup failed")
	}
	defer resp.Body.Close()
	enc := resp.Header.Values("Content-Encoding")
	if resp.StatusCode != 200 || resp.Uncompressed || len(enc) > 1 || (len(enc) == 1 && enc[0] != "identity") || resp.ContentLength > 1<<20 {
		return "", errors.New("invalid release lookup response")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 || (resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength) {
		return "", errors.New("invalid release lookup body")
	}
	var doc struct {
		TagName string `json:"tag_name"`
	}
	if json.Unmarshal(data, &doc) != nil || !releaseTagRE.MatchString(doc.TagName) {
		return "", errors.New("invalid latest release tag")
	}
	return doc.TagName, nil
}

// ProductionTarget is the verified online target material for admission.
type ProductionTarget struct {
	Bundle       Bundle
	Manifest     manifest
	Tag          string
	Version      string
	Commit       string
	RecoveryAuth []byte
	RecoverySig  []byte
}

// FetchProductionTarget online mode: hardcoded sevenhi/daepulse GitHub Release
// source only, official download domain allowlist, public-IP dialing with
// certificate verification at every hop, and full P/R signature checks.
func FetchProductionTarget(ctx context.Context, current string) (ProductionTarget, error) {
	tr := productionDownloadTransport()
	defer tr.CloseIdleConnections()
	return fetchProductionTarget(ctx, tr, productionKeys(), productionRecoveryKeys(), current, runtime.GOOS, runtime.GOARCH)
}

func fetchProductionTarget(ctx context.Context, tr http.RoundTripper, keys, recKeys []ed25519.PublicKey, current, osName, arch string) (ProductionTarget, error) {
	var out ProductionTarget
	if len(keys) == 0 || len(recKeys) == 0 {
		return out, ErrDisabled
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	tag, err := latestReleaseTag(ctx, tr)
	if err != nil {
		return out, err
	}
	get := func(name string, limit int64, timeout time.Duration) ([]byte, error) {
		cctx, ccancel := context.WithTimeout(ctx, timeout)
		defer ccancel()
		r, e := http.NewRequestWithContext(cctx, "GET", "https://github.com/"+repo+"/releases/download/"+tag+"/"+name, nil)
		if e != nil || validateDownloadHop(r.URL) != nil {
			return nil, errors.New("invalid release URL")
		}
		client := http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 && req.Response != nil {
				locations := req.Response.Header.Values("Location")
				if len(locations) != 1 {
					return errors.New("release redirect denied")
				}
				if _, lerr := validateRedirectLocation(locations[0]); lerr != nil {
					return errors.New("release redirect denied")
				}
			}
			return redirect(tag, name)(req, via)
		}}
		resp, e := client.Do(r)
		if e != nil {
			return nil, errors.New("release request failed")
		}
		defer resp.Body.Close()
		enc := resp.Header.Values("Content-Encoding")
		if resp.StatusCode != 200 || resp.Uncompressed || len(enc) > 1 || (len(enc) == 1 && enc[0] != "identity") || resp.ContentLength > limit {
			return nil, errors.New("invalid release response")
		}
		data, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if e != nil || int64(len(data)) > limit || (resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength) {
			return nil, errors.New("invalid release body")
		}
		return data, nil
	}
	if out.Bundle.Manifest, err = get(ReleaseManifestName, manifestLimit, 15*time.Second); err != nil {
		return out, err
	}
	if out.Bundle.Signature, err = get(ReleaseManifestSignatureName, signatureLimit, 15*time.Second); err != nil {
		return out, err
	}
	m, asset, err := verify(keys, out.Bundle.Manifest, out.Bundle.Signature, tag, current, arch)
	if err != nil {
		return out, err
	}
	if asset.OS != osName {
		return out, errors.New("release asset OS mismatch")
	}
	if out.Bundle.Binary, err = get(asset.Name, asset.Size, 120*time.Second); err != nil {
		return out, err
	}
	if _, err = recheck(keys, out.Bundle, tag, current, osName, arch); err != nil {
		return out, err
	}
	if out.RecoveryAuth, err = get(RecoveryAuthName, recoveryMaxBytes, 15*time.Second); err != nil {
		return out, err
	}
	if out.RecoverySig, err = get(RecoveryAuthSignatureName, signatureLimit, 15*time.Second); err != nil {
		return out, err
	}
	if _, _, err := verifyTargetRecoveryCredentialWithKeys(keys, recKeys, out.Bundle.Manifest, out.Bundle.Signature, out.RecoveryAuth, out.RecoverySig, current); err != nil {
		return out, err
	}
	out.Manifest, out.Tag, out.Version, out.Commit = m, tag, m.Version, m.Commit
	return out, nil
}
