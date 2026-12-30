package quality

import (
	"bytes"
	"compress/gzip"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sevenhi/daepulse/internal/config"
)

func TestHashExitIPDeterministicAndRedacted(t *testing.T) {
	st, err := OpenStore(t.TempDir(), config.QualityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	h1 := st.HashExitIP("203.0.113.10")
	h2 := st.HashExitIP("203.0.113.10")
	h3 := st.HashExitIP("203.0.113.11")
	if len(h1) != 16 || h1 != h2 || h1 == h3 {
		t.Fatalf("unexpected hashes: h1=%q h2=%q h3=%q", h1, h2, h3)
	}
	if strings.Contains(h1, "203.0.113") {
		t.Fatalf("hash leaked plaintext IP: %s", h1)
	}
	if st.HashExitIP("not-an-ip") != "" {
		t.Fatal("expected empty hash for invalid IP")
	}
}

func TestRelayPoolForwarding(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		conn, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 16)
		n, _ := conn.Read(buf)
		_, _ = conn.Write(buf[:n])
	}()

	pool := NewRelayPool(context.Background(), 4)
	defer pool.Close()
	host, port, err := pool.Add(echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, "0"), 2*time.Second)
	if err == nil {
		c.Close()
	}
	conn, err := net.DialTimeout("tcp", (&net.TCPAddr{IP: net.ParseIP(host), Port: port}).String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 4)
	if _, err := conn.Read(resp); err != nil || string(resp) != "ping" {
		t.Fatalf("unexpected relay response: %q err=%v", string(resp), err)
	}
}

func TestCoreInstallerRejectsTamperedArchive(t *testing.T) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte("fake-tampered-binary"))
	_ = gw.Close()
	tampered := buf.Bytes()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(tampered)
	}))
	defer ts.Close()

	dir := t.TempDir()
	st, err := OpenStore(dir, config.QualityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ci := NewCoreInstaller(dir, st)
	entry := CoreCatalogEntry{
		Type:          "mihomo",
		Version:       "v1.19.32",
		Arch:          "amd64",
		URL:           ts.URL + "/mihomo.gz",
		ArchiveSHA256: "8892bc6373c3bea0ba43de8020acc70ba62aca60b632edf6dbd33835df27f81f",
		Status:        "supported",
	}
	if _, _, err := ci.downloadAndInstall(context.Background(), entry, "", ""); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 rejection, got: %v", err)
	}
}

func TestScorerAIExclusionAndHysteresis(t *testing.T) {
	pol := DefaultPolicy(config.QualityConfig{})
	hk := ApplyObservation(nil, NodeObservation{
		Name: "HK_Fast", Alive: true, LatencyMS: 80, P95MS: 100,
		CountryCF: "HK", CountryIPInfo: "HK", AIReady: true, StreamReady: true, CheckedAt: "2026-12-26T03:00:00Z",
	}, pol)
	if hk.GroupScores["ai_service"] != 0 {
		t.Fatalf("HK node must have 0 ai_service score, got %v", hk.GroupScores["ai_service"])
	}
	us1 := ApplyObservation(nil, NodeObservation{
		Name: "US_1", Alive: true, LatencyMS: 180, P95MS: 220,
		ExitHash: "test", CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", AIReady: true, StreamReady: true, CheckedAt: "2026-12-26T03:00:00Z",
	}, pol)
	us2 := ApplyObservation(nil, NodeObservation{
		Name: "US_2", Alive: true, LatencyMS: 200, P95MS: 240,
		ExitHash: "test", CountryCF: "US", CountryIPInfo: "US", ASN: "AS1", AIReady: true, StreamReady: true, CheckedAt: "2026-12-26T03:00:00Z",
	}, pol)
	us3 := ApplyObservation(nil, NodeObservation{
		Name: "US_3", Alive: true, LatencyMS: 260, P95MS: 300,
		ExitHash: "test", CountryCF: "US", CountryIPInfo: "US", ASN: "AS2", AIReady: true, StreamReady: true, CheckedAt: "2026-12-26T03:00:00Z",
	}, pol)
	pinned := ApplyObservation(nil, NodeObservation{
		Name: "SYNTH_NODE_06", Alive: true, LatencyMS: 300, P95MS: 350,
		CountryCF: "SG", CountryIPInfo: "SG", ASN: "AS64512", AIReady: true, CheckedAt: "2026-12-26T03:00:00Z",
	}, pol)
	// Hysteresis: failing node triggers recommendation while keeping pinned node
	badCur := ApplyObservation(nil, NodeObservation{
		Name: "BAD_OLD", Alive: false, ErrorKind: "TIMEOUT", CheckedAt: "2026-12-26T03:00:00Z",
	}, pol)
	badCur.ConsecFails = 2
	for _, n := range []*NodeScore{&us1, &us2, &us3} {
		n.BusinessReady = true
		n.Evidence = map[string]Assessment{"ai_service": {Ready: true}}
	}

	recs := ComputeRecommendations(
		[]NodeScore{hk, us1, us2, us3, pinned, badCur},
		map[string][]string{"ai_service": {"SYNTH_NODE_06", "BAD_OLD"}},
		pol,
	)
	if len(recs) != 1 || recs[0].Group != "ai_service" {
		t.Fatalf("expected 1 ai_service recommendation, got %+v", recs)
	}
	foundPinned := false
	for _, n := range recs[0].Proposed {
		if n == "SYNTH_NODE_06" {
			foundPinned = true
		}
		if n == "HK_Fast" {
			t.Fatal("HK_Fast must never be proposed for ai_service")
		}
	}
	if !foundPinned {
		t.Fatalf("expected pinned node SYNTH_NODE_06 preserved, got %v", recs[0].Proposed)
	}
}

func TestNextScheduledRunAndBlackout(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	pol := DefaultPolicy(config.QualityConfig{})
	pol.Enabled = true
	pol.ScheduleMode = "weekly"
	pol.ScheduleTimeHHMM = "03:00"
	pol.ScheduleWeekdays = []int{6}
	pol.ScheduleAnchorHHMM = ""

	// Thursday 10:00 -> next Saturday 03:00
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, loc)
	next, ok := NextScheduledRun(pol, now)
	if !ok {
		t.Fatal("expected valid next run")
	}
	if next.Weekday() != time.Saturday || next.Hour() != 3 || next.Minute() != 0 {
		t.Fatalf("expected Saturday 03:00, got %v", next)
	}

	if !InBlackoutWindow(time.Date(2026, 12, 26, 20, 0, 0, 0, loc), pol.BlackoutWindows) {
		t.Fatal("expected 20:00 to be in blackout window")
	}
	if InBlackoutWindow(time.Date(2026, 12, 26, 3, 0, 0, 0, loc), pol.BlackoutWindows) {
		t.Fatal("expected 03:00 not to be in blackout window")
	}

	pol.Enabled = false
	if _, ok := NextScheduledRun(pol, now); ok {
		t.Fatal("expected disabled policy to have no scheduled run")
	}
}

func TestCoreCatalogMuslAndGlibc(t *testing.T) {
	musl := coreCatalogFor(true)
	glibc := coreCatalogFor(false)
	for _, e := range musl {
		if e.Type != "sing-box" {
			continue
		}
		if !strings.Contains(e.URL, "-musl.tar.gz") || len(e.ArchiveSHA256) != 64 {
			t.Fatalf("expected musl sing-box URL & sha256, got %+v", e)
		}
		if e.Arch == "arm64" && e.ArchiveSHA256 != "e3baa266d0cdc3e893802c49464455fc043cf0e2712946ea438d01aad2a0624a" {
			t.Fatalf("unexpected arm64 musl sha256: %s", e.ArchiveSHA256)
		}
		if e.Arch == "amd64" && e.ArchiveSHA256 != "95f82cd869cb8589c8f76964bfb9d6ec9eb60cfc16bcaf6ba9c16cba5378036e" {
			t.Fatalf("unexpected amd64 musl sha256: %s", e.ArchiveSHA256)
		}
	}
	for _, e := range glibc {
		if e.Type != "sing-box" {
			continue
		}
		if strings.Contains(e.URL, "-musl.tar.gz") {
			t.Fatalf("expected glibc sing-box URL, got %+v", e)
		}
	}
}
