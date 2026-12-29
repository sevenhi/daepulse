package subscriptions

import (
	"context"
	"strings"
	"sync"
	"testing"
)

const synthTrojanStrictURI = "trojan://SYNTH_CRED_A@192.0.2.10:443?sni=a.example.invalid#SYNTH_T_A"

func synthOtherProtocolURIs() []string {
	return []string{
		"ss://YWVzLTEyOC1nY206eA==@192.0.2.1:443#SYNTH_SS",
		"vless://11111111-1111-1111-1111-111111111111@192.0.2.2:443?security=tls&sni=v.example.invalid#SYNTH_VLESS",
		"vmess://eyJwcyI6IlNZTlRIX1ZNRVNTIiwiYWRkIjoiMTkyLjAuMi4zIiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwiYWlkIjoiMCIsIm5ldCI6InRjcCIsInRscyI6InRscyIsInNuaSI6InZtLmV4YW1wbGUuaW52YWxpZCJ9",
		"hysteria2://SYNTH_PW@192.0.2.4:443?sni=h.example.invalid#SYNTH_HY2",
		"anytls://SYNTH_PW@192.0.2.5:443?sni=a.example.invalid#SYNTH_ANYTLS",
		"tuic://11111111-1111-1111-1111-111111111111:SYNTH_PW@192.0.2.6:443?sni=t.example.invalid#SYNTH_TUIC",
	}
}

func TestTrojanParserDropAndOtherProtocolsUnaffected(t *testing.T) {
	lines := append(synthOtherProtocolURIs(), "trojan://bad cred@192.0.2.99:notaport?sni=bad.example.invalid#BAD")
	raw := strings.Join(lines, "\n")
	format, nodes, err := ParseContent([]byte(raw))
	if err != nil || format != "plain_uri" {
		t.Fatalf("ParseContent: format=%q err=%v", format, err)
	}
	if len(nodes) != 6 {
		t.Fatalf("expected 6 valid non-trojan nodes, got %d", len(nodes))
	}
	got := map[string]bool{}
	for _, n := range nodes {
		got[n.Proto] = true
	}
	for _, proto := range []string{"ss", "vless", "vmess", "hysteria2", "anytls", "tuic"} {
		if !got[proto] {
			t.Fatalf("missing protocol %s after malformed trojan drop", proto)
		}
	}
	_, _, dropped, err := parseContentDetailed([]byte(raw))
	if err != nil || dropped != 1 {
		t.Fatalf("dropped malformed trojan count=%d err=%v, want 1", dropped, err)
	}
}

func TestTrojanSourceSnapshotCompletenessGenerationAndColdStart(t *testing.T) {
	ctx := context.Background()

	t.Run("plain-uri-complete-and-mutation", func(t *testing.T) {
		mgr, err := NewManager(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s0, err := mgr.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s0.TrojanSourceIncomplete || s0.Generation != 0 {
			t.Fatalf("empty snapshot: gen=%d incomplete=%v", s0.Generation, s0.TrojanSourceIncomplete)
		}
		src, err := mgr.Create(ctx, CreateRequest{Type: SourceTypeManual, RawURIs: synthTrojanStrictURI})
		if err != nil {
			t.Fatal(err)
		}
		s1, err := mgr.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s1.TrojanSourceIncomplete {
			t.Fatal("clean in-process plain URI source must be complete")
		}
		if s1.Generation <= s0.Generation || len(s1.MergedNodes) != 1 || len(s1.EnabledRawNodes) != 1 {
			t.Fatalf("unexpected snapshot after create: gen=%d merged=%d raw=%d", s1.Generation, len(s1.MergedNodes), len(s1.EnabledRawNodes))
		}
		gen1 := s1.Generation
		if _, err := mgr.Refresh(ctx, src.ID); err != nil {
			t.Fatal(err)
		}
		s2, err := mgr.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s2.Generation <= gen1 || s2.TrojanSourceIncomplete {
			t.Fatalf("refresh must increment generation and stay complete: gen=%d incomplete=%v", s2.Generation, s2.TrojanSourceIncomplete)
		}
		gen2 := s2.Generation
		pinned := true
		if _, err := mgr.Update(ctx, src.ID, UpdateRequest{Pinned: &pinned}); err != nil {
			t.Fatal(err)
		}
		if mgr.Generation() <= gen2 {
			t.Fatal("update must increment generation")
		}
		gen3 := mgr.Generation()
		if err := mgr.Delete(src.ID); err != nil {
			t.Fatal(err)
		}
		if mgr.Generation() <= gen3 {
			t.Fatal("delete must increment generation")
		}
		// Cold-start restore from disk must remain fail-closed until refreshed.
		mgrCold, err := NewManager(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgrCold.Create(ctx, CreateRequest{Type: SourceTypeManual, RawURIs: synthTrojanStrictURI}); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		mgrA, _ := NewManager(dir)
		if _, err := mgrA.Create(ctx, CreateRequest{Type: SourceTypeManual, RawURIs: synthTrojanStrictURI}); err != nil {
			t.Fatal(err)
		}
		mgrB, err := NewManager(dir)
		if err != nil {
			t.Fatal(err)
		}
		cold, err := mgrB.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !cold.TrojanSourceIncomplete {
			t.Fatal("cold-start cached source must be incomplete until refreshed in process")
		}
		if len(cold.MergedNodes) != 1 {
			t.Fatalf("cold start should expose cached merged node, got %d", len(cold.MergedNodes))
		}
		srcID := cold.MergedNodes[0].SourceID
		if _, err := mgrB.Refresh(ctx, srcID); err != nil {
			t.Fatal(err)
		}
		warm, err := mgrB.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if warm.TrojanSourceIncomplete {
			t.Fatal("in-process refresh must complete cached source")
		}
	})

	t.Run("malformed-drop-and-clash-incomplete", func(t *testing.T) {
		mgr, _ := NewManager(t.TempDir())
		raw := strings.Join([]string{
			"anytls://SYNTH_PW@192.0.2.20:443?sni=x.example.invalid#SYNTH_OK",
			"trojan://bad cred@192.0.2.21:notaport?sni=bad.example.invalid#BAD",
		}, "\n")
		if _, err := mgr.Create(ctx, CreateRequest{Type: SourceTypeManual, RawURIs: raw}); err != nil {
			t.Fatal(err)
		}
		snap, err := mgr.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !snap.TrojanSourceIncomplete {
			t.Fatal("malformed trojan drop must set incomplete")
		}
		if len(snap.MergedNodes) != 1 || snap.MergedNodes[0].Proto != "anytls" {
			t.Fatalf("non-trojan protocol must remain available: %+v", snap.MergedNodes)
		}

		clash := `proxies:
  - name: SYNTH_YAML_T
    type: trojan
    server: 192.0.2.30
    port: 443
    password: SYNTH_PW
    sni: y.example.invalid
    skip-cert-verify: true
  - name: SYNTH_YAML_S
    type: ss
    server: 192.0.2.31
    port: 443
    cipher: aes-128-gcm
    password: SYNTH_PW2
`
		clashMgr, _ := NewManager(t.TempDir())
		if _, err := clashMgr.Create(ctx, CreateRequest{Type: SourceTypeManual, RawURIs: clash}); err != nil {
			t.Fatal(err)
		}
		cs, err := clashMgr.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !cs.TrojanSourceIncomplete {
			t.Fatal("Clash YAML source must set incomplete")
		}
		if len(cs.MergedNodes) != 2 {
			t.Fatalf("Clash YAML non-trojan and trojan nodes should parse, got %d", len(cs.MergedNodes))
		}
	})
}

func TestTrojanSourceConcurrentGeneration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	src, err := mgr.Create(ctx, CreateRequest{Type: SourceTypeManual, RawURIs: synthTrojanStrictURI})
	if err != nil {
		t.Fatal(err)
	}
	start := mgr.Generation()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 15; j++ {
				if _, err := mgr.Refresh(ctx, src.ID); err != nil {
					errs <- err
					return
				}
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 15; j++ {
				if _, err := mgr.Snapshot(ctx); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if mgr.Generation() <= start+30 {
		t.Fatalf("generation did not advance across concurrent refreshes: start=%d end=%d", start, mgr.Generation())
	}
	final, err := mgr.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if final.TrojanSourceIncomplete || len(final.MergedNodes) != 1 {
		t.Fatalf("final snapshot inconsistent: %+v", final)
	}
}
