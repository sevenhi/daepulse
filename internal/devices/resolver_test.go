package devices

import "testing"

func TestNormalizeIP(t *testing.T) {
	cases := map[string]string{
		"192.0.2.10:54321":  "192.0.2.10",
		"[2001:db8::1]:443": "2001:db8::1",
		"fe80::1%br-lan":    "fe80::1",
		"2001:0db8::1":      "2001:db8::1",
		"":                  "",
	}
	for in, want := range cases {
		if got := NormalizeIP(in); got != want {
			t.Errorf("NormalizeIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseDHCPLeasesAndPriority(t *testing.T) {
	sample := "1700000000 00:11:22:33:44:55 192.0.2.40 living-room-tv 01:aa\n1700000000 00:11:22:33:44:56 192.0.2.41 * *\n"
	leases := ParseDHCPLeases(sample)
	if leases["192.0.2.40"] != "living-room-tv" || len(leases) != 1 {
		t.Fatalf("unexpected leases: %#v", leases)
	}
	r := NewResolver(map[string]string{"192.0.2.40": "YAML-TV"}, map[string]string{"192.0.2.40": "UI-TV"}, nil, 60)
	_, name := r.Resolve("192.0.2.40:8080")
	if name != "UI-TV" {
		t.Fatalf("expected UI alias priority, got %q", name)
	}
}
