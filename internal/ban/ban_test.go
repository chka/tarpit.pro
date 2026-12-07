package ban

import (
	"strings"
	"testing"
	"time"
)

func TestNormalizeBanIP(t *testing.T) {
	ok := map[string]string{
		"1.2.3.4":          "1.2.3.4",
		" 1.2.3.4 ":        "1.2.3.4",
		"::ffff:1.2.3.4":   "1.2.3.4",
		"2001:DB8::1":      "2001:db8::1",
		"2001:db8:0:0::01": "2001:db8::1",
	}
	for in, want := range ok {
		got, err := NormalizeBanIP(in)
		if err != nil || got != want {
			t.Errorf("NormalizeBanIP(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "any", "localsubnet", "0.0.0.0", "::", "0.0.0.0/0", "::/0",
		"1.2.3.0/24", "1.2.3.4-1.2.3.9", "1.2.3.4,5.6.7.8", "224.0.0.1", "255.255.255.255", "1.2.3.4\nx"} {
		if got, err := NormalizeBanIP(bad); err == nil {
			t.Errorf("NormalizeBanIP(%q) = %q, want error", bad, got)
		}
	}
}

func TestManagerRefusesInvalidAndProtected(t *testing.T) {
	m := &Manager{backend: &recordingBackend{}, cache: NewCache(), duration: 1}
	for _, ip := range []string{"any", "0.0.0.0/0", "::/0"} {
		if err := m.Ban(ip, "x"); err == nil {
			t.Errorf("Ban(%q) succeeded", ip)
		}
	}
	for _, ip := range []string{"138.201.251.39", "::ffff:138.201.251.39", "127.0.0.1"} {
		_ = m.Ban(ip, "x")
	}
	if b := m.backend.(*recordingBackend); len(b.banned) != 0 {
		t.Fatalf("protected IPs reached backend: %v", b.banned)
	}
}

func TestProtectedIPsMatchesCanonicalAndCIDR(t *testing.T) {
	p := NewProtectedIPs("")
	p.Update([]string{"203.0.113.7", "2001:db8::/64"})
	for _, ip := range []string{"203.0.113.7", "::ffff:203.0.113.7", "2001:db8::abcd", "5.75.164.45"} {
		if !p.IsProtected(ip) {
			t.Errorf("IsProtected(%q) = false", ip)
		}
	}
	if p.IsProtected("203.0.113.8") {
		t.Error("unexpected protection")
	}
}

func TestSanitizeReasonStripsNewlines(t *testing.T) {
	got := sanitizeReason("srv\n2026-01-01 00:00:00 5.6.7.8 - TARPIT-PRO-BAN - x\r")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("control characters survived: %q", got)
	}
}

func TestParseNftSetJSON(t *testing.T) {
	data := []byte(`{"nftables":[{"metainfo":{}},{"set":{"family":"inet","name":"banned","elem":[
		"9.9.9.9",
		{"elem":{"val":"11.2.3.45","timeout":86400,"comment":"x"}}]}}]}`)
	got, err := parseNftSetJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "9.9.9.9" || got[1] != "11.2.3.45" {
		t.Fatalf("got %v", got)
	}
}

func TestParseIptablesRules(t *testing.T) {
	out := `-N TARPIT-PRO
-A TARPIT-PRO -s 11.2.3.45/32 -m comment --comment "tarpit-pro:x y" -j DROP
-A TARPIT-PRO -s 10.0.0.0/8 -j DROP
-A TARPIT-PRO -s 2001:db8::1/128 -j DROP
`
	rules := parseIptablesRules(out)
	if len(rules) != 3 {
		t.Fatalf("want 3 rules, got %d", len(rules))
	}
	if rules[0].String() != "11.2.3.45" || rules[1] != nil || rules[2].String() != "2001:db8::1" {
		t.Fatalf("got %v", rules)
	}
}

type recordingBackend struct{ banned, unbanned []string }

func (r *recordingBackend) Ban(ip string, _ time.Duration, _ string) error {
	r.banned = append(r.banned, ip)
	return nil
}
func (r *recordingBackend) Unban(ip string) error {
	r.unbanned = append(r.unbanned, ip)
	return nil
}
func (r *recordingBackend) IsBanned(string) (bool, error) { return false, nil }
func (r *recordingBackend) ListBanned() ([]string, error) { return nil, nil }
func TestCollectOnlyNeverBans(t *testing.T) {
	b := &recordingBackend{}
	m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
	m.SetBansDisabled(true)
	if err := m.Ban("203.0.113.50", "x"); err != nil {
		t.Fatal(err)
	}
	if err := m.BanWithDuration("203.0.113.51", time.Hour, "fleet"); err != nil {
		t.Fatal(err)
	}
	m.cache.AddWithReason("203.0.113.52", time.Hour, "cached")
	if n := m.RestoreBans(); n != 0 {
		t.Fatalf("restored %d bans in collect-only mode", n)
	}
	if len(b.banned) != 0 || m.IsBanned("203.0.113.50") {
		t.Fatalf("collector banned %v", b.banned)
	}
}
