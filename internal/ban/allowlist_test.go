package ban

import (
	"net"
	"testing"
	"time"
)

func inNet(cidr string) func(string) bool {
	_, n, _ := net.ParseCIDR(cidr)
	return func(ip string) bool { return n.Contains(net.ParseIP(ip)) }
}

func TestAllowlistedAddressesAreNeverBanned(t *testing.T) {
	b := &recordingBackend{}
	m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
	m.SetAllowlist(inNet("10.0.0.0/8"))

	for _, ban := range []func() error{
		func() error { return m.Ban("10.1.2.3", "honeypot") },
		func() error { return m.BanWithDuration("10.9.9.9", DurationPermanent, "fleet_ban") },
		func() error { return m.BanFlood("10.4.4.4", time.Minute, FloodReason) },
	} {
		if err := ban(); err != nil {
			t.Fatal(err)
		}
	}
	if len(b.banned) != 0 {
		t.Fatalf("whitelisted addresses reached the firewall: %v", b.banned)
	}
	if err := m.Ban("203.0.113.9", "honeypot"); err != nil || len(b.banned) != 1 {
		t.Fatalf("an address outside the whitelist was not banned: %v %v", err, b.banned)
	}

	m.cache.AddWithReason("10.7.7.7", time.Hour, "cached before the whitelist")
	m.RestoreBans()
	for _, ip := range b.banned {
		if ip == "10.7.7.7" {
			t.Fatal("restore put a whitelisted ban back on the firewall")
		}
	}
	if m.IsBanned("10.7.7.7") {
		t.Fatal("restore kept a whitelisted ban in the cache")
	}
	lifted := false
	for _, ip := range b.unbanned {
		lifted = lifted || ip == "10.7.7.7"
	}
	if !lifted {
		t.Fatal("restore left a whitelisted ban's rule in the firewall")
	}
}

func TestRestoreLiftsWhitelistedRuleLoadedFromFirewall(t *testing.T) {
	// The startup order: the constructor loads firewall rules into the cache
	// before any whitelist is known, then the whitelist is set and bans are
	// restored. The whitelisted rule must leave the firewall.
	b := &listingBackend{rules: []string{"10.7.7.7", "203.0.113.9"}}
	m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
	m.loadExistingBans(nil)
	m.SetAllowlist(inNet("10.0.0.0/8"))
	m.RestoreBans()
	if b.has("10.7.7.7") || m.IsBanned("10.7.7.7") {
		t.Fatalf("whitelisted rule survived restore: rules %v", b.rules)
	}
	if !b.has("203.0.113.9") || !m.IsBanned("203.0.113.9") {
		t.Fatalf("unrelated ban lost: rules %v", b.rules)
	}
}

type listingBackend struct{ rules []string }

func (l *listingBackend) has(ip string) bool {
	for _, r := range l.rules {
		if r == ip {
			return true
		}
	}
	return false
}
func (l *listingBackend) Ban(ip string, _ time.Duration, _ string) error {
	if !l.has(ip) {
		l.rules = append(l.rules, ip)
	}
	return nil
}
func (l *listingBackend) Unban(ip string) error {
	out := l.rules[:0]
	for _, r := range l.rules {
		if r != ip {
			out = append(out, r)
		}
	}
	l.rules = out
	return nil
}
func (l *listingBackend) IsBanned(ip string) (bool, error) { return l.has(ip), nil }
func (l *listingBackend) ListBanned() ([]string, error) {
	return append([]string(nil), l.rules...), nil
}

func TestUnbanMatchingLiftsOnlyMatches(t *testing.T) {
	m := &Manager{backend: &recordingBackend{}, cache: NewCache(), duration: time.Hour}
	for _, ip := range []string{"192.0.2.10", "192.0.2.11", "198.51.100.1"} {
		if err := m.Ban(ip, "honeypot"); err != nil {
			t.Fatal(err)
		}
	}
	if n := m.UnbanMatching(inNet("192.0.2.0/24")); n != 2 {
		t.Fatalf("lifted %d bans, want 2", n)
	}
	if m.IsBanned("192.0.2.10") || m.IsBanned("192.0.2.11") || !m.IsBanned("198.51.100.1") {
		t.Fatal("wrong bans lifted")
	}
}
