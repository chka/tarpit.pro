package ban

import (
	"testing"
	"time"
)

type memBackend struct{ banned map[string]bool }

func (b *memBackend) Ban(ip string, _ time.Duration, _ string) error { b.banned[ip] = true; return nil }
func (b *memBackend) Unban(ip string) error                          { delete(b.banned, ip); return nil }
func (b *memBackend) IsBanned(ip string) (bool, error)               { return b.banned[ip], nil }
func (b *memBackend) ListBanned() ([]string, error) {
	out := []string{}
	for ip := range b.banned {
		out = append(out, ip)
	}
	return out, nil
}

func TestFloodBansSurviveCollectorRestart(t *testing.T) {
	be := &memBackend{banned: map[string]bool{}}
	m := &Manager{backend: be, cache: NewCacheWithPath(t.TempDir()), duration: time.Hour}
	m.SetBansDisabled(true)
	if err := m.Ban("203.0.113.9", "TarPit.pro honeypot - 23"); err != nil || be.banned["203.0.113.9"] {
		t.Fatal("a collector must not ban an ordinary attacker")
	}
	if err := m.BanFlood("203.0.113.10", 24*time.Hour, FloodReason+": 10 identical sessions in 1h0m0s"); err != nil || !be.banned["203.0.113.10"] {
		t.Fatalf("flood ban not applied: %v", err)
	}
	be.banned["203.0.113.11"] = true
	m.cache.AddWithReason("203.0.113.11", time.Hour, "TarPit.pro honeypot - 22")
	if _, err := m.ClearAllButFloods(); err != nil {
		t.Fatal(err)
	}
	if !be.banned["203.0.113.10"] || be.banned["203.0.113.11"] {
		t.Fatalf("after clear: %v", be.banned)
	}
	// A restart with a fresh firewall restores only the flood ban.
	be.banned = map[string]bool{}
	m.cache.AddWithReason("203.0.113.12", time.Hour, "TarPit.pro honeypot - 22")
	if n := m.RestoreBans(); n != 1 || !be.banned["203.0.113.10"] || be.banned["203.0.113.12"] {
		t.Fatalf("restore: %d %v", n, be.banned)
	}
}
