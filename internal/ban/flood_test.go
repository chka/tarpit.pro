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

type durBackend struct {
	memBackend
	dur map[string]time.Duration
}

func (b *durBackend) Ban(ip string, d time.Duration, r string) error {
	b.dur[ip] = d
	return b.memBackend.Ban(ip, d, r)
}

// A web tripwire local ban is a fixed day: it must expire, and a restart
// must restore what is left of the day, never a permanent ban.
func TestLocalWebBanExpiresAndRestoresRemaining(t *testing.T) {
	be := &durBackend{memBackend{banned: map[string]bool{}}, map[string]time.Duration{}}
	m := &Manager{backend: be, cache: NewCacheWithPath(t.TempDir()), duration: 0}
	if err := m.BanWithDuration("203.0.113.50", 24*time.Hour, "TarPit.pro web tripwire (local) - webshells"); err != nil {
		t.Fatal(err)
	}
	if be.dur["203.0.113.50"] != 24*time.Hour {
		t.Fatalf("backend got %v", be.dur["203.0.113.50"])
	}
	be.banned, be.dur = map[string]bool{}, map[string]time.Duration{}
	if n := m.RestoreBans(); n != 1 {
		t.Fatalf("restored %d", n)
	}
	if d := be.dur["203.0.113.50"]; d <= 23*time.Hour || d > 24*time.Hour {
		t.Fatalf("restored for %v", d)
	}
}

func TestUnbanIfReasonOnlyLiftsOwnBans(t *testing.T) {
	be := &memBackend{banned: map[string]bool{}}
	m := &Manager{backend: be, cache: NewCacheWithPath(t.TempDir()), duration: time.Hour}
	m.Ban("203.0.113.1", "deny:dny_a")
	m.Ban("203.0.113.2", "TarPit.pro honeypot - 22")
	m.BanWithDuration("203.0.113.3", DurationPermanent, "deny:dny_a")
	for ip, want := range map[string]bool{"203.0.113.1": true, "203.0.113.2": false, "203.0.113.3": false, "203.0.113.4": false} {
		if got, err := m.UnbanIfReason(ip, "deny:dny_a"); err != nil || got != want {
			t.Errorf("%s: lifted=%v err=%v", ip, got, err)
		}
	}
	if be.banned["203.0.113.1"] || !be.banned["203.0.113.2"] || !be.banned["203.0.113.3"] {
		t.Fatalf("%v", be.banned)
	}
}

func TestLongerBanReplacesLocalWebBan(t *testing.T) {
	be := &durBackend{memBackend{banned: map[string]bool{}}, map[string]time.Duration{}}
	m := &Manager{backend: be, cache: NewCacheWithPath(t.TempDir()), duration: time.Hour}
	m.BanWithDuration("203.0.113.5", 24*time.Hour, LocalWebReasonPrefix+" - webshells")
	m.BanWithDuration("203.0.113.5", 7*24*time.Hour, "Fleet ban")
	if r, _ := m.BannedFor("203.0.113.5"); r != "Fleet ban" || be.dur["203.0.113.5"] != 7*24*time.Hour {
		t.Fatalf("%q %v", r, be.dur["203.0.113.5"])
	}
	// A shorter one never replaces it, and nothing replaces other bans.
	m.BanWithDuration("203.0.113.6", 24*time.Hour, LocalWebReasonPrefix+" - burst")
	m.BanWithDuration("203.0.113.6", time.Hour, "Fleet ban")
	if r, _ := m.BannedFor("203.0.113.6"); r != LocalWebReasonPrefix+" - burst" {
		t.Fatal(r)
	}
}
