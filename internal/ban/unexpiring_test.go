package ban

import (
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// Without a configured duration a ban lasts a day, in the firewall and in
// the cache, and survives a reboot that empties the firewall.
func TestNoDurationIsADayAndSurvivesReboot(t *testing.T) {
	dir := t.TempDir()
	be := &durBackend{memBackend{banned: map[string]bool{}}, map[string]time.Duration{}}
	m := &Manager{backend: be, cache: NewCacheWithPath(dir)}
	if err := m.Ban("203.0.113.50", "TarPit.pro honeypot - 22"); err != nil {
		t.Fatal(err)
	}
	if err := m.BanWithDuration("203.0.113.51", 0, "Fleet ban"); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"203.0.113.50", "203.0.113.51"} {
		if be.dur[ip] != 24*time.Hour || !m.IsBanned(ip) {
			t.Fatalf("%s: firewall %v, cached %v", ip, be.dur[ip], m.IsBanned(ip))
		}
	}
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	after := &durBackend{memBackend{banned: map[string]bool{}}, map[string]time.Duration{}}
	if n := (&Manager{backend: after, cache: NewCacheWithPath(dir)}).RestoreBans(); n != 2 {
		t.Fatalf("restored %d of 2", n)
	}
	m.SetDuration(48 * time.Hour)
	if m.Duration() != 48*time.Hour {
		t.Fatalf("duration %v", m.Duration())
	}
}

func TestParseNftUnexpiring(t *testing.T) {
	got, err := parseNftUnexpiring([]byte(`{"nftables":[{"metainfo":{}},{"set":{"name":"banned","elem":[
		"9.9.9.9",
		{"elem":{"val":"11.2.3.45","timeout":86400,"expires":100,"comment":"x"}},
		{"elem":{"val":"11.2.3.46","comment":"TarPit.pro honeypot"}},
		{"elem":{"val":"11.2.3.47","timeout":0,"comment":"x"}}]}}]}`))
	if err != nil || !slices.Equal(got, []string{"9.9.9.9", "11.2.3.46", "11.2.3.47"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestChainsListsOnlyOurs(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["nft -j list chains inet"] = `{"nftables":[{"chain":{"table":"tarpit-pro","name":"input","policy":"accept"}},{"chain":{"table":"other","name":"input","policy":"drop"}}]}`
	f.outputs["iptables -S"] = "-P INPUT DROP\n-N DOCKER\n-N TARPIT-PRO-FW\n"
	f.outputs["ip6tables -S"] = "-N TARPIT-PRO-FW\n"
	got := (&Manager{backend: NewNftablesBackend(), cache: NewCache()}).Chains()
	if !slices.Equal(got, []Chain{{"tarpit-pro input", "ACCEPT"}, {"TARPIT-PRO-FW", ""}}) {
		t.Fatalf("%+v", got)
	}
}

// Runs against a real nftables; only in a container that is told so, because
// it changes the firewall it runs on.
func TestRealNftUnexpiringBans(t *testing.T) {
	if os.Getenv("TARPIT_REAL_NFT") == "" {
		t.Skip("TARPIT_REAL_NFT not set")
	}
	n := NewNftablesBackend()
	if err := n.Init(); err != nil {
		t.Fatal(err)
	}
	// What agents up to 1.122 did.
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"} {
		if err := n.Ban(ip, 0, "TarPit.pro honeypot - 22"); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.Ban("192.0.2.3", time.Hour, "threat_feed"); err != nil {
		t.Fatal(err)
	}
	m := NewManagerWithDataDir(0, "nftables", t.TempDir())
	unknown := m.ExpireUnexpiring()
	if len(unknown) != 3 {
		t.Fatalf("unknown %v", unknown)
	}
	if left, err := n.listUnexpiring(); err != nil || len(left) != 0 {
		t.Fatalf("still without expiry: %v %v", left, err)
	}
	kept, lifted := m.SettleUnexpiring(unknown, map[string]time.Duration{"192.0.2.1": 3 * time.Hour, "192.0.2.2": -time.Hour})
	if kept != 1 || lifted != 2 {
		t.Fatalf("kept %d lifted %d", kept, lifted)
	}
	out, err := exec.Command("nft", "-j", "list", "set", "inet", nftTableName, nftSetName).Output()
	if err != nil || !json.Valid(out) {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, `"192.0.2.1", "timeout": 10`) || strings.Contains(s, "192.0.2.2") || !strings.Contains(s, "192.0.2.3") {
		t.Fatalf("%s", s)
	}
	if c := m.Chains(); len(c) != 1 || c[0].Name != "tarpit-pro input" || c[0].Policy != "ACCEPT" {
		t.Fatalf("chains %+v", c)
	}
}
