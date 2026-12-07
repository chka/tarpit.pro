package agent

import (
	"os"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/storage"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

// A nil ban manager panics on any ban, so passing proves an attack from a
// locally whitelisted range is neither banned nor stored.
func TestLocallyWhitelistedAttackerIsNeverBanned(t *testing.T) {
	sm, err := storage.NewSyncManager(storage.DefaultSyncConfig(t.TempDir()), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	local := whitelist.NewChecker()
	local.Update([]whitelist.Entry{{IPNetwork: "198.51.100.0/24"}})
	a := &Agent{
		cfg:            &config.Config{},
		whitelist:      whitelist.NewChecker(),
		localWhitelist: local,
		syncManager:    sm,
		payloadQueue:   make(chan string, 4),
	}
	a.handleAttack(&honeypot.Attack{ID: "w1", Timestamp: time.Now(), SourceIP: "198.51.100.77", TargetPort: 22, Service: "ssh", WasBanned: true})
	if a.totalBans != 0 {
		t.Fatalf("bans = %d", a.totalBans)
	}
}

func TestLoadLocalWhitelistPicksUpCLIChanges(t *testing.T) {
	dir := t.TempDir()
	localWhitelistDir = func() string { return dir }
	defer func() { localWhitelistDir = config.ConfigDir }()

	a := &Agent{localWhitelist: whitelist.NewChecker()}
	if a.loadLocalWhitelist() || a.isWhitelisted("192.0.2.5") {
		t.Fatal("empty whitelist reported a change or a match")
	}
	if !a.isWhitelisted("127.0.0.1") {
		t.Fatal("localhost is not whitelisted")
	}

	c := whitelist.NewCache(dir)
	c.Add(whitelist.Entry{IPNetwork: "192.0.2.0/24", Description: "office"})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if !a.loadLocalWhitelist() || !a.isWhitelisted("192.0.2.5") {
		t.Fatal("added entry not applied")
	}
	if a.loadLocalWhitelist() {
		t.Fatal("unchanged file reported as changed")
	}
	if !a.isWhitelisted("127.0.0.1") {
		t.Fatal("localhost dropped from the whitelist")
	}

	c.Remove("192.0.2.0/24")
	time.Sleep(10 * time.Millisecond)
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if !a.loadLocalWhitelist() || a.isWhitelisted("192.0.2.5") {
		t.Fatal("removed entry still applied")
	}
}

func TestDrainUnbanRequestsLiftsQueuedBansOnce(t *testing.T) {
	dir := t.TempDir()
	localWhitelistDir = func() string { return dir }
	defer func() { localWhitelistDir = config.ConfigDir }()

	var got []string
	unban := func(ip string) error { got = append(got, ip); return nil }

	drainUnbanRequests(unban)
	if len(got) != 0 {
		t.Fatalf("empty queue unbanned %v", got)
	}

	if err := os.WriteFile(UnbanRequestsPath(), []byte("203.0.113.7\n2001:db8::1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	drainUnbanRequests(unban)
	if len(got) != 2 || got[0] != "203.0.113.7" || got[1] != "2001:db8::1" {
		t.Fatalf("unbanned %v", got)
	}
	if _, err := os.Stat(UnbanRequestsPath()); !os.IsNotExist(err) {
		t.Fatal("queue not emptied")
	}
	drainUnbanRequests(unban)
	if len(got) != 2 {
		t.Fatalf("queue applied twice: %v", got)
	}
}
