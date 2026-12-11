package agent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/ban"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/storage"
	"github.com/tarpit-pro/tarpit-agent/internal/webguard"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

type fwBackend struct{ banned map[string]bool }

func (b *fwBackend) Ban(ip string, _ time.Duration, _ string) error { b.banned[ip] = true; return nil }
func (b *fwBackend) Unban(ip string) error                          { delete(b.banned, ip); return nil }
func (b *fwBackend) IsBanned(ip string) (bool, error)               { return b.banned[ip], nil }
func (b *fwBackend) ListBanned() ([]string, error)                  { return nil, nil }

// denyAgent runs a Pro agent with one deny rule, a fake firewall and a real
// sync manager, the guard started on a quiet log.
func denyAgent(t *testing.T) (*Agent, *fwBackend, *config.Config) {
	t.Helper()
	saved := &config.Config{Web: config.WebConfig{Logs: []string{accessLog(t)},
		DenyRules: []config.WebDenyRule{{ID: "dny_a", Path: "/backup/", Match: "prefix"}}}}
	a := webTestAgent(t, "pro", saved)
	fw := &fwBackend{banned: map[string]bool{}}
	a.banManager = ban.NewManagerOn(time.Hour, fw, t.TempDir())
	a.cfg.Ban.Duration = time.Hour
	a.whitelist, a.localWhitelist = whitelist.NewChecker(), whitelist.NewChecker()
	sm, err := storage.NewSyncManager(storage.DefaultSyncConfig(t.TempDir()), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.syncManager = sm
	a.payloadQueue = make(chan string, 16)
	a.startWeb(context.Background())
	return a, fw, saved
}

func denyAttack(ip string) *honeypot.Attack {
	return &honeypot.Attack{ID: ip, Timestamp: time.Now(), SourceIP: ip, TargetPort: 443, Service: "web",
		AttackType: "web:custom", WasBanned: true, DenyRule: "dny_a"}
}

func TestDenyBanOwnsOnlyItsBans(t *testing.T) {
	a, fw, saved := denyAgent(t)
	// Already banned for something else: left alone, never the rule's.
	a.banManager.Ban("203.0.113.1", "TarPit.pro honeypot - 22")
	at := denyAttack("203.0.113.1")
	a.handleAttack(at)
	if at.WasBanned {
		t.Fatal("recorded as a deny ban")
	}
	a.handleAttack(denyAttack("203.0.113.2"))
	if r, _ := a.banManager.BannedFor("203.0.113.2"); r != "deny:dny_a" {
		t.Fatalf("reason %q", r)
	}
	if in := a.web.guard.DenyStates()["dny_a"]; in.IPsBanned != 1 {
		t.Fatalf("%+v", in)
	}
	// A CDN edge is refused, and says so.
	cdn := denyAttack("173.245.48.1")
	a.handleAttack(cdn)
	if cdn.WasBanned || fw.banned["173.245.48.1"] {
		t.Fatal("CDN edge banned")
	}
	// Removing the rule lifts its own ban only.
	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{"deny_remove": []interface{}{"dny_a"}}})
	if len(saved.Web.DenyRules) != 0 || fw.banned["203.0.113.2"] || !fw.banned["203.0.113.1"] {
		t.Fatalf("after removal: %v", fw.banned)
	}
	m, ok := a.nextUnban(time.Now())
	if !ok || m.RuleID != "dny_a" || len(m.IPs) != 1 || m.IPs[0] != "203.0.113.2" || m.Seq != 1 {
		t.Fatalf("%+v %v", m, ok)
	}
}

func TestDenyBanAfterRuleRemovedIsTakenBack(t *testing.T) {
	a, fw, _ := denyAgent(t)
	at := denyAttack("203.0.113.5")
	if a.denyRefusal(at) != "" {
		t.Fatal("refused")
	}
	// The rule goes between the check and the ban.
	a.web.guard.SetDenyRules(nil)
	a.denyBan(at)
	if fw.banned["203.0.113.5"] {
		t.Fatal("banned for a removed rule")
	}
}

func TestBanNowChecks(t *testing.T) {
	a, fw, _ := denyAgent(t)
	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{
		"ban_now": []interface{}{
			map[string]interface{}{"ip": "173.245.48.1", "reason": "devil"},
			map[string]interface{}{"ip": "203.0.113.7", "reason": "devil: /backup/db.sql", "rule_id": "dny_a"},
		},
	}})
	if fw.banned["173.245.48.1"] || !fw.banned["203.0.113.7"] {
		t.Fatalf("%v", fw.banned)
	}
	if !contains(a.web.lastError, "proxy") {
		t.Fatalf("last_error %q", a.web.lastError)
	}
	if in := a.web.guard.DenyStates()["dny_a"]; in.IPsBanned != 1 {
		t.Fatalf("devil ban not tracked: %+v", in)
	}
}

func TestBanNowRecordedWhileGuardStopped(t *testing.T) {
	a, _, _ := denyAgent(t)
	a.stopWeb()
	if p := a.banNow(webBanNow{IP: "203.0.113.8", Reason: "devil", RuleID: "dny_a"}, a.cfg.Web); p != "" {
		t.Fatal(p)
	}
	st, err := webguard.LoadStatus(a.webDataDir())
	if err != nil || st.Denies["dny_a"].IPsBanned != 1 {
		t.Fatalf("%v %+v", err, st.Denies)
	}
}

func TestUnbanQueuePersistsSplitsAndAcks(t *testing.T) {
	a := &Agent{dataDir: t.TempDir()}
	ips := make([]string, 1200)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	a.enqueueUnbans("dny_x", "removed", ips)
	// A restart reads the queue back.
	b := &Agent{dataDir: a.dataDir}
	now := time.Now()
	var got []webUnbanMsg
	for {
		m, ok := b.nextUnban(now)
		if !ok {
			break
		}
		got = append(got, m)
	}
	if len(got) != 3 || len(got[0].IPs) != 500 || len(got[2].IPs) != 200 || got[2].Seq != 3 {
		t.Fatalf("%d messages", len(got))
	}
	// Unacknowledged ones go again after the resend interval.
	if m, ok := b.nextUnban(now.Add(webUnbanResend)); !ok || m.Seq != 1 {
		t.Fatalf("no resend: %+v", m)
	}
	b.ackUnbans([]int64{1, 2, 3})
	if _, ok := b.nextUnban(now.Add(2 * webUnbanResend)); ok {
		t.Fatal("acknowledged message resent")
	}
	if _, err := os.Stat(b.unbanQueuePath()); err != nil {
		t.Fatal(err)
	}
	c := &Agent{dataDir: a.dataDir}
	if _, ok := c.nextUnban(now); ok {
		t.Fatal("acknowledgement not persisted")
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
