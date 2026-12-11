package webguard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

// traffic sends n ordinary requests to known pages from known visitors.
func traffic(g *Guard, n int) {
	for i := 0; i < n; i++ {
		g.handleLine(line(fmt.Sprintf("198.51.100.%d", 10+i%4), "/about", 200, browserUA))
	}
}

func conf(g *Guard, f string) int {
	fs, _ := g.Status().Family(f)
	return fs.Confidence
}

func TestStreakReadyAfterWeekAndHundred(t *testing.T) {
	g, _, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	clk.add(time.Minute)
	g.mu.Lock()
	g.st.resetAll("test start", clk.now())
	g.mu.Unlock()
	traffic(g, 100)
	clk.add(7 * 24 * time.Hour)
	if c := conf(g, FamilyBurst); c != 100 {
		t.Fatalf("clean week and 100 requests: %d", c)
	}
}

func TestStreakQuietSite(t *testing.T) {
	g, _, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	g.mu.Lock()
	g.st.resetAll("test start", clk.now())
	g.mu.Unlock()
	traffic(g, 40)
	clk.add(7 * 24 * time.Hour)
	if c := conf(g, FamilyBurst); c != 40 {
		t.Fatalf("quiet week, 40 requests: %d", c)
	}
}

func TestStreakConfigurable(t *testing.T) {
	g, _, clk := testGuard(t, Config{ReadyDays: 1, ReadyRequests: 10}, nil)
	teachSite(g)
	g.mu.Lock()
	g.st.resetAll("test start", clk.now())
	g.mu.Unlock()
	traffic(g, 10)
	clk.add(24 * time.Hour)
	if c := conf(g, FamilyTraps); c != 100 {
		t.Fatal(c)
	}
}

func TestFalsePositiveResetsOnlyItsFamily(t *testing.T) {
	g, _, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	traffic(g, 100)
	clk.add(8 * 24 * time.Hour)
	browse(g, "198.51.100.80")
	g.handleLine(line("198.51.100.80", "/shell.php", 404, browserUA))
	if c := conf(g, FamilyWebshells); c != 0 {
		t.Fatalf("webshells after false positive: %d", c)
	}
	if c := conf(g, FamilyBurst); c != 100 {
		t.Fatalf("burst untouched: %d", c)
	}
	f, _ := g.Status().Family(FamilyWebshells)
	if f.LastResetAt == nil || !strings.Contains(f.LastResetReason, "false positive from 198.51.100.80") {
		t.Fatalf("%+v", f)
	}
}

func TestNewPageResetsAll(t *testing.T) {
	g, _, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	traffic(g, 100)
	clk.add(8 * 24 * time.Hour)
	g.handleLine(line("198.51.100.10", "/new-product", 200, browserUA))
	g.handleLine(line("198.51.100.11", "/new-product", 200, browserUA))
	for _, f := range LogFamilies {
		fs, _ := g.Status().Family(f)
		if fs.Confidence != 0 || !strings.Contains(fs.LastResetReason, "new page /new-product learned") {
			t.Fatalf("%+v", fs)
		}
	}
}

func TestAttackerPathsDoNotReset(t *testing.T) {
	g, _, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	traffic(g, 100)
	clk.add(8 * 24 * time.Hour)
	// Two attackers that tripped rules invent paths the site answers 200 to.
	for _, ip := range []string{"203.0.113.30", "203.0.113.31"} {
		g.handleLine(line(ip, "/.env", 404, browserUA))
		g.handleLine(line(ip, "/catchall-xyz", 200, browserUA))
	}
	// Two clean clients that never browsed like people.
	g.handleLine(line("203.0.113.32", "/catchall-abc", 200, "curl/8"))
	g.handleLine(line("203.0.113.33", "/catchall-abc", 200, "curl/8"))
	if c := conf(g, FamilyBurst); c != 100 {
		t.Fatalf("attacker paths reset the streak: %d", c)
	}
	if g.st.allowed("/catchall-xyz") {
		t.Fatal("attacker path learned")
	}
}

func TestExceptionIsFalsePositive(t *testing.T) {
	g, _, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	traffic(g, 100)
	clk.add(8 * 24 * time.Hour)
	g.handleLine(line("203.0.113.40", "/api/jsonws/invoke", 404, browserUA))
	if c := conf(g, FamilyExploits); c != 100 {
		t.Fatalf("a tool's detection is no false positive: %d", c)
	}
	g.SetExceptions([]config.WebException{{ID: "exc_x", Path: "/api/jsonws/invoke", Match: config.WebExceptionExact}})
	if c := conf(g, FamilyExploits); c != 0 {
		t.Fatalf("exception from a detection did not reset: %d", c)
	}
}

func TestLevelsGatesAndDemotion(t *testing.T) {
	verifyDelay = 0
	g, s, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	g.mu.Lock()
	g.st.resetAll("test start", clk.now())
	g.mu.Unlock()
	traffic(g, 40)
	clk.add(7 * 24 * time.Hour)
	// 40%: local allowed, everywhere refused.
	r, err := g.SetFamilies(map[string]string{FamilyWebshells: StateLocal, FamilySecretFiles: StateEverywhere}, false)
	if err != nil || len(r) != 1 || r[0].Error() != "secret_files: confidence 40% < 100%" {
		t.Fatalf("%v %v", r, err)
	}
	g.handleLine(line("203.0.113.50", "/wso.php", 404, browserUA))
	if a := s.all(); len(a) != 1 || a[0].AttackType != "web-local:webshells" || !a[0].WasBanned {
		t.Fatalf("%+v", a)
	}
	if _, err := g.SetFamilies(map[string]string{FamilyWebshells: StateEverywhere}, true); err != nil {
		t.Fatal(err)
	}
	g.handleLine(line("203.0.113.51", "/c99.php", 404, browserUA))
	if a := s.all(); a[1].AttackType != "web:webshells" {
		t.Fatalf("%+v", a[1])
	}
	// A false positive steps it down one level at a time.
	browse(g, "198.51.100.90")
	g.handleLine(line("198.51.100.90", "/shell.php", 404, browserUA))
	f, _ := g.Status().Family(FamilyWebshells)
	if f.State != StateLocal || f.LastDemotion == nil || f.LastDemotion.From != StateEverywhere || f.LastDemotion.To != StateLocal {
		t.Fatalf("%+v", f)
	}
	browse(g, "198.51.100.91")
	g.handleLine(line("198.51.100.91", "/r57.php", 404, browserUA))
	if f, _ = g.Status().Family(FamilyWebshells); f.State != StateLearning {
		t.Fatalf("%+v", f)
	}
}

func TestUndecidedCrawlerJudgedOnStrongRulesOnly(t *testing.T) {
	g, s, _ := testGuard(t, Config{TrapPaths: []string{"/trap/"}, BurstThreshold: 2}, nil)
	ua := "Googlebot/2.1"
	// The lookup queue cannot take it: never dropped, judged now.
	g.ver.queue = make(chan verifyReq)
	g.handleLine(line("66.249.66.7", "/trap/", 404, ua))
	g.handleLine(line("66.249.66.7", "/a", 404, ua))
	g.handleLine(line("66.249.66.7", "/b", 404, ua))
	if len(s.all()) != 0 {
		t.Fatalf("weak rules judged an unverified crawler: %+v", s.all())
	}
	g.handleLine(line("66.249.66.7", "/.git/config", 404, ua))
	if a := s.all(); len(a) != 1 || a[0].AttackType != "web-learn:secret_files" {
		t.Fatalf("%+v", a)
	}
}

func TestRedirectsNeverServed(t *testing.T) {
	g, s, _ := testGuard(t, Config{}, nil)
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		g.handleLine(line(ip, "/made-up", 301, browserUA))
		g.handleLine(line(ip, "/wp-admin/", 302, browserUA))
	}
	if g.st.allowed("/made-up") || g.st.Panels["wordpress"] {
		t.Fatal("a redirect taught the site")
	}
	g.handleLine(line("203.0.113.1", "/wp-login.php", 404, browserUA))
	if len(s.all()) != 1 {
		t.Fatal("WordPress probe missed after redirect poisoning")
	}
}

func TestOneAddressCannotTeach(t *testing.T) {
	g, _, _ := testGuard(t, Config{}, nil)
	g.handleLine(line("198.51.100.1", "/only-me", 200, browserUA))
	g.handleLine(line("198.51.100.1", "/only-me", 200, browserUA))
	if g.st.allowed("/only-me") {
		t.Fatal("learned from one address")
	}
	g.handleLine(line("198.51.100.2", "/"+strings.Repeat("x", 300), 200, browserUA))
	g.handleLine(line("198.51.100.3", "/"+strings.Repeat("x", 300), 200, browserUA))
	if len(g.st.Allowlist) != 0 {
		t.Fatal("over-long path learned")
	}
}

func TestStateFileCapped(t *testing.T) {
	old := maxStateBytes
	maxStateBytes = 64 << 10
	defer func() { maxStateBytes = old }()
	s := newState(time.Now(), 7)
	for i := 0; i < 5000; i++ {
		s.Allowlist[fmt.Sprintf("/page-%d-%s", i, strings.Repeat("p", 40))] = &pathStat{N: int64(i)}
	}
	dir := t.TempDir()
	if err := s.save(dir); err != nil {
		t.Fatal(err)
	}
	b, _ := s.marshal()
	if len(b) > maxStateBytes {
		t.Fatalf("state %d bytes", len(b))
	}
	if _, ok := s.Allowlist[fmt.Sprintf("/page-4999-%s", strings.Repeat("p", 40))]; !ok {
		t.Fatal("most used path dropped")
	}
}

func TestHitsBounded(t *testing.T) {
	g, _, _ := testGuard(t, Config{}, nil)
	for i := 0; i < 10; i++ {
		g.handleLine(line("203.0.113.60", fmt.Sprintf("/.env%d%s", i, strings.Repeat("z", 400)), 404, browserUA))
	}
	v := g.st.Visitors["203.0.113.60"]
	if len(v.Hits) != visitorMaxHits || len(v.Hits[0].P) > hitPathMax || v.Overflow == 0 {
		t.Fatalf("%d hits, %d bytes", len(v.Hits), len(v.Hits[0].P))
	}
}

func TestServedQueryPayloadQuiet(t *testing.T) {
	k := fakeSite{paths: map[string]bool{"/docs": true}}
	for _, p := range []string{"/docs?q=/bin/bash", "/docs?q=cmd.exe", "/docs?q=$(id)", "/docs?q=a+or+1=1", "/docs?q=win.ini"} {
		if r := matchRules(entry(p, 200, browserUA), nil, k); len(r) != 0 {
			t.Errorf("%s: %v", p, r)
		}
		if r := matchRules(entry(p, 404, browserUA), nil, k); len(r) == 0 {
			t.Errorf("%s on a 404 missed", p)
		}
	}
	if r := matchRules(entry("/docs?x=${jndi:ldap://e/a}", 200, browserUA), nil, k); len(r) == 0 {
		t.Error("log4shell on a served page missed")
	}
}

func TestCommercialScannerRecordedNotBanned(t *testing.T) {
	for _, ban := range []bool{false, true} {
		g, s, _ := testGuard(t, Config{BanCommercialScanners: ban}, nil)
		if _, err := g.SetFamilies(map[string]string{FamilyScannerTools: StateEverywhere}, true); err != nil {
			t.Fatal(err)
		}
		g.handleLine(line("203.0.113.70", "/", 200, "Mozilla/5.0 (compatible; Qualys Scanner)"))
		a := s.all()
		if len(a) != 1 || !a[0].AuthorizedScanner || a[0].WasBanned != ban || a[0].AttackType != "web:scanner_tools" {
			t.Fatalf("ban=%v: %+v", ban, a)
		}
	}
}

func TestTrapsServedOrSEOAuditor(t *testing.T) {
	g, s, _ := testGuard(t, Config{TrapPaths: []string{"/old-crm/", "/billing-archive/"}}, nil)
	if _, err := g.SetFamilies(map[string]string{FamilyTraps: StateEverywhere}, true); err != nil {
		t.Fatal(err)
	}
	teachSite(g)
	g.handleLine(line("198.51.100.12", "/billing-archive/", 200, browserUA))
	g.handleLine(line("198.51.100.13", "/billing-archive/", 200, browserUA))
	g.handleLine(line("203.0.113.80", "/billing-archive/", 200, "sqlbot"))
	if len(s.all()) != 0 {
		t.Fatal("trap the site serves fired")
	}
	g.handleLine(line("203.0.113.81", "/old-crm/", 404, "Mozilla/5.0 (compatible; AhrefsBot/7.0)"))
	if a := s.all(); len(a) != 1 || a[0].WasBanned {
		t.Fatalf("%+v", a)
	}
}

func TestDenyRuleBansWhileLearning(t *testing.T) {
	g, s, clk := testGuard(t, Config{DenyRules: []config.WebDenyRule{{ID: "dny_a", Path: "/backup/", Match: config.WebExceptionPrefix}}}, nil)
	teachSite(g)
	traffic(g, 100)
	clk.add(8 * 24 * time.Hour)
	g.handleLine(line("203.0.113.90", "/backup/db.sql", 200, browserUA))
	a := s.all()
	if len(a) != 1 || a[0].AttackType != "web:custom" || !a[0].WasBanned {
		t.Fatalf("%+v", a)
	}
	st := g.Status()
	if st.Custom24h != 1 || st.CustomTotal != 1 {
		t.Fatalf("%+v", st)
	}
	// A confirmed attack is no false positive and nothing new: streaks stand.
	if c := conf(g, FamilySecretFiles); c != 100 {
		t.Fatalf("deny hit reset a streak: %d", c)
	}
	// And the denied address never teaches the site its paths.
	g.handleLine(line("203.0.113.91", "/backup/db.sql", 200, browserUA))
	if g.st.allowed("/backup/db.sql") {
		t.Fatal("denied path learned")
	}
}

func TestDenyVersusException(t *testing.T) {
	excs := []config.WebException{{ID: "exc_a", Path: "/files/", Match: config.WebExceptionPrefix}}
	denies := []config.WebDenyRule{
		{ID: "dny_a", Path: "/files/", Match: config.WebExceptionPrefix},
		{ID: "dny_b", Path: "/files/private/", Match: config.WebExceptionPrefix},
	}
	g, s, _ := testGuard(t, Config{Exceptions: excs, DenyRules: denies}, nil)
	g.handleLine(line("203.0.113.92", "/files/report.pdf", 200, browserUA))
	if len(s.all()) != 0 {
		t.Fatal("a tie went to the deny rule")
	}
	g.handleLine(line("203.0.113.93", "/files/private/x", 200, browserUA))
	if a := s.all(); len(a) != 1 || a[0].AttackType != "web:custom" {
		t.Fatalf("more specific deny rule lost: %+v", a)
	}
}

func TestDenyNeverBansProxy(t *testing.T) {
	g, s, _ := testGuard(t, Config{DenyRules: []config.WebDenyRule{{ID: "dny_a", Path: "/x", Match: config.WebExceptionExact}}}, nil)
	g.handleLine(line("173.245.48.1", "/x", 404, browserUA)) // Cloudflare edge
	if len(s.all()) != 0 {
		t.Fatal("deny rule banned a CDN edge")
	}
}

// denyGuard stands in for the agent: a banning deny detection is checked
// right before the ban and recorded once applied, as handleAttack does.
func denyGuard(t *testing.T, rules ...config.WebDenyRule) (*Guard, *sink, *fakeClock, *[]Unbans) {
	var lifted []Unbans
	k := &sink{}
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	var g *Guard
	emit := func(a *honeypot.Attack) {
		if a.DenyRule != "" && a.WasBanned {
			if g.CheckDenyBan(a.DenyRule, a.SourceIP) != nil {
				a.WasBanned = false
			} else if !g.RecordDenyBan(a.DenyRule, a.SourceIP, true) {
				a.WasBanned = false
			}
		}
		k.emit(a)
	}
	var err error
	g, err = newGuard(Config{DataDir: t.TempDir(), Logs: []string{"/nonexistent/access.log"}, DenyRules: rules,
		Unban: func(u Unbans) { lifted = append(lifted, u) }}, emit, &fakeResolver{}, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	return g, k, clk, &lifted
}

func TestDenyWatchdogPausesAndLiftsAllVisitors(t *testing.T) {
	g, s, clk, lifted := denyGuard(t, config.WebDenyRule{ID: "dny_w", Path: "/download/", Match: config.WebExceptionPrefix})
	teachSite(g)
	// A tool hit first: banned, and stays banned.
	g.handleLine(line("203.0.113.1", "/download/x", 200, browserUA))
	// A visitor banned two hours before the burst still gets lifted.
	browse(g, "198.51.100.59")
	g.handleLine(line("198.51.100.59", "/download/old.pdf", 200, browserUA))
	clk.add(2 * time.Hour)
	for i := 0; i < 3; i++ {
		ip := fmt.Sprintf("198.51.100.%d", 60+i)
		browse(g, ip)
		g.handleLine(line(ip, "/download/report.pdf", 200, browserUA))
	}
	a := s.all()
	if len(a) != 5 || !a[3].WasBanned || !a[4].WasBanned {
		t.Fatalf("%+v", a)
	}
	if len(*lifted) != 1 || (*lifted)[0].Why != "paused" || len((*lifted)[0].IPs) != 4 || slices.Contains((*lifted)[0].IPs, "203.0.113.1") {
		t.Fatalf("lifted %+v", *lifted)
	}
	in := g.DenyStates()["dny_w"]
	if in.PausedAt == nil || in.VisitorIPsBanned != 4 || in.IPsBanned != 1 || !strings.Contains(in.PausedReason, "normal visitors") {
		t.Fatalf("%+v", in)
	}
	// Paused: records only, and a ban already under way is refused.
	g.handleLine(line("203.0.113.2", "/download/y", 200, browserUA))
	if a = s.all(); a[5].WasBanned || a[5].AttackType != "web-learn:custom" {
		t.Fatalf("%+v", a[5])
	}
	if err := g.CheckDenyBan("dny_w", "203.0.113.9"); err != ErrDenyPaused {
		t.Fatal(err)
	}
	if !g.ResumeDeny("dny_w") {
		t.Fatal("resume")
	}
	g.handleLine(line("203.0.113.3", "/download/z", 200, browserUA))
	if a = s.all(); !a[6].WasBanned || a[6].AttackType != "web:custom" {
		t.Fatalf("resumed rule did not ban: %+v", a[6])
	}
}

func TestDenyBanRecordDedupAndGone(t *testing.T) {
	g, _, _, _ := denyGuard(t, config.WebDenyRule{ID: "dny_d", Path: "/x", Match: config.WebExceptionExact})
	teachSite(g)
	browse(g, "198.51.100.80")
	for i := 0; i < 5; i++ {
		g.RecordDenyBan("dny_d", "198.51.100.80", true)
	}
	if in := g.DenyStates()["dny_d"]; in.IPsBanned != 1 || in.VisitorIPsBanned != 1 || in.PausedAt != nil {
		t.Fatalf("duplicates counted: %+v", in)
	}
	g.SetDenyRules(nil)
	if g.RecordDenyBan("dny_d", "203.0.113.81", true) {
		t.Fatal("recorded against a removed rule")
	}
	if g.CheckDenyBan("dny_d", "203.0.113.81") != ErrDenyGone {
		t.Fatal("removed rule not refused")
	}
}

func TestDenyRefusesProxiesAndFull(t *testing.T) {
	g, _, _, _ := denyGuard(t, config.WebDenyRule{ID: "dny_p", Path: "/x", Match: config.WebExceptionExact})
	if g.CheckDenyBan("dny_p", "173.245.48.1") != ErrDenyProxy {
		t.Fatal("CDN edge not refused")
	}
	g.mu.Lock()
	g.st.Edges["203.0.113.90"] = g.now()
	g.mu.Unlock()
	if g.CheckDenyBan("dny_p", "203.0.113.90") != ErrDenyProxy || !g.ProxyLike("203.0.113.90") {
		t.Fatal("suspected proxy not refused")
	}
	for i := 0; i < denyBannedMax; i++ {
		g.RecordDenyBan("dny_p", fmt.Sprintf("10.%d.%d.1", i/256, i%256), false)
	}
	if g.CheckDenyBan("dny_p", "203.0.113.91") != ErrDenyFull {
		t.Fatal("full rule not refused")
	}
}

func TestDenyRemovalLiftsEveryBan(t *testing.T) {
	rule := config.WebDenyRule{ID: "dny_r", Path: "/backup/", Match: config.WebExceptionPrefix}
	g, _, _, lifted := denyGuard(t, rule)
	g.handleLine(line("203.0.113.10", "/backup/a", 404, browserUA))
	g.handleLine(line("203.0.113.11", "/backup/b", 404, browserUA))
	g.RecordDenyBan("dny_r", "203.0.113.12", false) // the devil click's own address
	g.SetDenyRules(nil)
	if len(*lifted) != 1 || (*lifted)[0].Why != "removed" || len((*lifted)[0].IPs) != 3 {
		t.Fatalf("%+v", *lifted)
	}
	if _, ok := g.DenyStates()["dny_r"]; ok {
		t.Fatal("removed rule's state kept")
	}
}

func TestDenyRemovedWhileStoppedLiftsOnStart(t *testing.T) {
	rule := config.WebDenyRule{ID: "dny_s", Path: "/x", Match: config.WebExceptionExact}
	g, _, _, _ := denyGuard(t, rule)
	g.handleLine(line("203.0.113.20", "/x", 404, browserUA))
	g.sync()
	// A devil click while the guard was stopped is recorded on disk too.
	if err := RecordDenyBanOffline(g.cfg.DataDir, "dny_s", "203.0.113.21"); err != nil {
		t.Fatal(err)
	}
	var lifted []Unbans
	g2, err := newGuard(Config{DataDir: g.cfg.DataDir, Logs: g.cfg.Logs, Unban: func(u Unbans) { lifted = append(lifted, u) }}, nil, g.ver.res, g.now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g2.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if len(lifted) != 1 || len(lifted[0].IPs) != 2 {
		t.Fatalf("%+v", lifted)
	}
}

func TestRelearnKeepsDenyState(t *testing.T) {
	rule := config.WebDenyRule{ID: "dny_k", Path: "/x", Match: config.WebExceptionExact}
	g, _, _, lifted := denyGuard(t, rule)
	teachSite(g)
	g.handleLine(line("203.0.113.30", "/x", 404, browserUA))
	g.sync()
	if err := Relearn(g.cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	if !g.Adopt() {
		t.Fatal("relearn not adopted")
	}
	if g.Status().Allowlist != 0 {
		t.Fatal("learning data kept")
	}
	if in := g.DenyStates()["dny_k"]; in.IPsBanned != 1 {
		t.Fatalf("deny bans lost on relearn: %+v", in)
	}
	disk, _ := loadState(g.cfg.DataDir)
	if len(disk.Denies["dny_k"].Banned) != 1 {
		t.Fatal("relearn file dropped deny bans")
	}
	g.SetDenyRules(nil)
	if len(*lifted) != 1 {
		t.Fatal("ban not lifted after relearn")
	}
}

func TestDenyVisitorsPersist(t *testing.T) {
	g, _, _, _ := denyGuard(t, config.WebDenyRule{ID: "dny_v", Path: "/x", Match: config.WebExceptionExact})
	teachSite(g)
	browse(g, "198.51.100.40")
	g.handleLine(line("198.51.100.40", "/x", 404, browserUA))
	b, _ := g.st.marshal()
	var back state
	json.Unmarshal(b, &back)
	if v := back.Visitors["198.51.100.40"]; v == nil || !v.real() {
		t.Fatal("denied visitor's browsing history not persisted")
	}
}

func TestDenyPreview(t *testing.T) {
	g, _, _, _ := denyGuard(t)
	teachSite(g)
	browse(g, "198.51.100.70")
	g.handleLine(line("198.51.100.70", "/files/a.pdf", 200, browserUA))
	g.handleLine(line("203.0.113.30", "/files/b.pdf", 200, "curl/8"))
	g.handleLine(line("203.0.113.30", "/files/b.pdf", 404, "curl/8"))
	pv := g.Preview(config.WebDenyRule{Path: "/files/", Match: config.WebExceptionPrefix})
	if pv.Requests != 3 || pv.DistinctIPs != 2 || pv.VisitorLikeIPs != 1 {
		t.Fatalf("%+v", pv)
	}
	if pv = g.Preview(config.WebDenyRule{Path: "/files/", Match: config.WebExceptionPrefix, Status: 404}); pv.Requests != 1 || pv.VisitorLikeIPs != 0 {
		t.Fatalf("%+v", pv)
	}
	g.mu.Lock()
	g.st.sweepPathSeen(g.now().Add(8 * 24 * time.Hour))
	g.mu.Unlock()
	if pv = g.Preview(config.WebDenyRule{Path: "/files/", Match: config.WebExceptionPrefix}); pv.Requests != 0 {
		t.Fatalf("not forgotten after 7 days: %+v", pv)
	}
}

func TestDevilVerdictLeavesStreak(t *testing.T) {
	g, _, clk, _ := denyGuard(t)
	teachSite(g)
	traffic(g, 100)
	clk.add(8 * 24 * time.Hour)
	g.handleLine(line("203.0.113.40", "/wso.php", 404, browserUA))
	g.SetDenyRules([]config.WebDenyRule{{ID: "dny_v", Path: "/wso.php", Match: config.WebExceptionExact}})
	if c := conf(g, FamilyWebshells); c != 100 {
		t.Fatalf("devil verdict changed confidence: %d", c)
	}
}

func TestLiveStatusSnapshot(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	if err := os.WriteFile(log, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	g, err := newGuard(Config{DataDir: dir, Logs: []string{log}}, func(*honeypot.Attack) {}, &fakeResolver{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, live, _ := LoadLiveStatus(dir); live {
		t.Fatal("live before the guard ran")
	}
	g.handleLine(line("203.0.113.1", "/.env", 404, browserUA))
	g.handleLine(line("198.51.100.1", "/", 200, browserUA))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	var st Status
	live := false
	for !live && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		st, live, _ = LoadLiveStatus(dir)
	}
	// The state file is not saved yet: only the snapshot knows the traffic.
	f, _ := st.Family(FamilySecretFiles)
	if !live || st.Requests != 1 || f.DetectionsTotal != 1 {
		t.Fatalf("live=%v requests=%d detections=%d", live, st.Requests, f.DetectionsTotal)
	}
	cancel()
	<-done
	if _, live, _ = LoadLiveStatus(dir); live {
		t.Fatal("still live after the guard stopped")
	}
	// A stale snapshot left by a crash is not live either.
	b, _ := json.Marshal(snapshot{WrittenAt: time.Now().Add(-2 * snapshotFresh), Status: st})
	os.WriteFile(snapshotPath(dir), b, 0o600)
	if _, live, _ = LoadLiveStatus(dir); live {
		t.Fatal("stale snapshot taken as live")
	}
}
