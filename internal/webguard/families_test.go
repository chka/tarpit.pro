package webguard

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

func refLine(ip, path string, status int, ref string) string {
	return fmt.Sprintf(`%s - - [08/Dec/2026:12:00:00 +0000] "GET %s HTTP/1.1" %d 10 "%s" "%s"`, ip, path, status, ref, browserUA)
}

// browse makes ip look like a person: known pages, assets with the site as
// referer.
func browse(g *Guard, ip string) {
	for _, p := range []string{"/", "/about", "/shop"} {
		g.handleLine(refLine(ip, p, 200, "https://shop.example/"))
	}
	g.handleLine(refLine(ip, "/app.css", 200, "https://shop.example/"))
}

func teachSite(g *Guard) {
	for i := 0; i < 4; i++ {
		browse(g, fmt.Sprintf("198.51.100.%d", 10+i))
	}
}

func TestConfigFamiliesMatch(t *testing.T) {
	if !slices.Equal(config.WebFamilies, Families) {
		t.Fatalf("config %v webguard %v", config.WebFamilies, Families)
	}
}

func TestFalseAlarmFromRealVisitor(t *testing.T) {
	g, _, _ := testGuard(t, Config{}, nil)
	teachSite(g)
	// A tool: never browses.
	g.handleLine(line("203.0.113.1", "/wso.php", 404, browserUA))
	// A person who opens an old link that happens to look like a webshell.
	browse(g, "198.51.100.50")
	g.handleLine(line("198.51.100.50", "/shell.php", 404, browserUA))
	f, _ := g.Status().Family(FamilyWebshells)
	if f.DetectingIPs != 2 || f.FalseAlarmIPs != 1 || !strings.Contains(f.LastResetReason, "false positive from 198.51.100.50 on /shell.php") {
		t.Fatalf("%+v", f)
	}
	// Order does not matter: detection first, browsing after.
	g.handleLine(line("198.51.100.51", "/c99.php", 404, browserUA))
	browse(g, "198.51.100.51")
	if f, _ = g.Status().Family(FamilyWebshells); f.FalseAlarmIPs != 2 {
		t.Fatalf("%+v", f)
	}
}

func TestPanelPresentLearnedFromServedOrVisitor(t *testing.T) {
	g, s, _ := testGuard(t, Config{}, nil)
	teachSite(g)
	g.handleLine(line("203.0.113.1", "/wp-login.php", 404, browserUA))
	if len(s.all()) != 1 {
		t.Fatal("absent WordPress probe not caught")
	}
	// The admin logs in once: WordPress is real here from now on.
	g.handleLine(line("198.51.100.10", "/wp-admin/", 200, browserUA))
	g.handleLine(line("203.0.113.2", "/wp-login.php", 403, browserUA))
	if len(s.all()) != 1 {
		t.Fatal("present WordPress still a probe")
	}
	// An office-only Drupal login refusing a normal visitor marks it present.
	browse(g, "198.51.100.60")
	g.handleLine(line("198.51.100.60", "/user/login", 403, browserUA))
	g.handleLine(line("203.0.113.3", "/user/login", 403, browserUA))
	g.handleLine(line("203.0.113.4", "/user/login", 404, browserUA))
	if len(s.all()) != 1 {
		t.Fatal("present Drupal still a probe")
	}
	if !g.st.Panels["wordpress"] || !g.st.Panels["/user/login"] {
		t.Fatalf("%v", g.st.Panels)
	}
}

func TestEdgeNeedsDaysAndIsOnlySuspected(t *testing.T) {
	g, s, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	lb := "203.0.113.200"
	day := func(n int) {
		for i := 0; i < n; i++ {
			g.handleLine(fmt.Sprintf(`%s - - [08/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Browser/%d"`, lb, i))
		}
		g.handleLine(fmt.Sprintf(`%s - - [08/Dec/2026:12:00:00 +0000] "GET /app.css HTTP/1.1" 200 10 "https://shop.example/" "Browser/1"`, lb))
	}
	// An hour of 15 browsers to / used to make an address unbannable.
	day(edgeMinUAs)
	if len(g.Status().SuspectedProxies) != 0 {
		t.Fatal("suspected after an hour")
	}
	for d := 0; d < 3; d++ {
		clk.add(25 * time.Hour)
		day(candidateMinUAs + 10)
	}
	st := g.Status()
	if len(st.SuspectedProxies) != 1 || st.SuspectedProxies[0] != lb {
		t.Fatalf("not suspected after 3 days: %v", st.SuspectedProxies)
	}
	if _, err := g.SetFamilies(map[string]string{FamilyAdminPanels: StateEverywhere}, true); err != nil {
		t.Fatal(err)
	}
	g.handleLine(line(lb, "/phpmyadmin/", 404, browserUA))
	if a := s.all(); len(a) != 1 || a[0].WasBanned {
		t.Fatalf("suspected proxy banned: %+v", a)
	}
	// One unambiguous attack and it is never vouched for.
	g.handleLine(line(lb, "/.git/config", 404, browserUA))
	if len(g.Status().SuspectedProxies) != 0 {
		t.Fatal("tainted address still suspected")
	}
}

func TestEdgeTaintedNeverCandidate(t *testing.T) {
	g, _, _ := testGuard(t, Config{}, nil)
	teachSite(g)
	ip := "203.0.113.201"
	g.handleLine(line(ip, "/.env", 404, browserUA))
	for i := 0; i < 30; i++ {
		g.handleLine(fmt.Sprintf(`%s - - [08/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Browser/%d"`, ip, i))
	}
	if _, ok := g.st.Candidates[ip]; ok {
		t.Fatal("an address that probed .env became an edge candidate")
	}
}

func TestCDNRangesEmbedded(t *testing.T) {
	ps, err := newProxySet(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"104.16.1.1", "151.101.1.1", "192.88.134.5", "2a02:fe80::1", "13.32.0.1"} {
		if !ps.contains(ip) {
			t.Errorf("%s not a CDN edge", ip)
		}
	}
	if ps.contains("203.0.113.9") {
		t.Error("documentation address taken for a CDN")
	}
}

func TestExceptionsSuppressAndRecompute(t *testing.T) {
	g, s, clk := testGuard(t, Config{}, nil)
	teachSite(g)
	browse(g, "198.51.100.70")
	g.handleLine(line("198.51.100.70", "/wp-content/uploads/cache/x.php", 404, browserUA))
	g.handleLine(line("203.0.113.9", "/wso.php", 404, browserUA))
	f, _ := g.Status().Family(FamilyWebshells)
	if f.DetectingIPs != 2 || f.FalseAlarmIPs != 1 {
		t.Fatalf("%+v", f)
	}
	g.SetExceptions([]config.WebException{
		{ID: "exc_a", Path: "/wp-content/uploads/cache/", Match: config.WebExceptionPrefix, Family: FamilyWebshells, Status: 404},
		{ID: "exc_b", Path: "/", Match: config.WebExceptionPrefix}, // broad, no family
	})
	f, _ = g.Status().Family(FamilyWebshells)
	if f.DetectingIPs != 0 || f.FalseAlarmIPs != 0 {
		t.Fatalf("not recomputed: %+v", f)
	}
	n := len(s.all())
	clk.add(emitCooldown + time.Second)
	g.handleLine(line("203.0.113.10", "/wp-content/uploads/cache/y.php", 404, browserUA))
	if len(s.all()) != n {
		t.Fatal("excepted request detected")
	}
	if f, _ = g.Status().Family(FamilyWebshells); f.Excepted24h < 1 {
		t.Fatalf("%+v", f)
	}
	// A family-less exception never covers secret files.
	g.handleLine(line("203.0.113.11", "/.env", 404, browserUA))
	if a := s.all(); len(a) != n+1 || a[n].AttackType != "web-learn:secret_files" {
		t.Fatalf("%+v", a)
	}
}

func TestExceptionCovers(t *testing.T) {
	pre := config.WebException{Path: "/admin", Match: config.WebExceptionPrefix}
	if !exceptionCovers(pre, "/admin/x?y", 403, FamilyAdminPanels) || exceptionCovers(pre, "/administrator", 403, FamilyAdminPanels) {
		t.Fatal("prefix boundary")
	}
	ex := config.WebException{Path: "/a.php", Match: config.WebExceptionExact, Status: 403}
	if !exceptionCovers(ex, "/a.php?x=1", 403, FamilyExploits) || exceptionCovers(ex, "/a.php", 404, FamilyExploits) {
		t.Fatal("exact/status")
	}
	sec := config.WebException{Path: "/.env", Match: config.WebExceptionExact, Family: FamilySecretFiles}
	if !exceptionCovers(sec, "/.env", 404, FamilySecretFiles) {
		t.Fatal("explicit secret_files exception")
	}
}

func TestBurstExceptionAndSweep(t *testing.T) {
	g, s, clk := testGuard(t, Config{BurstThreshold: 3,
		Exceptions: []config.WebException{{ID: "exc_c", Path: "/api/", Match: config.WebExceptionPrefix, Family: FamilyBurst}}}, nil)
	for i := 0; i < 5; i++ {
		g.handleLine(line("203.0.113.1", fmt.Sprintf("/api/v%d", i), 404, browserUA))
	}
	if len(s.all()) != 0 {
		t.Fatal("excepted misses scored")
	}
	g.handleLine(line("203.0.113.2", "/m1", 404, browserUA))
	if len(g.burst.ips) != 1 {
		t.Fatal("miss not tracked")
	}
	clk.add(2 * time.Minute)
	g.burst.sweep(clk.now())
	if len(g.burst.ips) != 0 || g.burst.lru.Len() != 0 {
		t.Fatal("stale source not swept")
	}
}

// A periodic save racing the CLI must not write over the operator's change.
func TestSaveAdoptsNewerOperatorChange(t *testing.T) {
	verifyDelay = 0
	g, _, _ := testGuard(t, Config{}, nil)
	if _, err := SetFamilies(g.cfg.DataDir, map[string]string{FamilyTraps: StateOff}, false); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.dirty = true
	g.saveLocked()
	g.mu.Unlock()
	st, _ := LoadStatus(g.cfg.DataDir)
	if f, _ := st.Family(FamilyTraps); f.State != StateOff {
		t.Fatalf("operator change lost: %+v", f)
	}
}

func TestParseBracketInAuthUser(t *testing.T) {
	e, ok := ParseLine(`203.0.113.9 - a[b [08/Dec/2026:10:11:12 +0000] "GET /.env HTTP/1.1" 404 1 "-" "x"`)
	if !ok || e.Path != "/.env" || e.Status != 404 {
		t.Fatalf("%v %+v", ok, e)
	}
}

func TestGoogleCloudVMIsNotGooglebot(t *testing.T) {
	op := claimedCrawler("Googlebot/2.1")
	if inDomains("vm-1.bc.googleusercontent.com", crawlerOps[op].domains) {
		t.Fatal("rented Google Cloud VM passes as Googlebot")
	}
	if !inDomains("x.gae.googleusercontent.com", crawlerOps[op].domains) {
		t.Fatal("App Engine crawler refused")
	}
}
