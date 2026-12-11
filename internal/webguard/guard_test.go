package webguard

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeResolver struct {
	ptr map[string][]string
	fwd map[string][]string
	err error
}

func (r *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if r.err != nil {
		return nil, r.err
	}
	n, ok := r.ptr[addr]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
	}
	return n, nil
}

func (r *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	var out []net.IPAddr
	for _, a := range r.fwd[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(a)})
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

type sink struct {
	mu      sync.Mutex
	attacks []*honeypot.Attack
}

func (s *sink) emit(a *honeypot.Attack) { s.mu.Lock(); s.attacks = append(s.attacks, a); s.mu.Unlock() }
func (s *sink) all() []*honeypot.Attack {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*honeypot.Attack(nil), s.attacks...)
}

func testGuard(t *testing.T, cfg Config, res Resolver) (*Guard, *sink, *fakeClock) {
	t.Helper()
	if cfg.DataDir == "" {
		cfg.DataDir = t.TempDir()
	}
	if len(cfg.Logs) == 0 {
		cfg.Logs = []string{"/nonexistent/access.log"}
	}
	if res == nil {
		res = &fakeResolver{}
	}
	clk := &fakeClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	s := &sink{}
	g, err := newGuard(cfg, s.emit, res, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	return g, s, clk
}

func line(ip, path string, status int, ua string) string {
	return fmt.Sprintf(`%s - - [08/Dec/2026:12:00:00 +0000] "GET %s HTTP/1.1" %d 10 "-" "%s"`, ip, path, status, ua)
}

func allChanges(state string) map[string]string {
	m := map[string]string{}
	for _, f := range LogFamilies {
		m[f] = state
	}
	return m
}

func TestGuardLearningEmitsUnbannedThenArmedBans(t *testing.T) {
	verifyDelay = 0
	g, s, _ := testGuard(t, Config{}, nil)
	g.handleLine(line("203.0.113.1", "/.env", 404, browserUA))
	a := s.all()
	if len(a) != 1 || a[0].WasBanned || a[0].AttackType != "web-learn:secret_files" ||
		a[0].Service != "web" || a[0].TargetPort != 443 || a[0].SourceIP != "203.0.113.1" || a[0].ID == "" {
		t.Fatalf("%+v", a)
	}

	refused, err := SetFamilies(g.cfg.DataDir, allChanges(StateEverywhere), false)
	if err != nil || len(refused) != len(LogFamilies) || !strings.Contains(RefusalText(refused), "secret_files: confidence 0% < 100%") {
		t.Fatalf("arm at ~0%% confidence: %v %v", refused, err)
	}
	if _, err := SetFamilies(g.cfg.DataDir, map[string]string{FamilyWebshells: StateEverywhere}, true); err != nil {
		t.Fatal(err)
	}
	if !g.Sync() {
		t.Fatal("guard did not adopt arm")
	}
	if f, _ := g.Status().Family(FamilyWebshells); f.State != StateEverywhere || f.ArmedAt == nil {
		t.Fatalf("%+v", f)
	}
	g.handleLine(line("203.0.113.2", "/wso.php", 404, browserUA))
	a = s.all()
	if len(a) != 2 || !a[1].WasBanned || a[1].AttackType != "web:webshells" {
		t.Fatalf("%+v", a[1])
	}
	// Other families keep learning.
	g.handleLine(line("203.0.113.3", "/.git/config", 404, browserUA))
	if a = s.all(); len(a) != 3 || a[2].WasBanned {
		t.Fatalf("%+v", a[2])
	}
	g.sync()
	st, _ := LoadStatus(g.cfg.DataDir)
	if f, _ := st.Family(FamilyWebshells); f.State != StateEverywhere || f.DetectionsTotal != 1 || f.DetectingIPs != 1 {
		t.Fatalf("%+v", f)
	}
	if f, _ := g.Status().Family(FamilySecretFiles); f.State != StateLearning || f.DetectionsTotal != 2 || f.Detections24h != 2 {
		t.Fatalf("%+v", f)
	}

	if err := Relearn(g.cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	g.sync()
	if st := g.Status(); len(st.Detections) != 0 {
		t.Fatalf("relearn not adopted: %+v", st)
	}
	if f, _ := g.Status().Family(FamilyWebshells); f.State != StateLearning {
		t.Fatalf("%+v", f)
	}
}

func TestOffFamilyFallsThroughToNextRule(t *testing.T) {
	g, s, _ := testGuard(t, Config{}, nil)
	if _, err := g.SetFamilies(map[string]string{FamilyTraversal: StateOff, FamilyExploits: StateEverywhere}, true); err != nil {
		t.Fatal(err)
	}
	// traversal matches first but is off; the payload rule (exploits) still bans
	g.handleLine(line("203.0.113.1", "/x/../../etc/passwd", 404, browserUA))
	if a := s.all(); len(a) != 1 || a[0].AttackType != "web:exploits" || !a[0].WasBanned {
		t.Fatalf("%+v", a)
	}
	g.handleLine(line("203.0.113.2", "/a/../b", 404, browserUA))
	if len(s.all()) != 1 {
		t.Fatal("off family detected")
	}
}

func TestSetFamiliesValidates(t *testing.T) {
	g, _, _ := testGuard(t, Config{}, nil)
	for _, c := range []map[string]string{{"nope": StateEverywhere}, {FamilyBurst: "on"}, {FamilyMaze: StateEverywhere}} {
		if _, err := g.SetFamilies(c, true); err == nil {
			t.Fatalf("%v accepted", c)
		}
	}
}

func TestGuardNeverArmsByItself(t *testing.T) {
	g, _, clk := testGuard(t, Config{LearnDays: 5}, nil)
	clk.add(400 * 24 * time.Hour)
	g.handleLine(line("203.0.113.1", "/", 200, browserUA))
	st := g.Status()
	for _, f := range st.Families {
		if f.State != StateLearning {
			t.Fatalf("%+v", f)
		}
	}
	if !st.ReminderDue {
		t.Fatalf("%+v", st)
	}
}

func TestGuardCooldown(t *testing.T) {
	g, s, clk := testGuard(t, Config{}, nil)
	g.handleLine(line("203.0.113.1", "/.env", 404, browserUA))
	g.handleLine(line("203.0.113.1", "/.git/config", 404, browserUA))
	if len(s.all()) != 1 {
		t.Fatalf("cooldown let %d through", len(s.all()))
	}
	if f, _ := g.Status().Family(FamilySecretFiles); f.DetectionsTotal != 2 {
		t.Fatal("suppressed detection not counted")
	}
	clk.add(emitCooldown + time.Second)
	g.handleLine(line("203.0.113.1", "/.env", 404, browserUA))
	if len(s.all()) != 2 {
		t.Fatal("cooldown never expired")
	}
}

func TestBurstThresholdAllowlistExempt(t *testing.T) {
	g, s, clk := testGuard(t, Config{BurstThreshold: 10, Exceptions: []config.WebException{{ID: "exc_1", Path: "/api/", Match: config.WebExceptionPrefix}}}, nil)
	g.handleLine(line("198.51.100.1", "/known/page", 200, browserUA))
	g.handleLine(line("198.51.100.2", "/known/page", 200, browserUA)) // learned: two addresses served it
	ip := "203.0.113.9"
	for i := 0; i < 9; i++ {
		g.handleLine(line(ip, fmt.Sprintf("/missing-%d", i), 404, browserUA))
	}
	// repeats, learned paths, excepted paths and non-miss statuses add nothing
	g.handleLine(line(ip, "/missing-1", 404, browserUA))
	g.handleLine(line(ip, "/known/page", 404, browserUA))
	g.handleLine(line(ip, "/api/v1/x", 401, browserUA))
	g.handleLine(line(ip, "/gone", 410, browserUA))
	g.handleLine(line(ip, "/err", 500, browserUA))
	if len(s.all()) != 0 {
		t.Fatalf("fired early: %+v", s.all()[0])
	}
	g.handleLine(line(ip, "/missing-9", 404, browserUA))
	if a := s.all(); len(a) != 1 || a[0].AttackType != "web-learn:burst" {
		t.Fatalf("%+v", a)
	}

	// The window slides: misses spread out never add up.
	ip2 := "203.0.113.10"
	for i := 0; i < 30; i++ {
		g.handleLine(line(ip2, fmt.Sprintf("/m%d", i), 404, browserUA))
		clk.add(10 * time.Second)
	}
	if len(s.all()) != 1 {
		t.Fatal("slow misses fired a burst")
	}
}

func TestBurstLibraryWeight(t *testing.T) {
	g, s, _ := testGuard(t, Config{BurstThreshold: 20}, nil)
	for i := 0; i < 5; i++ { // 5 x (1+3)
		g.handleLine(line("203.0.113.3", fmt.Sprintf("/x%d", i), 404, "python-requests/2.31"))
	}
	if len(s.all()) != 1 {
		t.Fatalf("library weight: %d attacks", len(s.all()))
	}
}

func TestProxyNeverEmits(t *testing.T) {
	g, s, _ := testGuard(t, Config{TrustedProxies: []string{"192.0.2.0/24"}, BurstThreshold: 2}, nil)
	for _, ip := range []string{"104.16.1.1", "2606:4700::1", "192.0.2.7", "127.0.0.1", "10.0.0.5"} {
		g.handleLine(line(ip, "/.env", 404, "sqlmap"))
		g.handleLine(line(ip, "/a", 404, browserUA))
		g.handleLine(line(ip, "/b", 404, browserUA))
	}
	if len(s.all()) != 0 {
		t.Fatalf("proxy emitted %+v", s.all()[0])
	}
	if g.Status().ProxyHits == 0 {
		t.Fatal("proxy hits not counted")
	}
	if !g.proxyWarned {
		t.Fatal("no warning")
	}
}

func runVerifier(t *testing.T, g *Guard) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go g.ver.run(ctx)
}

func waitReprocess(t *testing.T, g *Guard) {
	t.Helper()
	select {
	case ip := <-g.verCh:
		g.reprocess(ip)
	case <-time.After(2 * time.Second):
		t.Fatal("verification never finished")
	}
}

func TestCrawlerVerified(t *testing.T) {
	res := &fakeResolver{
		ptr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}},
		fwd: map[string][]string{"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
	}
	g, s, _ := testGuard(t, Config{TrapPaths: []string{"/old-crm/", "/x-archive/"}}, res)
	runVerifier(t, g)
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	g.handleLine(line("66.249.66.1", "/x-archive/", 404, ua))
	waitReprocess(t, g)
	g.handleLine(line("66.249.66.1", "/old-crm/", 404, ua)) // cached now
	if len(s.all()) != 0 {
		t.Fatalf("verified Googlebot emitted %+v", s.all()[0])
	}
}

func TestCrawlerFake(t *testing.T) {
	res := &fakeResolver{
		ptr: map[string][]string{"203.0.113.50": {"googlebot.com.evil.example."}, "203.0.113.51": {"crawl.googlebot.com."}},
		fwd: map[string][]string{"crawl.googlebot.com": {"66.249.66.9"}},
	}
	ua := "Googlebot/2.1"
	for _, ip := range []string{"203.0.113.50", "203.0.113.51", "203.0.113.52"} {
		g, s, _ := testGuard(t, Config{BurstThreshold: 18}, res)
		runVerifier(t, g)
		g.handleLine(line(ip, "/a", 404, ua))
		waitReprocess(t, g)
		g.handleLine(line(ip, "/b", 404, ua)) // each miss weighs 1, +5 for the failed claim
		g.handleLine(line(ip, "/c", 404, ua))
		if a := s.all(); len(a) != 1 || a[0].AttackType != "web-learn:burst" {
			t.Fatalf("%s: fake Googlebot not weighted: %+v", ip, a)
		}
	}
}

func TestCrawlerDNSOutageSpares(t *testing.T) {
	res := &fakeResolver{err: &net.DNSError{Err: "timeout", IsTimeout: true}}
	g, s, _ := testGuard(t, Config{TrapPaths: []string{"/trap/"}}, res)
	runVerifier(t, g)
	g.handleLine(line("66.249.66.1", "/trap/", 404, "Googlebot/2.1"))
	waitReprocess(t, g)
	g.handleLine(line("66.249.66.1", "/trap/", 404, "Googlebot/2.1"))
	if len(s.all()) != 0 {
		t.Fatal("undecided crawler was punished")
	}
}

func TestLoadStatusNotStarted(t *testing.T) {
	st, err := LoadStatus(t.TempDir())
	if err != nil || !st.NotStarted || len(st.Families) != len(LogFamilies) {
		t.Fatalf("%v %+v", err, st)
	}
}

func TestStatePersists(t *testing.T) {
	g, _, _ := testGuard(t, Config{}, nil)
	g.handleLine(line("203.0.113.1", "/shop/item/42", 200, browserUA))
	g.handleLine(line("203.0.113.2", "/shop/item/43", 200, browserUA))
	g.sync()
	g2, _, _ := testGuard(t, Config{DataDir: g.cfg.DataDir}, nil)
	if !g2.st.allowed("/shop/item/77") || g2.st.Requests != 2 {
		t.Fatalf("%+v", g2.st)
	}
}

func TestRunTailsAndSaves(t *testing.T) {
	dir := t.TempDir()
	logPath := dir + "/access.log"
	appendTo(t, logPath, line("203.0.113.1", "/.env", 404, browserUA)+"\n") // history, skipped
	s := &sink{}
	g, err := newGuard(Config{Logs: []string{logPath}, DataDir: dir}, s.emit, &fakeResolver{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.Run(ctx); close(done) }()
	time.Sleep(100 * time.Millisecond)
	appendTo(t, logPath, line("203.0.113.2", "/.git/HEAD", 404, browserUA)+"\n")
	deadline := time.Now().Add(3 * time.Second)
	for len(s.all()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	a := s.all()
	if len(a) != 1 || a[0].SourceIP != "203.0.113.2" {
		t.Fatalf("%+v", a)
	}
	if st, _ := LoadStatus(dir); st.Detections[RuleSensitiveFile] != 1 {
		t.Fatalf("%+v", st)
	}
}
