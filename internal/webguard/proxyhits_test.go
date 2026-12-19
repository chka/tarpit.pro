package webguard

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A Worker, crawler or WARP user on Cloudflare's network reaching a site
// that is not behind Cloudflare is a client, not a proxy hiding visitors.
func TestCDNClientIsNoProxyWarning(t *testing.T) {
	res := &fakeResolver{fwd: map[string][]string{"shop.example": {"203.0.113.10"}}}
	g, s, _ := testGuard(t, Config{}, res)
	g.st.SiteHosts["shop.example"] = 50
	g.refreshFronting(context.Background())
	g.handleLine(line("104.22.204.68", "/contact", 404, browserUA))
	if n := g.Status().ProxyHits; n != 0 {
		t.Fatalf("proxy hits %d from a CDN client", n)
	}
	if len(s.all()) != 0 {
		t.Fatal("a CDN address must still never be banned")
	}
}

func TestCDNFrontingSiteWarns(t *testing.T) {
	res := &fakeResolver{fwd: map[string][]string{"shop.example": {"104.21.3.4"}}}
	g, _, _ := testGuard(t, Config{}, res)
	g.st.SiteHosts["shop.example"] = 50
	g.refreshFronting(context.Background())
	g.handleLine(line("104.22.204.68", "/contact", 404, browserUA))
	st := g.Status()
	if st.ProxyHits != 1 || len(st.ProxyAddrs) != 1 || st.ProxyAddrs[0].IP != "104.22.204.68" || st.ProxyAddrs[0].Provider != "cloudflare" {
		t.Fatalf("status %d %+v", st.ProxyHits, st.ProxyAddrs)
	}
}

func TestPrivateHopWarnsAndNamesItself(t *testing.T) {
	g, _, _ := testGuard(t, Config{}, nil)
	g.handleLine(line("172.20.0.2", "/contact", 404, browserUA))
	st := g.Status()
	if st.ProxyHits != 1 || len(st.ProxyAddrs) != 1 || st.ProxyAddrs[0].Provider != "" {
		t.Fatalf("status %d %+v", st.ProxyHits, st.ProxyAddrs)
	}
}

func TestProxyWarningClearsAfterWindow(t *testing.T) {
	g, _, clk := testGuard(t, Config{}, nil)
	g.handleLine(line("10.0.0.5", "/contact", 404, browserUA))
	clk.add(ProxyWindow + 24*time.Hour)
	if st := g.Status(); st.ProxyHits != 0 || len(st.ProxyAddrs) != 0 {
		t.Fatalf("still warning: %d %+v", st.ProxyHits, st.ProxyAddrs)
	}
}

func TestTrustedOverridesCDNProvider(t *testing.T) {
	ps, err := newProxySet([]string{"104.22.204.68"})
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := ps.lookup("104.22.204.68"); !ok || p != "" {
		t.Fatalf("declared proxy: %q %v", p, ok)
	}
	if p := ps.cdn("104.22.204.69"); p != "cloudflare" {
		t.Fatalf("cdn %q", p)
	}
}

func TestSiteHostnamesSkipStrayReferers(t *testing.T) {
	s := newState(time.Now(), 7)
	s.SiteHosts = map[string]int64{"ringside.example": 135, "www.google.com": 6, "1.2.3.4": 200, "rare.example": 2}
	if got := s.siteHostnames(); len(got) != 1 || got[0] != "ringside.example" {
		t.Fatalf("%v", got)
	}
}

func TestProxyWarningNamesProxyAndHeader(t *testing.T) {
	cf := ProxyWarning(1, []ProxyAddr{{IP: "104.22.204.68", Provider: "cloudflare"}})
	if !strings.Contains(cf, "1 suspicious request in") || !strings.Contains(cf, "Cloudflare (104.22.204.68)") || !strings.Contains(cf, "CF-Connecting-IP") {
		t.Fatal(cf)
	}
	lb := ProxyWarning(3, []ProxyAddr{{IP: "172.20.0.2"}})
	if !strings.Contains(lb, "3 suspicious requests") || !strings.Contains(lb, "load balancer (172.20.0.2)") || !strings.Contains(lb, "X-Forwarded-For") {
		t.Fatal(lb)
	}
}
