package webguard

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	// ProxyWindow is how long a suspicious request through a proxy keeps
	// the "log the real client IP" warning up: long enough to see on a
	// weekly look, short enough that a fixed log format clears it.
	ProxyWindow    = 7 * 24 * time.Hour
	proxyAddrsMax  = 8
	frontingEvery  = time.Hour
	frontingLookup = 5 * time.Second
)

type proxyAddr struct {
	Provider string    `json:"provider,omitempty"`
	Hits     int64     `json:"hits"`
	Last     time.Time `json:"last"`
}

// ProxyAddr is a proxy that suspicious requests arrived through. Provider
// names the CDN, empty for a private hop or an operator-declared proxy.
type ProxyAddr struct {
	IP       string    `json:"ip"`
	Provider string    `json:"provider,omitempty"`
	Hits     int64     `json:"hits"`
	Last     time.Time `json:"last"`
}

func unixDay(t time.Time) int64 { return t.Unix() / 86400 }

func (s *state) noteProxyHit(ip, provider string, now time.Time) {
	d := unixDay(now)
	s.ProxyDaily[d]++
	for k := range s.ProxyDaily {
		if k <= d-int64(ProxyWindow/(24*time.Hour)) {
			delete(s.ProxyDaily, k)
		}
	}
	a := s.ProxyAddrs[ip]
	if a == nil {
		s.pruneProxyAddrs(now)
		if len(s.ProxyAddrs) >= proxyAddrsMax {
			var oldest string
			for k, v := range s.ProxyAddrs {
				if oldest == "" || v.Last.Before(s.ProxyAddrs[oldest].Last) {
					oldest = k
				}
			}
			delete(s.ProxyAddrs, oldest)
		}
		a = &proxyAddr{}
		s.ProxyAddrs[ip] = a
	}
	a.Provider = provider
	a.Hits++
	a.Last = now
}

func (s *state) pruneProxyAddrs(now time.Time) {
	for k, v := range s.ProxyAddrs {
		if now.Sub(v.Last) > ProxyWindow {
			delete(s.ProxyAddrs, k)
		}
	}
}

func (s *state) proxyHits(now time.Time) int64 {
	d := unixDay(now)
	var n int64
	for k, v := range s.ProxyDaily {
		if k > d-int64(ProxyWindow/(24*time.Hour)) && k <= d {
			n += v
		}
	}
	return n
}

func (s *state) proxyAddrs(now time.Time) []ProxyAddr {
	var out []ProxyAddr
	for ip, a := range s.ProxyAddrs {
		if now.Sub(a.Last) <= ProxyWindow {
			out = append(out, ProxyAddr{IP: ip, Provider: a.Provider, Hits: a.Hits, Last: a.Last})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

// hidesVisitors: a private hop or declared proxy always stands in for real
// visitors; a CDN address only when the site is served through that CDN.
// Called with mu held.
func (g *Guard) hidesVisitors(ip string) bool {
	p := g.proxy.cdn(ip)
	return p == "" || g.fronting[p]
}

func (g *Guard) watchFronting(ctx context.Context) {
	t := time.NewTicker(frontingEvery)
	defer t.Stop()
	for {
		g.refreshFronting(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// refreshFronting resolves the site's own hostnames and records which CDNs
// they point at.
func (g *Guard) refreshFronting(ctx context.Context) {
	g.mu.Lock()
	hosts := g.st.siteHostnames()
	g.mu.Unlock()
	found := map[string]bool{}
	for _, h := range hosts {
		lctx, cancel := context.WithTimeout(ctx, frontingLookup)
		addrs, err := g.res.LookupIPAddr(lctx, h)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p := g.proxy.cdn(a.IP.String()); p != "" {
				found[p] = true
			}
		}
	}
	g.mu.Lock()
	g.fronting = found
	g.mu.Unlock()
}

// siteHostnames are the hosts the site's own pages refer from, by the same
// test sameSite uses, so a stray referer is not taken for the site.
func (s *state) siteHostnames() []string {
	var top int64
	for _, c := range s.SiteHosts {
		top = max(top, c)
	}
	var out []string
	for h, n := range s.SiteHosts {
		if n >= siteHostMinN && n*10 >= top && net.ParseIP(h) == nil {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// ProxyWarning tells the operator which proxy hides their visitors and how
// to log the real client address behind it.
func ProxyWarning(hits int64, addrs []ProxyAddr) string {
	var ips []string
	cdn := ""
	for _, a := range addrs {
		ips = append(ips, a.IP)
		if a.Provider != "" {
			cdn = a.Provider
		}
	}
	via := "a proxy or load balancer"
	header := "real_ip_header X-Forwarded-For"
	switch cdn {
	case "":
	case "cloudflare":
		via, header = "Cloudflare", "real_ip_header CF-Connecting-IP"
	default:
		via = "the " + cdn + " CDN"
	}
	who := ""
	if len(ips) > 0 {
		who = " (" + strings.Join(ips, ", ") + ")"
	}
	return fmt.Sprintf("%d suspicious request%s in the last %d days came through %s%s, so the real visitor is hidden and nothing from it is banned. "+
		"Log the real client IP: nginx set_real_ip_from <its ranges> and %s; apache mod_remoteip; Traefik forwardedHeaders.trustedIPs.",
		hits, plural(hits), int(ProxyWindow/(24*time.Hour)), via, who, header)
}

func plural(n int64) string {
	if n == 1 {
		return ""
	}
	return "s"
}
