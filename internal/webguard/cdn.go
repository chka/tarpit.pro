package webguard

import (
	"embed"
	"fmt"
	"io/fs"
	"net"
	"strings"
)

// CDN edge ranges, one file per provider, each headed by the URL it came
// from and the date it was fetched. A CDN edge stands in for every visitor
// behind it, so these are refreshed from those URLs with each release.
//
//go:embed cdnranges/*.txt
var cdnFiles embed.FS

// CDNRanges are the embedded CDN edge ranges, for the maze exemption.
func CDNRanges() []string {
	var out []string
	for _, r := range cdnRanges() {
		out = append(out, r.cidr)
	}
	return out
}

type cdnRange struct{ cidr, provider string }

func cdnRanges() []cdnRange {
	var out []cdnRange
	files, _ := fs.ReadDir(cdnFiles, "cdnranges")
	for _, f := range files {
		b, err := cdnFiles.ReadFile("cdnranges/" + f.Name())
		if err != nil {
			continue
		}
		provider := strings.TrimSuffix(f.Name(), ".txt")
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				out = append(out, cdnRange{l, provider})
			}
		}
	}
	return out
}

// proxySet recognises addresses that stand in for the real client: a CDN
// edge, an operator-declared proxy, or a loopback/private hop (a local
// reverse proxy or load balancer). Banning one would cut off every visitor
// behind it.
type proxySet struct {
	nets  []proxyNet
	hosts map[string]string // single addresses, most of Bunny's list -> provider
	// declared are the operator's own proxies, whose X-Forwarded-For is true.
	declared []*net.IPNet
}

// proxyNet's provider names the CDN; "" is an operator-declared proxy.
type proxyNet struct {
	n        *net.IPNet
	provider string
}

func newProxySet(trusted []string) (*proxySet, error) {
	ps := &proxySet{hosts: map[string]string{}}
	all := cdnRanges()
	for _, t := range trusted {
		all = append(all, cdnRange{t, ""})
	}
	for _, r := range all {
		c := strings.TrimSpace(r.cidr)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			ip := net.ParseIP(c)
			if ip == nil {
				return nil, fmt.Errorf("trusted proxy %q is not an IP or CIDR", c)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			c = fmt.Sprintf("%s/%d", ip, bits)
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q: %w", c, err)
		}
		if r.provider == "" {
			ps.declared = append(ps.declared, n)
		}
		if ones, bits := n.Mask.Size(); ones == bits {
			// The operator's word wins over a CDN list for the same address.
			if _, seen := ps.hosts[n.IP.String()]; !seen || r.provider == "" {
				ps.hosts[n.IP.String()] = r.provider
			}
			continue
		}
		ps.nets = append(ps.nets, proxyNet{n, r.provider})
	}
	return ps, nil
}

func (ps *proxySet) isDeclared(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	for _, n := range ps.declared {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func (ps *proxySet) contains(ipStr string) bool {
	_, ok := ps.lookup(ipStr)
	return ok
}

// cdn names the CDN whose published range holds ip, or "" when ip is no
// CDN address or the operator declared it a proxy.
func (ps *proxySet) cdn(ipStr string) string {
	p, _ := ps.lookup(ipStr)
	return p
}

func (ps *proxySet) lookup(ipStr string) (provider string, ok bool) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return "", true
	}
	if p, ok := ps.hosts[ip.String()]; ok {
		if p == "" {
			return "", true
		}
		provider, ok = p, true
	}
	for _, n := range ps.nets {
		if n.n.Contains(ip) {
			if n.provider == "" {
				return "", true
			}
			if !ok {
				provider, ok = n.provider, true
			}
		}
	}
	return provider, ok
}
