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
func CDNRanges() []string { return cdnRanges() }

func cdnRanges() []string {
	var out []string
	files, _ := fs.ReadDir(cdnFiles, "cdnranges")
	for _, f := range files {
		b, err := cdnFiles.ReadFile("cdnranges/" + f.Name())
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				out = append(out, l)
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
	nets  []*net.IPNet
	hosts map[string]bool // single addresses, most of Bunny's list
}

func newProxySet(trusted []string) (*proxySet, error) {
	ps := &proxySet{hosts: map[string]bool{}}
	for _, c := range append(cdnRanges(), trusted...) {
		c = strings.TrimSpace(c)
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
		if ones, bits := n.Mask.Size(); ones == bits {
			ps.hosts[n.IP.String()] = true
			continue
		}
		ps.nets = append(ps.nets, n)
	}
	return ps, nil
}

func (ps *proxySet) contains(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ps.hosts[ip.String()] {
		return true
	}
	for _, n := range ps.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
