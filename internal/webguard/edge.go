package webguard

import (
	"sort"
	"time"
)

// A proxy or load balancer on a public address that nobody declared looks,
// in the log, like one very busy visitor. Classifying one is a trust
// decision an attacker would love to trigger, so it takes days of
// proxy-shaped traffic, and even then the address is only a suspect: its
// bans are withheld and the operator confirms it into trusted_proxies.
const (
	// The hourly tracker only nominates candidates.
	edgeWindow   = time.Hour
	edgeMinUAs   = 15
	edgeMinOK    = 500
	edgeSharePct = 30
	edgeMaxIPs   = 50000

	candidateMax      = 64
	candidateMinAge   = 72 * time.Hour
	candidateMinUAs   = 100
	candidateSharePct = 20
	suspectMax        = 16
	suspectForget     = 30 * 24 * time.Hour
	taintedMax        = 4096
)

type edgeIP struct {
	uas map[uint64]struct{}
	ok  int64
}

type edgeTracker struct {
	start time.Time
	ips   map[string]*edgeIP
	ok    int64
}

func newEdgeTracker() *edgeTracker { return &edgeTracker{ips: map[string]*edgeIP{}} }

// observe records one normal request (a known page served) and reports
// whether ip looked proxy-like this hour.
func (t *edgeTracker) observe(ip, ua string, now time.Time) bool {
	if now.Sub(t.start) >= edgeWindow {
		t.start, t.ips, t.ok = now, map[string]*edgeIP{}, 0
	}
	e := t.ips[ip]
	if e == nil {
		if len(t.ips) >= edgeMaxIPs {
			return false
		}
		e = &edgeIP{uas: map[uint64]struct{}{}}
		t.ips[ip] = e
	}
	if ua != "" && len(e.uas) < edgeMinUAs {
		e.uas[pathHash(ua)] = struct{}{}
	}
	e.ok++
	t.ok++
	return len(e.uas) >= edgeMinUAs || (e.ok >= edgeMinOK && e.ok*100 >= t.ok*edgeSharePct)
}

// edgeCandidate is an address watched over days before it may be suspected.
type edgeCandidate struct {
	First  time.Time `json:"first"`
	UAs    []uint64  `json:"uas"`
	OK     int64     `json:"ok"`
	Base   int64     `json:"base"` // the site's normal requests when watching began
	Assets bool      `json:"assets,omitempty"`
}

func (c *edgeCandidate) addUA(ua string) {
	if ua == "" || len(c.UAs) >= candidateMinUAs {
		return
	}
	h := pathHash(ua)
	for _, x := range c.UAs {
		if x == h {
			return
		}
	}
	c.UAs = append(c.UAs, h)
}

// observeEdge feeds one request from a non-proxy address to the edge
// classifier. normal is a known page served; asset is a page asset served
// with a same-site referer.
func (s *state) observeEdge(ip, ua string, normal, asset, hourlyHit bool, now time.Time) {
	if normal {
		s.NormalTotal++
	}
	if _, ok := s.Edges[ip]; ok && normal {
		s.Edges[ip] = now
	}
	c := s.Candidates[ip]
	if c == nil {
		if !hourlyHit || s.Tainted[ip] || len(s.Candidates) >= candidateMax {
			return
		}
		if _, ok := s.Edges[ip]; ok {
			return
		}
		c = &edgeCandidate{First: now, Base: s.NormalTotal - 1}
		s.Candidates[ip] = c
	}
	c.addUA(ua)
	if normal {
		c.OK++
	}
	if asset {
		c.Assets = true
	}
	site := s.NormalTotal - c.Base
	if now.Sub(c.First) >= candidateMinAge && len(c.UAs) >= candidateMinUAs && c.Assets &&
		site > 0 && c.OK*100 >= site*candidateSharePct && len(s.Edges) < suspectMax {
		s.Edges[ip] = now
		delete(s.Candidates, ip)
		s.resetAll("new proxy edge "+ip, now)
	}
}

// taintEdge: an address that sent an unambiguous attack is no proxy we
// would ever vouch for.
func (s *state) taintEdge(ip string) {
	delete(s.Candidates, ip)
	delete(s.Edges, ip)
	if len(s.Tainted) >= taintedMax {
		s.Tainted = map[string]bool{}
	}
	s.Tainted[ip] = true
}

func (s *state) suspectedEdges(now time.Time) []string {
	var out []string
	for ip, t := range s.Edges {
		if now.Sub(t) > suspectForget {
			delete(s.Edges, ip)
			continue
		}
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// taintingFamilies are the detections no proxy forwards on its own behalf.
var taintingFamilies = map[string]bool{
	FamilySecretFiles: true, FamilyTraversal: true, FamilyExploits: true, FamilyWebshells: true,
}
