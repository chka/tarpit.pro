package agent

import (
	"fmt"
	"hash/fnv"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

// This file is the flood guard used in honey collector mode.
//
// A collector bans nothing, so a broken bot that loops (a Mirai router that
// never sees its infection take, a web fuzzer) fills the attack store with
// thousands of copies of one session. By the time a source crosses either
// line below we already hold its first sessions and their samples, so the
// rest is noise and the source is banned locally.
const (
	floodRateWindow = 10 * time.Minute
	floodRateMax    = 60 // sessions from one source in floodRateWindow
	floodRepeatSpan = time.Hour
	floodRepeatMax  = 10 // identical sessions from one source in floodRepeatSpan
	floodBanFor     = 24 * time.Hour
	// floodMaxSources caps the number of tracked sources. A spoofing or widely
	// distributed flood must not turn the guard itself into a memory problem;
	// past the cap new sources are simply not tracked.
	floodMaxSources = 50000
	// floodMaxShapes caps distinct session shapes per source. A source that
	// varies every session cannot exhaust memory; once full, only shapes
	// already seen keep counting.
	floodMaxShapes = 64
)

// floodKey is what one sender controls: an IPv6 host gets a whole /64, so
// counting per address would let it rotate past the guard indefinitely.
func floodKey(ip string) string {
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return ip
	}
	return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

type floodSource struct {
	rateStart   time.Time
	rate        int
	repeatStart time.Time
	shapes      map[uint64]int
	last        time.Time
	banned      bool
}

type floodGuard struct {
	mu      sync.Mutex
	sources map[string]*floodSource
	calls   int
}

func newFloodGuard() *floodGuard { return &floodGuard{sources: map[string]*floodSource{}} }

// guessLines carry one password guess each: a plain login, or a
// challenge-response (VNC DES, NetNTLMv2, SIP digest) whose server challenge
// is fresh every session, so keeping them would make every guess look new.
var guessLines = []string{"login ", "USER ", "PASS ", "vnc_des ", "netntlmv2 ", "sip auth "}

// shapeOf is what a looping bot repeats: the port, service, attack type and
// its commands with the guesses dropped, since wordlists vary only those.
func shapeOf(a *honeypot.Attack) uint64 {
	h := fnv.New64a()
	fmt.Fprintf(h, "%d|%s|%s|", a.TargetPort, a.Service, a.AttackType)
	for _, c := range a.Commands {
		if isGuess(c) {
			continue
		}
		h.Write([]byte(c))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// observe counts one session and returns why its address should be banned,
// or "" while it is still worth hearing. first is true the first time its
// source crosses a line; every later session from a flooding IPv6 /64 is
// returned again, so each rotated address is banned when it shows up.
func (g *floodGuard) observe(a *honeypot.Attack, now time.Time) (why string, first bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// Sweep idle sources every thousand calls, or sooner when the table is over
	// its cap, so the cost of cleaning is spread thinly over normal traffic.
	g.calls++
	if g.calls%1000 == 0 || len(g.sources) > floodMaxSources {
		for ip, s := range g.sources {
			if now.Sub(s.last) > floodRepeatSpan {
				delete(g.sources, ip)
			}
		}
	}
	key := floodKey(a.SourceIP)
	s := g.sources[key]
	if s == nil {
		if len(g.sources) >= floodMaxSources {
			return "", false
		}
		s = &floodSource{rateStart: now, repeatStart: now, shapes: map[uint64]int{}}
		g.sources[key] = s
	}
	s.last = now
	if s.banned {
		if key != a.SourceIP {
			return "flooding from " + key, false
		}
		return "", false
	}
	// Both counters use fixed windows that restart when they expire. That is
	// coarser than a sliding window but needs no per-session history.
	if now.Sub(s.rateStart) > floodRateWindow {
		s.rateStart, s.rate = now, 0
	}
	if now.Sub(s.repeatStart) > floodRepeatSpan {
		s.repeatStart, s.shapes = now, map[uint64]int{}
	}
	s.rate++
	k := shapeOf(a)
	if len(s.shapes) < floodMaxShapes || s.shapes[k] > 0 {
		s.shapes[k]++
	}
	switch {
	case s.rate >= floodRateMax:
		s.banned = true
		return strconv.Itoa(s.rate) + " sessions in " + floodRateWindow.String(), true
	case s.shapes[k] >= floodRepeatMax:
		s.banned = true
		return strconv.Itoa(s.shapes[k]) + " identical sessions in " + floodRepeatSpan.String(), true
	}
	return "", false
}

func isGuess(c string) bool {
	for _, p := range guessLines {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}
