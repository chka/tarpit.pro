package service

// Cross-session login memory. Emulators let a login succeed on the
// DefaultLoginAfter-th attempt so that a bot proceeds to what it came to do
// (run commands, upload a payload) and that behaviour is captured too. This
// file remembers attempts across connections so the rule works against the
// common bruteforcer that reconnects for every guess.

import (
	"net"
	"sync"
	"time"
)

// Most bruteforcers open a new connection for every guess, so a per-session
// count would never reach DefaultLoginAfter. Attempts are remembered per
// persona and source for loginTTL, so the guess that reconnects third still
// gets in. Bounded: at loginCap entries, expired ones go first, then 1% of
// the rest. An entry is a short string and two words, so the cap keeps the
// book to a few megabytes even when every slot is filled by a distinct
// source. An hour is longer than the gap between guesses of any wordlist run
// worth capturing, and short enough that a source returning the next day
// starts again from the first attempt.
const (
	loginTTL = time.Hour
	loginCap = 100_000
)

type loginEntry struct {
	n    int
	seen time.Time
}

type loginBook struct {
	mu sync.Mutex
	m  map[string]loginEntry
}

var logins = &loginBook{m: make(map[string]loginEntry)}

// attempt counts one more try and returns how many came before it. The count
// stops at DefaultLoginAfter because nothing reads beyond it, and an entry
// that has expired starts again from zero rather than being deleted first.
func (b *loginBook) attempt(key string, now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.m[key]
	if ok && now.Sub(e.seen) > loginTTL {
		e, ok = loginEntry{}, false
	}
	if !ok && len(b.m) >= loginCap {
		b.evictLocked(now)
	}
	prior := e.n
	if e.n < DefaultLoginAfter {
		e.n++
	}
	e.seen = now
	b.m[key] = e
	return prior
}

// evictLocked makes room when the book is full. Map iteration order is
// unspecified in Go, which here serves as a cheap random choice of which live
// entries to drop.
func (b *loginBook) evictLocked(now time.Time) {
	for k, e := range b.m {
		if now.Sub(e.seen) > loginTTL {
			delete(b.m, k)
		}
	}
	// Freeing a slice at once keeps a flood of new sources from paying a full
	// sweep on every attempt.
	for k := range b.m {
		if len(b.m) < loginCap-loginCap/100 {
			return
		}
		delete(b.m, k)
	}
}

// loginKey is "" for sources that are not a remote IP: loopback and in-process
// pipes come from the box itself and never share a bruteforcer's history.
func loginKey(service string, addr net.Addr) string {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	}
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return service + "|" + sourceIP(ip)
}

// sourceIP groups IPv6 by /64, as the honeypot's per-source limit does. A
// single host is normally given a whole /64, so counting each address would
// let one bruteforcer reset its attempts by rotating the interface ID.
func sourceIP(ip net.IP) string {
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return ip.String()
}
