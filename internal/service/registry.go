package service

// The registry maps a persona name to its handlers and a port to the persona
// that answers it by default. It is the single point every connection passes
// through on its way to an emulator, so it is also where the two admission
// controls live: a per-persona concurrency cap and the process-wide memory
// budget (memory.go). See doc.go for the design as a whole.

import (
	"context"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// Handler runs one protocol emulator over a session until the client leaves or
// a limit closes it. It reads and writes only through s, never through the
// underlying connection, so every byte is recorded and every limit applies.
// ctx is cancelled when the agent shuts down; Serve also closes the connection
// then, so a handler blocked in Read returns without having to watch ctx.
type Handler func(ctx context.Context, s *Session)

// maxSessionsPerService bounds what one persona can hold at once, so a flood of
// handshakes on one port cannot take the agent's memory or starve the others.
// 200 is well above what a single scanner or botnet wave opens against one
// port in practice; a source over the cap is still reported, it just gets no
// conversation.
const maxSessionsPerService = 200

// persona is one registered emulator: a stream handler, a datagram handler or
// both, sharing one count of live sessions so that a protocol served on TCP and
// UDP (SIP) cannot hold twice the cap.
type persona struct {
	h Handler
	// udp serves the persona's datagrams; nil when it only speaks TCP.
	udp    Handler
	active atomic.Int32
}

var (
	regMu    sync.RWMutex
	handlers = map[string]*persona{}
	defaults = map[int]string{}
	// udpDefaults is kept apart from defaults because a port's TCP and UDP
	// sides are separate services (5060 is SIP on both, 623 is IPMI only on
	// UDP).
	udpDefaults = map[int]string{}
)

// Register adds a persona. ports are the ports it serves when a profile names
// no persona; a persona that only serves where it is chosen passes nil. A
// second default claim on a port panics, so which persona answers never
// depends on package init order. Register is meant to be called from init
// functions: a panic there stops the binary at start-up, where a clash is a
// programming error to be fixed rather than a condition to handle.
func Register(name string, ports []int, h Handler) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := handlers[name]; dup {
		panic(fmt.Sprintf("service: persona %q registered twice", name))
	}
	for _, p := range ports {
		if other, taken := defaults[p]; taken {
			panic(fmt.Sprintf("service: port %d already defaults to %q, %q must be selectable only", p, other, name))
		}
	}
	handlers[name] = &persona{h: h}
	for _, p := range ports {
		defaults[p] = name
	}
}

// Lookup returns the stream handler registered under name. It does not apply
// the concurrency cap or the memory budget; Serve does, and is what the agent
// calls for a connection.
func Lookup(name string) (Handler, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	p, ok := handlers[name]
	if !ok || p.h == nil {
		return nil, false
	}
	return p.h, true
}

// RegisterUDP gives a persona a datagram handler, creating the persona if it
// has no TCP side. ports are its UDP defaults, with the same duplicate rule as
// Register. Both sides share one session cap.
func RegisterUDP(name string, ports []int, h Handler) {
	regMu.Lock()
	defer regMu.Unlock()
	p, ok := handlers[name]
	if ok && p.udp != nil {
		panic(fmt.Sprintf("service: persona %q registered for UDP twice", name))
	}
	for _, port := range ports {
		if other, taken := udpDefaults[port]; taken {
			panic(fmt.Sprintf("service: UDP port %d already defaults to %q, %q must be selectable only", port, other, name))
		}
	}
	if !ok {
		p = &persona{}
		handlers[name] = p
	}
	p.udp = h
	for _, port := range ports {
		udpDefaults[port] = name
	}
}

// ServesUDP is true when the persona registered a datagram handler.
func ServesUDP(name string) bool {
	regMu.RLock()
	defer regMu.RUnlock()
	p, ok := handlers[name]
	return ok && p.udp != nil
}

// DefaultUDPPersona is the persona that answers datagrams on port when the
// profile names none, or "" when no emulator claims the port.
func DefaultUDPPersona(port int) string {
	regMu.RLock()
	defer regMu.RUnlock()
	return udpDefaults[port]
}

// DefaultPersona is the persona that answers connections on port when the
// profile names none, or "" when no emulator claims the port and the tarpit
// path serves it instead.
func DefaultPersona(port int) string {
	regMu.RLock()
	defer regMu.RUnlock()
	return defaults[port]
}

// activeSessions reports how many sessions the persona holds; tests use it to
// check that every exit path gives its slot back.
func activeSessions(name string) int32 {
	regMu.RLock()
	defer regMu.RUnlock()
	if p, ok := handlers[name]; ok {
		return p.active.Load()
	}
	return 0
}

// Serve runs the persona over conn and returns the session to report. It
// returns nil without touching conn when no such persona exists, so the
// caller can fall back to the tarpit path. Over the persona's concurrency cap
// or the process-wide memory budget the connection is closed at once and the
// empty session is still returned: the source is reported and banned like any
// other, but no emulator runs. Serve blocks until the handler returns, so the
// caller runs it on the connection's own goroutine.
func Serve(ctx context.Context, name string, conn net.Conn, port int) *Session {
	regMu.RLock()
	p, ok := handlers[name]
	regMu.RUnlock()
	if !ok || p.h == nil {
		return nil
	}
	return serveWith(ctx, p, p.h, name, conn, port, DefaultLimits)
}

// udpLimits are tighter than a stream's: a datagram source holds its slot
// without any handshake, so an idle or spoofed one must give it back soon.
// 256 KiB is far more than any of the UDP protocols here exchange in a real
// conversation, and small enough that thousands of forged sources cannot add
// up to a meaningful share of the memory budget.
var udpLimits = Limits{Idle: 15 * time.Second, Total: 2 * time.Minute, MaxBytes: 256 << 10}

// ServePacket runs the persona's datagram handler over a per-source conn from
// NewPacketSession, with the same contract as Serve.
func ServePacket(ctx context.Context, name string, conn net.Conn, port int) *Session {
	regMu.RLock()
	p, ok := handlers[name]
	regMu.RUnlock()
	if !ok || p.udp == nil {
		return nil
	}
	return serveWith(ctx, p, p.udp, name, conn, port, udpLimits)
}

// serveWith is the common path for every way into an emulator. The deferred
// calls run in reverse order and the order matters: the session is closed
// first, then the shutdown hook is removed, then the session's bytes go back
// to the memory budget and finally the concurrency slot is freed, so a new
// session can never be admitted against bytes that are about to be released.
func serveWith(ctx context.Context, p *persona, h Handler, name string, conn net.Conn, port int, lim Limits) *Session {
	s := NewSession(conn, name, port, lim)
	if memoryExhausted() || !p.acquire() {
		conn.Close()
		return s
	}
	defer p.active.Add(-1)
	defer s.release()
	// Closing on shutdown unblocks an emulator parked in a read.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer s.Close()
	run(ctx, h, s, name)
	return s
}

// acquire takes a concurrency slot. It is a compare and swap loop rather than
// Add followed by a check so that the count never overshoots the cap, even
// for a moment, under a burst of simultaneous connections.
func (p *persona) acquire() bool {
	for {
		n := p.active.Load()
		if n >= maxSessionsPerService {
			return false
		}
		if p.active.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// run contains a panic to the one session: emulators parse attacker input, and
// a crash there must not take down the agent or lose what was captured before.
// The session is returned to the caller as usual after a panic, so the source
// is still reported with everything recorded up to the fault, and the stack is
// logged so the parser bug can be found.
func run(ctx context.Context, h Handler, s *Session, name string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("Collector %s panicked: %v\n%s", name, r, debug.Stack())
		}
	}()
	h(ctx, s)
}

// goSafe runs f on its own goroutine with the same containment as run: a
// panic on a goroutine the handler started is outside run's recover and would
// otherwise end the whole agent.
func goSafe(name string, f func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("Collector %s panicked: %v\n%s", name, r, debug.Stack())
			}
		}()
		f()
	}()
}

// Unlisted is an emulator served outside the registry, for a caller that
// chooses the handler itself rather than by port or persona name (for
// example a listener that dispatches on something it has already read). It is
// held to the same session limits, concurrency cap and memory budget as a
// registered persona. Nothing in this edition constructs one; it is kept as an
// extension point.
type Unlisted struct {
	name string
	p    *persona
}

// NewUnlisted wraps h with its own concurrency cap. name labels the sessions
// and log lines; it is not entered into the registry, so it may repeat a
// registered name without clashing.
func NewUnlisted(name string, h Handler) *Unlisted {
	return &Unlisted{name: name, p: &persona{h: h}}
}

// Serve has the same contract as the package-level Serve, except that it never
// returns nil.
func (u *Unlisted) Serve(ctx context.Context, conn net.Conn, port int) *Session {
	return serveWith(ctx, u.p, u.p.h, u.name, conn, port, DefaultLimits)
}
