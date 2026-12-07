package service

// Datagram sessions. UDP has no connection and no handshake, so two problems
// that TCP solves for free have to be solved here. First, the protocol
// emulators are written against net.Conn; packetConn gives each source address
// its own conn fed by the listener, so a UDP emulator uses the same Session
// machinery, limits and recording as a TCP one. Second, the source address of
// a datagram is not proven: anyone can forge it. A decoy that answered a small
// forged request with a large reply would become a reflection amplifier
// against the forged address, the abuse that makes open SLP, SSDP and
// memcached servers dangerous. The write bound below makes that impossible,
// and Session.VerifiedSource keeps a forged source from being banned.

import (
	"net"
	"os"
	"sync"
	"time"
)

// packetTrustAfter is how many datagrams a source must send before a reply may
// be larger than what it sent. A spoofed source rarely sends more than one, so
// until then the persona cannot be used to reflect more bytes at a victim than
// the attacker spent; afterwards replies stay within packetMaxGain of input.
// The bound is cumulative over the session, not per datagram, so it holds
// however the attacker splits the traffic. A gain of 2 still lets a real
// client complete a handshake whose replies are larger than its requests,
// while giving an attacker nothing worth the cost of forging.
const (
	packetTrustAfter = 2
	packetMaxGain    = 2
)

// packetConn is one source's view of a UDP socket. The listener owns the
// socket and pushes that source's datagrams into in; replies only ever go back
// to src.
type packetConn struct {
	pc  net.PacketConn
	src net.Addr
	in  <-chan []byte

	mu        sync.Mutex
	rest      []byte
	rdl       time.Time
	datagrams int
	inBytes   int64
	outBytes  int64

	closeOnce sync.Once
	closed    chan struct{}
}

// NewPacketSession returns a net.Conn for the datagrams one source sends to
// pc, so a persona runs over Serve's session machinery as it would over TCP.
// The caller delivers the source's datagrams on in and never closes it. A
// Read with a buffer of at least one datagram returns exactly one datagram;
// a smaller buffer gets the rest on the next Read.
func NewPacketSession(pc net.PacketConn, src net.Addr, in <-chan []byte) net.Conn {
	return &packetConn{pc: pc, src: src, in: in, closed: make(chan struct{})}
}

// Read returns the next datagram from this source, or the unread rest of the
// previous one. The deadline is implemented with a timer rather than on the
// shared socket, because the socket belongs to every source at once.
func (c *packetConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.rest) > 0 {
		n := copy(p, c.rest)
		c.rest = c.rest[n:]
		c.mu.Unlock()
		return n, nil
	}
	dl := c.rdl
	c.mu.Unlock()

	var timeout <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	case b := <-c.in:
		c.mu.Lock()
		defer c.mu.Unlock()
		c.datagrams++
		c.inBytes += int64(len(b))
		n := copy(p, b)
		c.rest = b[n:]
		return n, nil
	}
}

// Write sends p to the source as one datagram, or drops it silently, as the
// network would, when it would break the reflection bound. Reporting success
// for a dropped datagram is deliberate: an emulator that saw an error would
// end the session, and the point is only that the bytes do not leave.
func (c *packetConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.mu.Lock()
	allowed := c.inBytes
	if c.datagrams >= packetTrustAfter {
		allowed = c.inBytes * packetMaxGain
	}
	if c.outBytes+int64(len(p)) > allowed {
		c.mu.Unlock()
		return len(p), nil
	}
	c.outBytes += int64(len(p))
	c.mu.Unlock()
	if _, err := c.pc.WriteTo(p, c.src); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close ends this source's view only. The shared socket stays open for every
// other source; the listener owns it and closes it on shutdown.
func (c *packetConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *packetConn) LocalAddr() net.Addr  { return c.pc.LocalAddr() }
func (c *packetConn) RemoteAddr() net.Addr { return c.src }

func (c *packetConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl = t
	c.mu.Unlock()
	return nil
}

// Writes never block on a UDP socket for long enough to need a deadline.
func (c *packetConn) SetWriteDeadline(time.Time) error { return nil }
