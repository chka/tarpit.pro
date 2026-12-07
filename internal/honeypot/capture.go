// Payload capture for the banner and tarpit path.
//
// A connection's bytes are kept as a contiguous prefix in memory, bounded per
// connection by maxBytes and across all connections by a shared budget. When
// the operator sets a capture limit above what the platform accepts, the full
// stream is also written to a spill file so it can be uploaded separately.
// Reading happens in two phases: a fast read until the client goes quiet, then
// (under the tarpit) a one-byte-per-delay drain that holds the socket open.

package honeypot

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// Loaders such as Mirai write a request in several segments with short
	// gaps; a client quiet for this long has finished sending.
	DefaultCaptureIdle = 1500 * time.Millisecond
	// The default per-connection cap is 16 KiB, enough for any login attempt
	// or exploit request line. The platform can raise it per account through
	// a configuration update, up to MaxCaptureMaxBytes, so that whole
	// dropper scripts and small binaries are kept.
	DefaultCaptureMaxBytes = 16 << 10
	MaxCaptureMaxBytes     = 1 << 20
	// The agent runs on customer servers, so payload memory above the floor is
	// bounded across all connections rather than per connection.
	DefaultCaptureBudgetBytes = 64 << 20
	// Every connection may keep this much without touching the budget. The
	// floor is not reserved from the budget, so a full budget never starves
	// the small captures that carry most of the evidence. With connSem the
	// floor alone is bounded at 1000 * 16 KiB = 16 MiB.
	captureFloorBytes = 16 << 10

	// The tarpit hold is computed as tarpitHoldBytes * delay * 2, a figure
	// sized for draining a 4 KiB request at one byte per delay with slack.
	// At any delay above about 15 ms that exceeds maxConnDuration, so in
	// practice the hold equals maxConnDuration and this constant only matters
	// for very short delays.
	tarpitHoldBytes = 4096
	// How long a client that has sent nothing is waited for without a tarpit.
	// Port scanners often connect and wait for a banner; 30 seconds is long
	// enough to see whether anything follows and short enough to free the slot.
	silentClientWait = 30 * time.Second
	// readChunkBytes is the scratch buffer for one Read. It bounds a single
	// syscall, not the capture; keep() copies what it is allowed to keep.
	readChunkBytes = 8 << 10
)

// ClampCaptureMaxBytes maps a configured or remote cap onto the supported
// range; zero or negative means the default. The lower bound is the floor,
// because a cap below it would only discard evidence without saving memory
// that the floor already permits.
func ClampCaptureMaxBytes(n int) int {
	switch {
	case n <= 0:
		return DefaultCaptureMaxBytes
	case n < captureFloorBytes:
		return captureFloorBytes
	case n > MaxCaptureMaxBytes:
		return MaxCaptureMaxBytes
	}
	return n
}

// captureBudget is a counting semaphore over bytes, shared by every
// connection. It accounts for buffer capacity above each connection's floor.
type captureBudget struct {
	mu    sync.Mutex
	used  int
	limit int
}

// reserve grants up to n bytes, possibly fewer when the budget is nearly spent.
// A partial grant is deliberate: a large capture that cannot have everything
// still keeps as much as is left rather than nothing.
func (b *captureBudget) reserve(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	g := min(n, b.limit-b.used)
	if g <= 0 {
		return 0
	}
	b.used += g
	return g
}

func (b *captureBudget) free(n int) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
}

func (b *captureBudget) inUse() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// captureParams is the per-connection snapshot of the capture settings. It is
// taken under h.mu in handleConnection so a runtime change cannot alter a
// capture halfway through.
type captureParams struct {
	tarpitDelay       time.Duration // > 0 keeps draining slowly after capture
	idle              time.Duration
	maxBytes          int   // kept in memory and sent to the platform
	limit             int64 // operator cap; above maxBytes the stream goes to spillDir
	spillDir          string
	spillName         string // file name stem, e.g. the source and port
	firstByteDeadline time.Time
	holdDeadline      time.Time // never read past this
	budget            *captureBudget
}

// captured is what one connection sent: the in-memory prefix, and when the
// operator's limit is above it, the whole stream in a file.
type captured struct {
	payload   []byte
	total     int64  // bytes kept in all, payload plus the spilled remainder
	spillPath string // "" unless the stream outgrew memory
	release   func()
}

// collectPayload records what the client sends until it goes quiet, closes
// or reaches the cap, then (under the tarpit) keeps the socket and drains
// it a byte per delay until the hold deadline.
//
// The two phases are separate because capture and delay pull in opposite
// directions. Draining a byte per delay from the first byte would keep only
// about 40 bytes of a request at a 3 second delay and a 2 minute lifetime,
// far too little to recognise an exploit. Reading freely first keeps the
// evidence; slowing down afterwards still holds the attacker's socket.
//
// release returns the budget reservation and must be called once the payload
// is no longer held.
func collectPayload(ctx context.Context, conn net.Conn, p captureParams) captured {
	c := &capture{max: p.maxBytes, floor: min(captureFloorBytes, p.maxBytes), budget: p.budget, limit: p.limit}
	if p.limit > int64(p.maxBytes) && p.spillDir != "" {
		c.spillDir, c.spillName = p.spillDir, p.spillName
	}
	open := c.readUntilQuiet(ctx, conn, p.firstByteDeadline, p.idle, p.holdDeadline)
	if open && p.tarpitDelay > 0 {
		c.slowDrain(ctx, conn, p.tarpitDelay, p.holdDeadline)
	}
	out := captured{payload: c.buf, total: int64(len(c.buf))}
	if c.spill != nil {
		if err := c.spill.Close(); err != nil && c.spillErr == nil {
			c.spillErr = err
		}
		if c.spillErr != nil {
			log.Printf("Payload capture to %s failed after %d bytes: %v", c.spill.Name(), c.spilled, c.spillErr)
		}
		out.total, out.spillPath = c.spilled, c.spill.Name()
	}
	var once sync.Once
	out.release = func() {
		once.Do(func() {
			if c.reserved > 0 {
				c.budget.free(c.reserved)
			}
		})
	}
	return out
}

// capture is the state of one connection's capture. Bytes are accepted by
// keep() in arrival order and never reordered, so the payload is always a
// prefix of the stream and the spill file, when present, is the whole kept
// stream from byte zero.
type capture struct {
	buf      []byte
	max      int
	floor    int
	reserved int  // budget held for capacity above floor
	memFull  bool // the in-memory prefix is complete
	done     bool // stopped storing; later bytes are drained, not kept, so what is kept stays a contiguous prefix
	budget   *captureBudget

	limit     int64 // 0 means max is the only cap
	seen      int64 // bytes accepted against limit
	spillDir  string
	spillName string
	spill     *os.File
	spilled   int64
	spillErr  error
}

// keep accepts the next bytes read from the connection. The operator limit is
// applied first, then memory takes what fits and any remainder goes to the
// spill file. Once nothing more can be kept the capture is marked done, which
// makes readUntilQuiet stop reading fast; slowDrain may still call keep, which
// then discards.
func (c *capture) keep(p []byte) {
	if c.done || len(p) == 0 {
		return
	}
	if c.limit > 0 && int64(len(p)) > c.limit-c.seen {
		p = p[:c.limit-c.seen]
	}
	c.seen += int64(len(p))
	rest := c.keepMem(p)
	if c.spillDir != "" && c.spillErr == nil && (len(rest) > 0 || c.spill != nil) {
		c.writeSpill(rest)
	}
	switch {
	case c.limit > 0 && c.seen >= c.limit:
		c.done = true
	case c.memFull && (c.spillDir == "" || c.spillErr != nil):
		c.done = true
	}
}

// keepMem appends what fits in memory and returns the part that did not.
func (c *capture) keepMem(p []byte) []byte {
	if c.memFull {
		return p
	}
	if need := len(c.buf) + len(p); need > cap(c.buf) {
		c.grow(need)
	}
	n := min(len(p), cap(c.buf)-len(c.buf))
	c.buf = append(c.buf, p[:n]...)
	if n < len(p) || len(c.buf) >= c.max {
		c.memFull = true
	}
	return p[n:]
}

// writeSpill opens the file on first overflow and starts it with the memory
// prefix, so the file alone holds the whole stream in order. The directory is
// created 0700 and the file by os.CreateTemp (0600) because it holds raw
// attacker payloads, possibly live malware, that no other local user should
// read. Path separators and colons in the name stem (IPv6 addresses) are
// replaced so the name is valid on Windows as well as Unix.
func (c *capture) writeSpill(rest []byte) {
	if c.spill == nil {
		if err := os.MkdirAll(c.spillDir, 0o700); err != nil {
			c.spillErr = err
			return
		}
		name := strings.NewReplacer(":", "_", "/", "_", "\\", "_").Replace(c.spillName)
		f, err := os.CreateTemp(c.spillDir, fmt.Sprintf("%s-%s-*.bin", time.Now().UTC().Format("20060102T150405Z"), name))
		if err != nil {
			c.spillErr = err
			return
		}
		c.spill = f
		if c.spillErr = c.write(c.buf); c.spillErr != nil {
			return
		}
	}
	c.spillErr = c.write(rest)
}

// write appends to the spill file and counts what was actually written, so
// total reflects the file even after a short write.
func (c *capture) write(p []byte) error {
	n, err := c.spill.Write(p)
	c.spilled += int64(n)
	return err
}

// grow reserves budget for capacity rather than length so the budget bounds
// the memory actually allocated. When the budget is short the buffer grows
// only as far as it was granted, which is never below the floor.
func (c *capture) grow(need int) {
	newCap := min(max(need, 2*cap(c.buf), 512), c.max)
	if over := newCap - c.floor - c.reserved; over > 0 {
		c.reserved += c.budget.reserve(over)
		newCap = min(newCap, c.floor+c.reserved)
	}
	if newCap <= cap(c.buf) {
		return
	}
	nb := make([]byte, len(c.buf), newCap)
	copy(nb, c.buf)
	c.buf = nb
}

// readUntilQuiet reads until the client is silent for idle, the capture is
// done or the hold deadline passes. The first read waits until firstByte
// (clients that never speak are waited for longer than the gap between
// segments of one that has started). Each later read waits only idle.
//
// It reports whether the connection is still open, that is whether it ended
// on a timeout or the cap rather than EOF or an error. Only an open
// connection is worth handing to the tarpit.
func (c *capture) readUntilQuiet(ctx context.Context, conn net.Conn, firstByte time.Time, idle time.Duration, hold time.Time) bool {
	scratch := make([]byte, readChunkBytes)
	deadline := earliest(firstByte, hold)
	for !c.done {
		if ctx.Err() != nil {
			return false
		}
		conn.SetReadDeadline(deadline)
		n, err := conn.Read(scratch)
		c.keep(scratch[:n])
		if err != nil {
			var ne net.Error
			return errors.As(err, &ne) && ne.Timeout()
		}
		deadline = earliest(time.Now().Add(idle), hold)
	}
	return true
}

// slowDrain is the tarpit: one byte per delay keeps the attacker's socket and
// scanner thread tied up once its send buffer fills. Reading a byte at a time,
// rather than not reading at all, lets the drain notice when the client gives
// up (Read returns EOF or a reset) and free the slot early, and keeps any
// late bytes in order behind the captured prefix while the cap allows.
//
// The read deadline is set once to the hold deadline, so a Read that blocks
// because the client has stopped sending still returns in time.
func (c *capture) slowDrain(ctx context.Context, conn net.Conn, delay time.Duration, deadline time.Time) {
	conn.SetReadDeadline(deadline)
	one := make([]byte, 1)
	t := time.NewTimer(delay)
	defer t.Stop()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !time.Now().Before(deadline) {
			return
		}
		n, err := conn.Read(one)
		c.keep(one[:n])
		if err != nil {
			return
		}
		t.Reset(delay)
	}
}

// SpillDir is where captures larger than the platform accepts are written,
// relative to the agent's data directory.
func SpillDir(base string) string { return filepath.Join(base, "payloads") }

// earliest returns the earlier of two times. Each read deadline is clamped to
// the hold deadline so no single read can outlive the connection's budget.
func earliest(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
