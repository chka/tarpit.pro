package service

// Process-wide memory accounting for captured data. Every byte a session
// keeps (inbound stream, recorded replies, files, command strings and the
// bookkeeping around them) is charged to one shared counter, and the counter
// is consulted both when a session is admitted and before every read. The
// accounting is approximate by design: it tracks what the agent chose to keep,
// not what the Go runtime allocated, which is why the budget is set well below
// physical memory.

import (
	"os"
	"strconv"
	"strings"
	"sync/atomic"
)

// Each session may hold up to MaxBytes inbound plus MaxBytes of files, and
// each persona 200 sessions, so the per-session caps alone allow far more than
// the agent's memory limit. maxHeldBytes bounds what all collector sessions
// hold together; past it, new sessions are refused like those over the
// persona cap, and running ones finish within their own limits.
var maxHeldBytes int64 = 256 << 20

// heldBytes is the sum of Session.held over every live session plus bytes
// held through hold. It is an atomic rather than guarded by a lock so that
// Read, which consults it on every call, never contends across sessions.
var heldBytes atomic.Int64

// memoryExhausted gates admission. It is checked without reserving anything,
// so several sessions admitted together may each start; Session.Read then
// bounds each of them by budgetLeft, which is what actually holds the line.
func memoryExhausted() bool { return heldBytes.Load() >= maxHeldBytes }

// budgetLeft is what all sessions together may still hold.
func budgetLeft() int64 { return maxHeldBytes - heldBytes.Load() }

// holdLocked charges n captured bytes to the process-wide budget.
func (s *Session) holdLocked(n int) {
	// A goroutine the emulator left behind can still read after release;
	// charging it then would leak budget for good.
	if s.released {
		return
	}
	s.held += int64(n)
	heldBytes.Add(int64(n))
}

// hold charges n bytes an emulator holds outside the session (a data
// channel's buffer) until unhold.
func (s *Session) hold(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.holdLocked(n)
}

// unhold gives back bytes charged with hold. After release the session's
// charge is already zero, so a late unhold must not subtract again.
func (s *Session) unhold(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released {
		return
	}
	s.held -= int64(n)
	heldBytes.Add(-int64(n))
}

// release returns the session's bytes once it has ended; the attack built
// from it next is short lived.
func (s *Session) release() {
	s.mu.Lock()
	n := s.held
	s.held, s.released = 0, true
	s.mu.Unlock()
	heldBytes.Add(-n)
}

// Session capture budget bounds for SetMaxBytes. Bots push whole binaries
// over scp, sftp and ftp, and droppers carrying several packed payloads run
// to hundreds of megabytes; a cut file leaves an unpacker nothing whole.
const (
	minSessionBytes = 8 << 20
	maxSessionBytes = 512 << 20
	// headroom keeps the rest of the agent alive beside one full capture.
	headroom = 64 << 20
)

// SetMaxBytes sets the per-session capture budget and sizes the process-wide
// budget to the machine: captured files are held in memory until upload, so
// the shared budget is 40% of RAM (never less than its default) and a single
// session never exceeds that less headroom. Call it before any listener
// starts.
func SetMaxBytes(n int64) int64 {
	n = max(minSessionBytes, min(n, maxSessionBytes))
	if ram := totalRAM(); ram > 0 {
		// 40% of RAM: append can briefly double a buffer, so held bytes
		// under-count real use by up to half.
		budget := max(maxHeldBytes, ram*4/10)
		maxHeldBytes = budget
		n = max(minSessionBytes, min(n, budget-headroom))
	}
	DefaultLimits.MaxBytes = n
	return n
}

// totalRAM reads MemTotal from /proc/meminfo; 0 where there is none.
func totalRAM() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				return kb << 10
			}
		}
	}
	return 0
}
