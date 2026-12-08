package service

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

// Limits bound one session. Idle is the longest the client may stay silent
// (and the longest a single write may block); Total is the session's whole
// lifetime from the moment it is created; MaxBytes caps the inbound bytes
// kept, the outbound bytes recorded and, separately, the bytes of captured
// files. A zero field takes the DefaultLimits value.
type Limits struct {
	Idle, Total time.Duration
	MaxBytes    int64
}

// DefaultLimits apply to every stream session. A minute of silence is longer
// than any scripted client pauses between steps but short enough that a
// connection left open by a crashed bot frees its slot soon. Ten minutes is
// enough for an interactive operator to run a dropper end to end. MaxBytes is
// raised at start-up by SetMaxBytes to fit the machine.
var DefaultLimits = Limits{60 * time.Second, 10 * time.Minute, 8 << 20}

// DefaultLoginAfter is the attempt on which a fake login succeeds: early enough
// that a bot's wordlist reaches it, late enough that it has handed over more
// than one pair first.
const DefaultLoginAfter = 3

const (
	// The receiver closes an agent stream on a message over 4 MiB, so all
	// that rides inline in one attack (transcript as hex and text, commands,
	// base64 files) is kept under inlineBudget encoded bytes; the rest goes
	// through the payload upload.
	inlineBudget = 2 << 20
	// transcriptInline is the transcript head that rides as the payload; a
	// longer transcript is also spilled whole.
	transcriptInline = 256 << 10
	// A session keeps at most maxCommands lines (credentials and
	// destinations included) and maxCommandBytes of their text, so a flood
	// of one-byte commands cannot grow memory or the attack message.
	maxCommands     = 1000
	maxCommandBytes = 128 << 10
	maxCommandLen   = 4 << 10
	// maxEvents bounds transcript bookkeeping; past it reads and writes are
	// folded into the last event of their direction.
	maxEvents = 64 << 10
	// eventCost is what one event struct holds besides its data.
	eventCost = 72
	// stringCost is a recorded string's header and allocation overhead.
	stringCost = 32
	// maxOutboundFactor ends a session that has written this many times its
	// MaxBytes: no emulator answers that much for real, and it bounds every
	// amplification an emulator's own caps missed.
	maxOutboundFactor = 2
	// maxFiles keeps a session's upload indexes within what the platform
	// accepts (0..63, 0 being the transcript).
	maxFiles   = 63
	bannerMax  = 1 << 10
	transcript = "transcript"
)

// Event is one read or write on the session, as the bytes crossed the wire.
// Adjacent reads or writes may be folded into one Event (see recordLocked),
// so an Event marks a turn in the conversation rather than a single syscall.
type Event struct {
	Inbound bool
	At      time.Time
	Data    []byte
}

// event stores inbound bytes as an offset into Session.inbound so the
// transcript does not hold a second copy of up to MaxBytes.
type event struct {
	inbound bool
	at      time.Time
	off, n  int
	data    []byte
}

type capturedFile struct {
	name string
	data []byte
}

// Session wraps an attacker connection and records everything a collector
// sees and says. It enforces its own limits so no emulator can hold a slot or
// memory past them, and once a limit is hit the connection is closed while
// everything captured so far is kept.
//
// Session implements net.Conn, which is what lets an emulator hand it to
// crypto/tls, golang.org/x/crypto/ssh or net/http unchanged: those libraries
// then read and write through the same accounting as a hand-written parser.
// Besides the raw transcript it holds what the emulator understood from it:
// credentials, commands, destinations the client asked to reach, files it
// sent, exploit names it matched and an attack type. Attack turns all of that
// into the record the agent reports.
//
// All fields after mu are guarded by it. conn, service, port, lim and end
// never change after NewSession.
type Session struct {
	conn    net.Conn
	service string
	port    int
	lim     Limits
	end     time.Time

	mu       sync.Mutex
	events   []event
	inbound  []byte
	outBytes int64
	sent     int64
	// lastIn and lastOut index the latest event of each direction, for
	// folding once maxEvents is reached.
	lastIn, lastOut int
	readDL          time.Time
	writeDL         time.Time
	creds           []honeypot.Credentials
	attempts        int
	held            int64
	released        bool
	// prior is what the same source tried on this persona in earlier
	// sessions, read at this session's first attempt.
	prior      int
	commands   []string
	cmdBytes   int
	cmdDropped int
	lastCred   *honeypot.Credentials
	dests      []string
	files      []capturedFile
	fileBytes  int64
	attackType string
	exploits   []string
	// verified is set once a datagram source has answered something only a
	// reader of our replies could know, so a forged UDP source is never banned.
	verified bool
}

// NewSession wraps conn for the persona named service on port. The Total
// clock starts here, not at the first byte, so a client that connects and
// never speaks is still bounded.
func NewSession(conn net.Conn, service string, port int, lim Limits) *Session {
	if lim.Idle <= 0 {
		lim.Idle = DefaultLimits.Idle
	}
	if lim.Total <= 0 {
		lim.Total = DefaultLimits.Total
	}
	if lim.MaxBytes <= 0 {
		lim.MaxBytes = DefaultLimits.MaxBytes
	}
	return &Session{
		conn:    conn,
		service: service,
		port:    port,
		lim:     lim,
		end:     time.Now().Add(lim.Total),
		lastIn:  -1,
		lastOut: -1,
	}
}

// deadline is the earliest of the idle window, the session's end and any
// deadline the emulator set itself.
func (s *Session) deadline(own time.Time) time.Time {
	d := time.Now().Add(s.lim.Idle)
	if s.end.Before(d) {
		d = s.end
	}
	if !own.IsZero() && own.Before(d) {
		d = own
	}
	return d
}

// Read reads from the client, keeping every byte for the transcript. The
// buffer is shortened to what the session's MaxBytes and the process-wide
// budget still allow, so the cap is exact rather than overshot by one read.
// The connection deadline is set on every call to the earliest of the idle
// window, the session end and the emulator's own read deadline.
func (s *Session) Read(p []byte) (int, error) {
	s.mu.Lock()
	room := s.lim.MaxBytes - int64(len(s.inbound))
	limit := s.deadline(time.Time{})
	dl, own := limit, false
	if !s.readDL.IsZero() && s.readDL.Before(limit) {
		dl, own = s.readDL, true
	}
	s.mu.Unlock()
	// The process-wide budget is consulted before every read, not only
	// at session start: otherwise sessions admitted together can each fill
	// their own cap and take the agent past its memory together.
	room = min(room, budgetLeft())
	if room <= 0 || !time.Now().Before(s.end) {
		s.conn.Close()
		return 0, io.EOF
	}
	if int64(len(p)) > room {
		p = p[:room]
	}
	s.conn.SetReadDeadline(dl)
	n, err := s.conn.Read(p)
	if n > 0 {
		s.mu.Lock()
		s.inbound = append(s.inbound, p[:n]...)
		s.holdLocked(n)
		s.recordLocked(true, n, nil)
		s.mu.Unlock()
	}
	// A limit ends the session for good. Reporting it as a timeout would
	// invite an emulator to retry and spin; only the emulator's own deadline
	// stays a timeout, because servers like net/http rely on that.
	if ne, ok := err.(net.Error); ok && ne.Timeout() && !own {
		s.conn.Close()
		return n, io.EOF
	}
	return n, err
}

// Write sends to the client. Everything is sent, but only the first MaxBytes
// of output are kept in the transcript; the rest is counted towards the
// maxOutboundFactor bound and otherwise forgotten, since the emulator can
// always reproduce what it said.
func (s *Session) Write(p []byte) (int, error) {
	s.mu.Lock()
	dl := s.deadline(s.writeDL)
	over := s.sent >= maxOutboundFactor*s.lim.MaxBytes
	s.mu.Unlock()
	if over || !time.Now().Before(s.end) {
		s.conn.Close()
		return 0, net.ErrClosed
	}
	s.conn.SetWriteDeadline(dl)
	n, err := s.conn.Write(p)
	if n > 0 {
		s.mu.Lock()
		s.sent += int64(n)
		if keep := min(int64(n), s.lim.MaxBytes-s.outBytes, budgetLeft()); keep > 0 {
			s.recordLocked(false, int(keep), p[:keep])
			s.outBytes += keep
			s.holdLocked(int(keep))
		}
		s.mu.Unlock()
	}
	return n, err
}

// recordLocked adds n bytes to the transcript. A read or write that follows
// one of the same direction within a second is folded into it, so a client
// sending one byte per segment, or an emulator echoing per byte, does not
// cost an event struct per byte. Past maxEvents everything is folded.
func (s *Session) recordLocked(inbound bool, n int, data []byte) {
	now := time.Now()
	last := s.lastOut
	if inbound {
		last = s.lastIn
	}
	tail := len(s.events) - 1
	fold := last >= 0 && (len(s.events) >= maxEvents || last == tail && now.Sub(s.events[last].at) < time.Second)
	switch {
	case fold && inbound:
		// Inbound bytes are contiguous in s.inbound, so the last inbound
		// event simply covers the new ones too.
		s.events[last].n = len(s.inbound) - s.events[last].off
		return
	case fold:
		s.events[last].data = append(s.events[last].data, data...)
		return
	case len(s.events) >= maxEvents:
		// The first event of a direction past the cap: inbound bytes are
		// still in s.inbound, outbound ones are dropped from the record.
		if !inbound {
			return
		}
	}
	e := event{inbound: inbound, at: now}
	if inbound {
		e.off, e.n = len(s.inbound)-n, n
		s.lastIn = len(s.events)
	} else {
		e.data = append([]byte(nil), data...)
		s.lastOut = len(s.events)
	}
	s.events = append(s.events, e)
	s.holdLocked(eventCost)
}

// The net.Conn methods let emulators run TLS, SSH and HTTP servers over the
// session without bypassing its limits. The deadline setters only record the
// emulator's wish; Read and Write apply it together with the session's own
// limits, so a library that clears its deadline (sets the zero time) cannot
// lift the idle or total bound.

func (s *Session) Close() error         { return s.conn.Close() }
func (s *Session) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *Session) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

func (s *Session) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDL, s.writeDL = t, t
	s.mu.Unlock()
	return nil
}

func (s *Session) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDL = t
	s.mu.Unlock()
	return nil
}

func (s *Session) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDL = t
	s.mu.Unlock()
	return nil
}

// AddCredential records one login attempt. Every pair is kept as a command
// line, since Attack.Credentials only has room for the last one.
func (s *Session) AddCredential(user, pass string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, pass = clip(user), clip(pass)
	c := honeypot.Credentials{Username: user, Password: pass}
	s.lastCred = &c
	if s.addCommandLocked("login " + user + ":" + pass) {
		s.creds = append(s.creds, c)
	}
	s.noteAttemptLocked()
}

// clip bounds one recorded string. It cuts on a byte boundary, which may split
// a multi-byte rune; that is acceptable because attacker input is not valid
// UTF-8 to begin with often enough that nothing downstream may assume it.
func clip(v string) string { return v[:min(len(v), maxCommandLen)] }

// addCommandLocked keeps cmd within the session's command caps and charges
// it to the memory budget; past the caps it is only counted.
func (s *Session) addCommandLocked(cmd string) bool {
	cmd = clip(cmd)
	if len(s.commands) >= maxCommands || s.cmdBytes+len(cmd) > maxCommandBytes {
		s.cmdDropped++
		return false
	}
	s.commands = append(s.commands, cmd)
	s.cmdBytes += len(cmd)
	s.holdLocked(len(cmd) + stringCost)
	return true
}

// AddLoginAttempt counts a login whose secret is not a user:password pair
// (an NTLM response), for the DefaultLoginAfter rule.
func (s *Session) AddLoginAttempt() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noteAttemptLocked()
}

// noteAttemptLocked counts one login attempt in this session and in the
// cross-session book (logins.go). The book is read only on the first attempt
// of a session: later attempts in the same session are counted locally, so a
// client that guesses five times over one connection is not charged twice.
func (s *Session) noteAttemptLocked() {
	key := loginKey(s.service, s.conn.RemoteAddr())
	// A forged datagram source must not advance the count of the address
	// it claims, or anyone could pre-spend a real source's attempts.
	if _, udp := s.conn.(*packetConn); udp && !s.verified {
		key = ""
	}
	if key != "" {
		prior := logins.attempt(key, time.Now())
		if s.attempts == 0 {
			// Capped so a returning source still types one password first.
			s.prior = min(prior, DefaultLoginAfter-1)
		}
	}
	s.attempts++
}

// AddCommand records one command line or request the client issued, in the
// protocol's own terms (a shell line, an SQL statement, a Redis command). It is
// subject to the same caps as credentials and destinations.
func (s *Session) AddCommand(cmd string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addCommandLocked(cmd)
}

// AddDestination records where the attacker asked us to connect. Nothing is
// ever dialled; the destination also goes into Commands so it reaches the
// platform.
func (s *Session) AddDestination(hostport string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hostport = clip(hostport)
	if s.addCommandLocked("connect " + hostport) {
		s.dests = append(s.dests, hostport)
	}
}

// AddFile records a captured file. Every emulator and channel of the session
// shares one MaxBytes budget for file bytes, so no protocol that lets a small
// request name a large size (an SFTP offset, a repeated cat) can make one
// session hold more than that; a file past the budget is kept truncated.
func (s *Session) AddFile(name string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	room := min(s.lim.MaxBytes-s.fileBytes, budgetLeft())
	if len(s.files) >= maxFiles || room <= 0 {
		return
	}
	data = data[:min(int64(len(data)), room)]
	s.fileBytes += int64(len(data))
	s.files = append(s.files, capturedFile{name: name, data: append([]byte(nil), data...)})
	s.holdLocked(len(data))
}

// SetAttackType overrides the attack type the tarpit classifier would derive
// from the payload head, for an emulator that knows better (an FTP upload, an
// IPMI hash dump, an ActiveMQ exploit). The last call wins.
func (s *Session) SetAttackType(t string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attackType = t
}

// AddExploit notes a recognised exploit once; the list stays small however
// often a client repeats it. Sixteen names of at most 256 bytes is ample for a
// session that fires a whole exploit kit, and keeps a client that varies the
// name on every request from growing the record.
func (s *Session) AddExploit(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.exploits {
		if e == name {
			return
		}
	}
	if len(s.exploits) < 16 {
		name = name[:min(len(name), 256)]
		s.exploits = append(s.exploits, name)
		s.holdLocked(len(name) + stringCost)
	}
}

// SetVerifiedSource marks a datagram source as proven: the emulator calls it
// once the client has echoed a value it could only have learnt by receiving
// our reply (the IPMI session ID, a SIP digest nonce). Until then the source address
// may be forged and is neither banned nor charged login attempts.
func (s *Session) SetVerifiedSource() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verified = true
}

// VerifiedSource is always true for a stream, whose handshake proves the
// source, and true for datagrams only after SetVerifiedSource.
func (s *Session) VerifiedSource() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, udp := s.conn.(*packetConn); udp {
		return s.verified
	}
	return true
}

// LoginAttempts is the number of the latest attempt, counting the source's
// attempts on this persona in earlier sessions within loginTTL.
func (s *Session) LoginAttempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts + s.prior
}

// Destinations returns a copy of the host:port pairs recorded by
// AddDestination.
func (s *Session) Destinations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.dests...)
}

// Transcript returns the conversation so far. Data slices alias the session's
// own buffers rather than copying up to MaxBytes, so callers must treat them
// as read only. Inbound slices have their capacity capped, so an append by
// the caller copies instead of running into the next event's bytes.
func (s *Session) Transcript() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Event, len(s.events))
	for i, e := range s.events {
		out[i] = Event{Inbound: e.inbound, At: e.at, Data: e.data}
		if e.inbound {
			out[i].Data = s.inbound[e.off : e.off+e.n : e.off+e.n]
		}
	}
	return out
}

// banner is the first thing the emulator said, which is what the tarpit path
// reports as BannerSent.
func (s *Session) banner() string {
	for _, e := range s.events {
		if !e.inbound {
			return string(e.data[:min(len(e.data), bannerMax)])
		}
	}
	return ""
}

// Attack turns the session into one attack record. Tier stripping is the
// tarpit path's: free tiers get no payload fields and nothing is written to
// disk for them, since a spilled file would never be uploaded.
func (s *Session) Attack(remote *net.TCPAddr, start time.Time, tier string, spillDir string) *honeypot.Attack {
	s.mu.Lock()
	defer s.mu.Unlock()

	in := s.inbound
	a := honeypot.BuildAttackRecord(remote, s.port, s.banner(), start, in[:min(len(in), transcriptInline)], tier)
	a.Service = s.service
	// A datagram source can be forged; banning it would let anyone get a
	// third party banned across the fleet by spoofing one packet.
	if _, udp := s.conn.(*packetConn); udp && !s.verified {
		a.WasBanned = false
	}
	if !config.KeepsPayload(tier) {
		return a
	}

	if s.attackType != "" {
		a.AttackType = s.attackType
	}
	if s.lastCred != nil {
		last := *s.lastCred
		a.Credentials = &last
	}
	if len(s.commands) > 0 {
		a.Commands = append([]string(nil), s.commands...)
		if s.cmdDropped > 0 {
			a.Commands = append(a.Commands, fmt.Sprintf("... %d more commands dropped", s.cmdDropped))
		}
	} else {
		// The tarpit extractor's commands come from the payload head; hold
		// them to the same caps as recorded ones.
		a.Commands = capCommands(a.Commands)
	}
	if len(s.exploits) > 0 {
		a.Exploits = append([]string(nil), s.exploits...)
	}

	if len(in) <= transcriptInline && len(s.files) == 0 {
		return a
	}
	budget := inlineBudget - inlineCost(a)
	a.Files = make([]honeypot.PayloadFileRef, 0, len(s.files)+1)
	t := s.ref(a, 0, transcript, in, spillDir, &budget)
	if t.Path != "" {
		a.PayloadTotal, a.PayloadFile = int64(len(in)), t.Path
	}
	a.Files = append(a.Files, t)
	for i, f := range s.files {
		a.Files = append(a.Files, s.ref(a, i+1, f.name, f.data, spillDir, &budget))
	}
	return a
}

// capCommands applies the recorded-command caps to a list built elsewhere, and
// replaces the overflow with one line saying how much was dropped so that the
// reader of the record knows it is incomplete.
func capCommands(cmds []string) []string {
	n, size := 0, 0
	for n < len(cmds) && n < maxCommands && size+len(clip(cmds[n])) <= maxCommandBytes {
		size += len(clip(cmds[n]))
		cmds[n] = clip(cmds[n])
		n++
	}
	if n == len(cmds) {
		return cmds
	}
	return append(cmds[:n:n], fmt.Sprintf("... %d more commands dropped", len(cmds)-n))
}

// inlineCost is the encoded size of what already rides in the message.
func inlineCost(a *honeypot.Attack) int {
	b, err := json.Marshal(a)
	if err != nil {
		return inlineBudget
	}
	return len(b)
}

// ref describes one captured blob. While the message's inline budget lasts
// a file rides in FileData (the transcript head already rides as the
// payload); otherwise it is written to spillDir under the attack ID and index
// so the uploader can claim it. The SHA-256 is always computed over the whole
// blob, so the platform can deduplicate a sample and check an upload even when
// the bytes travel separately. Files are written mode 0600: they are attacker
// payloads, often live malware, and no other local user should read them.
// Sixteen bytes per inline file cover the JSON key and quoting around the
// base64 text.
func (s *Session) ref(a *honeypot.Attack, index int, name string, data []byte, spillDir string, budget *int) honeypot.PayloadFileRef {
	sum := sha256.Sum256(data)
	r := honeypot.PayloadFileRef{Index: index, Name: name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
	inline := index == 0 && len(data) <= transcriptInline
	if cost := base64.StdEncoding.EncodedLen(len(data)) + 16; index > 0 && cost <= *budget {
		*budget -= cost
		inline = true
	}
	if inline {
		if index > 0 {
			if a.FileData == nil {
				a.FileData = make(map[int][]byte)
			}
			a.FileData[index] = data
		}
		return r
	}
	if spillDir == "" {
		return r
	}
	path := filepath.Join(spillDir, fmt.Sprintf("%s-%d.bin", a.ID, index))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		log.Printf("Payload file %s: %v", path, err)
		os.Remove(path)
		return r
	}
	r.Path = path
	return r
}
