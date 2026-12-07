package service

// SIP emulator.
//
// SIP (RFC 3261) sets up VoIP calls with HTTP-like text messages: a request
// line ("INVITE sip:0044... SIP/2.0") or status line, headers and an
// optional body, carried over UDP or TCP on 5060 and TLS on 5061. Responses
// are matched to requests by the Via, From, To, Call-ID and CSeq headers,
// which the server copies back. Authentication is HTTP Digest (RFC 2617 as
// profiled by RFC 3261 section 22): the server answers 401 with a nonce and
// the client repeats the request with an Authorization header holding an MD5
// response computed from the username, realm, password, nonce, method and
// URI.
//
// Who connects: SIP scanners (sipvicious and its descendants) that send
// OPTIONS to find PBXs; extension brute forcers that REGISTER with guessed
// extension numbers and passwords; and toll fraud bots that, once
// registered, send INVITEs to premium rate and international numbers so the
// victim pays for the calls.
//
// Why it answers the way it does: the server presents as Asterisk, the most
// common open-source PBX and the main target. OPTIONS is answered 200 with
// an Allow list, which is what puts the host on a scanner's list. REGISTER
// and INVITE are challenged with a 401 until the source has made
// DefaultLoginAfter authenticated attempts; then REGISTER succeeds and INVITE
// fails with 503, as a call does when the trunk is down, so the bot keeps
// dialling and revealing numbers. Replies never exceed the request in size,
// which keeps the UDP side from being useful as a reflection amplifier
// against a spoofed source.
//
// What it captures: every request line; the number dialled by each INVITE;
// every Authorization header's username, realm, URI, nonce and response. The
// stored credential is "digest:<realm>:<response>", not a password: the
// password is recoverable only by offline guessing against the recorded
// fields. A digest that echoes one of our own nonces also proves the source
// address was not spoofed (see recordAuth).
//
// Where it stops: no call is ever routed and no media (RTP) port is opened.
// Message bodies, usually SDP, are read and discarded.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

func init() {
	// One persona serves 5060 and 5061: the TLS side is recognised by its
	// handshake byte (0x16, a TLS record of type handshake), so a profile
	// that moves SIP to another port keeps both.
	Register("sip", []int{5060, 5061}, serveSIPStream)
	RegisterUDP("sip", []int{5060}, serveSIPPacket)
}

const (
	// sipServer and sipRealm are what a stock Asterisk sends in Server
	// headers and digest challenges; scanners fingerprint both.
	sipServer      = "Asterisk PBX 18.20.0"
	sipRealm       = "asterisk"
	sipMaxMessages = 1000
	sipMaxErrors   = 20
	sipMaxHeaders  = 64
	sipMaxLine     = 2048
	// sipMaxBody bounds a body skipped on a stream; a message announcing
	// more ends the session rather than being read to the end.
	sipMaxBody = 64 << 10
	// sipMaxRecorded truncates any attacker string before it is recorded or
	// echoed in a reply.
	sipMaxRecorded = 512
	// sipMaxDatagram is the largest UDP payload, so one read always holds a
	// whole datagram.
	sipMaxDatagram = 65535
)

type sipMsg struct {
	method, uri string
	isResponse  bool
	// hdr keeps the first value of each header by canonical long name, which
	// is all a 401 or 200 needs to echo.
	hdr     map[string]string
	via     []string
	bodyLen int
}

type sipState struct {
	s        *Session
	messages int
	errors   int
	tag      string
	// nonces are the last challenges we sent. A digest that echoes one
	// proves its sender reads our replies, so a datagram source that does
	// is not forged.
	nonces []string
}

// newSIPState starts a dialogue state. tag is our To-tag, constant for the
// session, which RFC 3261 requires a UAS to add to the To header of its
// responses.
func newSIPState(s *Session) *sipState {
	return &sipState{s: s, tag: sipRandHex(4)}
}

func sipRandHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// sipCompact maps RFC 3261 compact header forms to the long names.
var sipCompact = map[string]string{
	"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact", "l": "content-length",
}

// sipParseHead parses a start line and headers already split from the body.
// Via may repeat and every value is kept, up to 8, since a response must
// carry the whole Via stack back; other headers keep their first value.
func sipParseHead(lines []string) (*sipMsg, bool) {
	if len(lines) == 0 {
		return nil, false
	}
	m := &sipMsg{hdr: map[string]string{}}
	start := strings.Fields(lines[0])
	switch {
	case len(start) >= 1 && strings.HasPrefix(start[0], "SIP/"):
		m.isResponse = true
	case len(start) == 3 && strings.HasPrefix(start[2], "SIP/"):
		m.method, m.uri = strings.ToUpper(start[0]), start[1]
	default:
		return nil, false
	}
	for _, l := range lines[1:] {
		name, val, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if long, ok := sipCompact[name]; ok {
			name = long
		}
		val = strings.TrimSpace(val)
		if name == "via" {
			if len(m.via) < 8 {
				m.via = append(m.via, val)
			}
			continue
		}
		if _, seen := m.hdr[name]; !seen {
			m.hdr[name] = val
		}
	}
	if cl := m.hdr["content-length"]; cl != "" {
		n, err := strconv.Atoi(cl)
		if err != nil || n < 0 {
			return nil, false
		}
		m.bodyLen = n
	}
	return m, true
}

// sipSplitLines cuts at most sipMaxHeaders+1 lines out of one datagram's head.
func sipSplitLines(head string) []string {
	var lines []string
	for len(lines) <= sipMaxHeaders && head != "" {
		var l string
		l, head, _ = strings.Cut(head, "\n")
		l = strings.TrimRight(l, "\r")
		if len(l) > sipMaxLine {
			l = l[:sipMaxLine]
		}
		lines = append(lines, l)
	}
	return lines
}

// serveSIPPacket serves SIP over UDP. Each read is one datagram, whose head
// ends at the first blank line (CRLF CRLF, or bare LF LF from sloppy
// scanners); the body is not needed.
func serveSIPPacket(_ context.Context, s *Session) {
	st := newSIPState(s)
	buf := make([]byte, sipMaxDatagram)
	for {
		n, err := s.Read(buf)
		if n > 0 {
			raw := string(buf[:n])
			head, _, found := strings.Cut(raw, "\r\n\r\n")
			if !found {
				head, _, _ = strings.Cut(raw, "\n\n")
			}
			reply, ok := st.handle(sipSplitLines(head))
			if !ok {
				return
			}
			if reply != "" {
				// One reply per datagram, as a UDP server sends it.
				s.Write([]byte(reply))
			}
		}
		if err != nil {
			return
		}
	}
}

// sipPeeked replays what the TLS sniff buffered before the handshake reads.
type sipPeeked struct {
	net.Conn
	r *bufio.Reader
}

func (c sipPeeked) Read(p []byte) (int, error) { return c.r.Read(p) }

// serveSIPStream serves SIP over TCP, or TLS when the first byte opens a TLS
// handshake. On a stream, messages are framed by Content-Length, so the body
// must be consumed before the next head can be read.
func serveSIPStream(_ context.Context, s *Session) {
	var conn net.Conn = s
	br := bufio.NewReaderSize(s, 8<<10)
	if b, err := br.Peek(1); err == nil && b[0] == 0x16 {
		conf, err := selfSignedTLS()
		if err != nil {
			log.Printf("SIP TLS collector: certificate: %v", err)
			return
		}
		// The shared configuration offers HTTP ALPN protocols; SIP has none.
		conf = conf.Clone()
		conf.NextProtos = nil
		tc := tls.Server(sipPeeked{Conn: s, r: br}, conf)
		if err := tc.Handshake(); err != nil {
			return
		}
		defer tc.Close()
		conn = tc
		br = bufio.NewReaderSize(tc, 8<<10)
	}
	bw := bufio.NewWriter(conn)
	st := newSIPState(s)
	for {
		lines, err := sipReadHead(br)
		if err != nil {
			return
		}
		if len(lines) == 0 {
			// RFC 5626 keepalive CRLFs between messages.
			continue
		}
		m, parsed := sipParseHead(lines)
		if parsed && m.bodyLen > 0 {
			if _, err := io.CopyN(io.Discard, br, int64(min(m.bodyLen, sipMaxBody))); err != nil || m.bodyLen > sipMaxBody {
				return
			}
		}
		reply, ok := st.handleParsed(m, parsed)
		if !ok {
			return
		}
		if reply != "" {
			bw.WriteString(reply)
			if bw.Flush() != nil {
				return
			}
		}
	}
}

var errSIPTooLong = fmt.Errorf("sip: header too long")

// sipReadHead reads lines up to the blank line ending a message head, bounded
// in line length and count.
func sipReadHead(br *bufio.Reader) ([]string, error) {
	var lines []string
	for {
		line, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull || len(line) > sipMaxLine {
			return nil, errSIPTooLong
		}
		if err != nil {
			return nil, err
		}
		l := strings.TrimRight(string(line), "\r\n")
		if l == "" {
			return lines, nil
		}
		if len(lines) > sipMaxHeaders {
			return nil, errSIPTooLong
		}
		lines = append(lines, l)
	}
}

// handle parses and answers one datagram's head.
func (st *sipState) handle(lines []string) (string, bool) {
	m, ok := sipParseHead(lines)
	return st.handleParsed(m, ok)
}

// handleParsed returns the reply for one message and false once the session
// has used up its message or error budget.
func (st *sipState) handleParsed(m *sipMsg, parsed bool) (string, bool) {
	st.messages++
	if st.messages > sipMaxMessages {
		return "", false
	}
	if !parsed {
		st.errors++
		return "", st.errors < sipMaxErrors
	}
	// A response sent to a server is either a misdirected reply or a
	// reflection attempt; it gets nothing back.
	if m.isResponse {
		return "", true
	}
	st.s.AddCommand(sipClip(m.method + " " + m.uri))
	switch m.method {
	case "OPTIONS":
		return st.reply(m, "200 OK", "Server: "+sipServer+"\r\nAllow: INVITE, ACK, CANCEL, BYE, REGISTER, OPTIONS\r\n"), true
	case "REGISTER", "INVITE":
		st.s.SetAttackType("sip_tollfraud")
		if m.method == "INVITE" {
			st.s.AddCommand(sipClip("dial " + sipDialled(m.uri)))
		}
		auth := m.hdr["authorization"]
		if auth == "" {
			auth = m.hdr["proxy-authorization"]
		}
		if auth == "" {
			return st.challenge(m), true
		}
		st.recordAuth(auth)
		if st.s.LoginAttempts() < DefaultLoginAfter {
			return st.challenge(m), true
		}
		if m.method == "REGISTER" {
			extra := ""
			if c := m.hdr["contact"]; c != "" {
				extra = "Contact: " + sipClip(c) + ";expires=3600\r\n"
			}
			return st.reply(m, "200 OK", extra), true
		}
		// The call is accepted for routing and then fails like a trunk that is
		// down, which is what a toll fraud bot sees on a busy PBX.
		return st.reply(m, "503 Service Unavailable", ""), true
	case "ACK":
		return "", true
	case "BYE", "CANCEL":
		return st.reply(m, "200 OK", ""), true
	default:
		st.errors++
		return st.reply(m, "405 Method Not Allowed", ""), st.errors < sipMaxErrors
	}
}

// challenge answers 401 with a fresh nonce in Asterisk's style (a timestamp
// and random hex). The last four nonces are remembered, enough for a client
// that has a few requests in flight.
func (st *sipState) challenge(m *sipMsg) string {
	nonce := fmt.Sprintf("%d/%s", time.Now().Unix(), sipRandHex(8))
	if len(st.nonces) >= 4 {
		st.nonces = st.nonces[1:]
	}
	st.nonces = append(st.nonces, nonce)
	return st.reply(m, "401 Unauthorized", `WWW-Authenticate: Digest realm="`+sipRealm+`",nonce="`+nonce+`",algorithm=MD5`+"\r\n")
}

// reply echoes the dialog headers a client matches responses on. It carries
// nothing else by default so a reply stays smaller than the request that
// caused it.
func (st *sipState) reply(m *sipMsg, status, extra string) string {
	var b strings.Builder
	b.WriteString("SIP/2.0 " + status + "\r\n")
	for _, v := range m.via {
		b.WriteString("Via: " + sipClip(v) + "\r\n")
	}
	if v := m.hdr["from"]; v != "" {
		b.WriteString("From: " + sipClip(v) + "\r\n")
	}
	if v := m.hdr["to"]; v != "" {
		v = sipClip(v)
		if !strings.Contains(strings.ToLower(v), ";tag=") {
			v += ";tag=" + st.tag
		}
		b.WriteString("To: " + v + "\r\n")
	}
	if v := m.hdr["call-id"]; v != "" {
		b.WriteString("Call-ID: " + sipClip(v) + "\r\n")
	}
	if v := m.hdr["cseq"]; v != "" {
		b.WriteString("CSeq: " + sipClip(v) + "\r\n")
	}
	b.WriteString(extra)
	b.WriteString("Content-Length: 0\r\n\r\n")
	return b.String()
}

// recordAuth records one Authorization or Proxy-Authorization header. All
// fields needed to test a password guess offline (username, realm, URI,
// nonce, response) go into the command record; the method is the request's
// own, already recorded.
func (st *sipState) recordAuth(auth string) {
	scheme, params, _ := strings.Cut(auth, " ")
	p := sipDigestParams(params)
	st.s.AddCommand(sipClip(fmt.Sprintf("sip auth %s username=%q realm=%q uri=%q nonce=%q response=%q",
		scheme, p["username"], p["realm"], p["uri"], p["nonce"], p["response"])))
	// Verified before the credential is added, so only a proven source
	// advances the cross-session login count.
	for _, n := range st.nonces {
		if p["nonce"] == n {
			st.s.SetVerifiedSource()
			break
		}
	}
	st.s.AddCredential(sipClip(p["username"]), sipClip("digest:"+p["realm"]+":"+p["response"]))
}

// sipDigestParams reads at most 16 key="value" pairs, which covers every
// Digest field RFC 3261 and 2617 define.
func sipDigestParams(s string) map[string]string {
	out := map[string]string{}
	for i := 0; i < 16 && s != ""; i++ {
		s = strings.TrimLeft(s, " ,\t")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		k = strings.ToLower(strings.TrimSpace(k))
		var v string
		if strings.HasPrefix(rest, `"`) {
			v, rest, _ = strings.Cut(rest[1:], `"`)
		} else {
			v, rest, _ = strings.Cut(rest, ",")
		}
		if _, seen := out[k]; !seen {
			out[k] = strings.TrimSpace(v)
		}
		s = rest
	}
	return out
}

// sipDialled is the user part of a Request-URI: the number a fraud call
// tries to reach.
func sipDialled(uri string) string {
	u := uri
	if i := strings.IndexByte(u, ':'); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.IndexByte(u, '@'); i >= 0 {
		return u[:i]
	}
	if i := strings.IndexByte(u, ';'); i >= 0 {
		return u[:i]
	}
	return u
}

// sipClip truncates attacker text to sipMaxRecorded bytes.
func sipClip(v string) string {
	return v[:min(len(v), sipMaxRecorded)]
}
