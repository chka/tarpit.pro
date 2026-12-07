package service

// IPMI over LAN, UDP port 623.
//
// The Intelligent Platform Management Interface is how a server's baseboard
// management controller (BMC) is reached across the network: power control,
// sensors, serial over LAN and the remote console. Messages travel inside RMCP
// (the Remote Management and Control Protocol of the DMTF ASF specification),
// and IPMI v2.0 adds the RMCP+ session setup described in the IPMI v2.0
// specification. Scanners care about one weakness of that setup
// above all: in the RAKP exchange the BMC sends, in RAKP message 2, an
// HMAC-SHA1 keyed with the user's password before the client has proved
// anything. Anyone who names a valid account receives a hash to crack offline
// (the RAKP hash disclosure, CVE-2013-4786, automated by tools such as
// Metasploit's ipmi_dumphashes).
//
// The emulator implements:
//
//   - IPMI 1.5 framing with authentication type none, enough to answer Get
//     Channel Authentication Capabilities, the probe every IPMI scanner sends
//     first; the answer advertises IPMI 2.0 so the scanner moves on to RMCP+;
//   - RMCP+ Open Session Request and Response, echoing the client's chosen
//     algorithms as a BMC that supports them would;
//   - RAKP messages 1 and 2. For a stock BMC account name the RAKP 2 carries
//     an HMAC keyed with a weak password that any wordlist contains; for any
//     other name it carries the "unauthorised name" status a real BMC sends,
//     so user enumeration behaves as the tools expect.
//
// It captures the account names tried, the algorithms requested, the NetFn and
// command of every IPMI message and the HMAC handed out. It deliberately stops
// at RAKP 2: RAKP 3 and an authenticated session are never set up, because
// the hash is the whole prize for this class of attacker, and the weak
// password showing up again later is a signal in its own right.
//
// UDP sources can be forged, so a source is marked verified only when its
// RAKP 1 quotes the BMC session ID from our Open Session Response, which only
// the real sender of the request could have read.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

func init() {
	RegisterUDP("ipmi", []int{623}, serveIPMI)
}

const (
	// ipmiFakePassword is what every RAKP 2 HMAC is keyed with: a password
	// a wordlist finds, so the attacker cracks the hash and comes back to
	// use it, which is the next thing recorded.
	ipmiFakePassword = "superuser1"
	// ipmiMaxMessages and ipmiMaxErrors bound one source's datagram session.
	// A hash dump needs a handful of messages per account, so a thousand
	// covers a long user list; twenty malformed datagrams means the source is
	// not speaking IPMI at all.
	ipmiMaxMessages = 1000
	ipmiMaxErrors   = 20
	// ipmiMaxDatagram comfortably holds every message parsed here; the
	// largest, RAKP 1 with a 16 byte user name, is under 70 bytes with its
	// headers.
	ipmiMaxDatagram = 1024
	// ipmiMaxSessions bounds the session IDs remembered for one source.
	ipmiMaxSessions = 16

	ipmiAuthNone     = 0x00
	ipmiAuthRMCPPlus = 0x06

	ipmiPayloadIPMI        = 0x00
	ipmiPayloadOpenSession = 0x10
	ipmiPayloadOpenReply   = 0x11
	ipmiPayloadRAKP1       = 0x12
	ipmiPayloadRAKP2       = 0x13

	ipmiCmdGetChannelAuthCaps = 0x38
)

// ipmiRMCPHeader is RMCP version 1.0 (0x06), a reserved byte, sequence 0xff
// (no RMCP acknowledgement wanted, as IPMI traffic always uses) and message
// class IPMI (0x07).
var ipmiRMCPHeader = []byte{0x06, 0x00, 0xff, 0x07}

// ipmiGUID is the managed system GUID; one per agent run, like one board.
var ipmiGUID = func() []byte {
	g := make([]byte, 16)
	rand.Read(g)
	return g
}()

// ipmiUsers are the accounts a BMC of this kind ships with; other names get
// the "unauthorized name" status a real BMC sends.
var ipmiUsers = map[string]bool{"ADMIN": true, "admin": true, "root": true, "Administrator": true}

// ipmiOpen is one Open Session exchange: the session ID the console chose and
// the BMC session ID we assigned in reply. RAKP 1 must quote the latter, and
// both feed the RAKP 2 HMAC.
type ipmiOpen struct {
	console, bmc []byte
}

type ipmiState struct {
	s        *Session
	messages int
	errors   int
	sessions []ipmiOpen
}

func serveIPMI(_ context.Context, s *Session) {
	st := &ipmiState{s: s}
	buf := make([]byte, ipmiMaxDatagram)
	for st.messages < ipmiMaxMessages && st.errors < ipmiMaxErrors {
		n, err := s.Read(buf)
		if n > 0 {
			st.messages++
			if reply := st.handle(buf[:n]); reply != nil {
				s.Write(reply)
			}
		}
		if err != nil {
			return
		}
	}
}

// handle checks the RMCP header (version 1.0, class IPMI) and dispatches on
// the session header's authentication type. Type 0x00 is the IPMI 1.5 session
// header: authentication type, 4 byte sequence, 4 byte session ID and a one
// byte length. Type 0x06 is the RMCP+ header: authentication type, payload
// type (the low six bits; the top two are the encrypted and authenticated
// flags), 4 byte session ID, 4 byte sequence and a two byte little endian
// length. Lengths are checked against what actually arrived before any slice
// is taken.
func (st *ipmiState) handle(d []byte) []byte {
	if len(d) < 5 || d[0] != 0x06 || d[3]&0x1f != 0x07 {
		st.errors++
		return nil
	}
	d = d[4:]
	switch d[0] {
	case ipmiAuthNone:
		// IPMI 1.5 session header: auth type, sequence, session ID, length.
		if len(d) < 10 || int(d[9]) > len(d)-10 {
			st.errors++
			return nil
		}
		return st.ipmi15(d[10 : 10+int(d[9])])
	case ipmiAuthRMCPPlus:
		if len(d) < 12 {
			st.errors++
			return nil
		}
		n := int(binary.LittleEndian.Uint16(d[10:12]))
		if n > len(d)-12 {
			st.errors++
			return nil
		}
		return st.rmcpPlus(d[1]&0x3f, d[12:12+n])
	}
	st.errors++
	return nil
}

// ipmi15 answers Get Channel Authentication Capabilities, which every
// scanner sends first; anything else is only recorded. m is an IPMI LAN
// message: responder address, NetFn and LUN, header checksum, requester
// address, sequence and LUN, command, data and a trailing checksum. The reply
// swaps the addresses, uses the response NetFn (request plus one) and echoes
// the sequence so the client can match it.
func (st *ipmiState) ipmi15(m []byte) []byte {
	if len(m) < 7 {
		st.errors++
		return nil
	}
	netFn, cmd := m[1]>>2, m[5]
	st.s.AddCommand(fmt.Sprintf("ipmi netfn=0x%02x cmd=0x%02x", netFn, cmd))
	if netFn != 0x06 || cmd != ipmiCmdGetChannelAuthCaps {
		return nil
	}
	// Channel 1; MD2, MD5 and password auth plus IPMI 2.0 extended data;
	// non-null usernames enabled; IPMI 2.0 connections supported.
	caps := []byte{0x00, 0x01, 0x96, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00}
	resp := []byte{m[3], (netFn + 1) << 2, 0, m[0], m[4], cmd}
	resp[2] = ipmiChecksum(resp[:2])
	resp = append(resp, caps...)
	resp = append(resp, ipmiChecksum(resp[3:]))
	out := append([]byte(nil), ipmiRMCPHeader...)
	out = append(out, ipmiAuthNone, 0, 0, 0, 0, 0, 0, 0, 0, byte(len(resp)))
	return append(out, resp...)
}

// ipmiChecksum is the IPMI two's complement checksum: the covered bytes plus
// the checksum sum to zero modulo 256.
func ipmiChecksum(b []byte) byte {
	var sum byte
	for _, c := range b {
		sum += c
	}
	return -sum
}

// ipmiWrap frames an RMCP+ payload outside any session (session ID and
// sequence both zero), which is how Open Session and RAKP messages travel
// before a session exists.
func ipmiWrap(payloadType byte, payload []byte) []byte {
	out := append([]byte(nil), ipmiRMCPHeader...)
	out = append(out, ipmiAuthRMCPPlus, payloadType, 0, 0, 0, 0, 0, 0, 0, 0)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(payload)))
	return append(out, payload...)
}

func (st *ipmiState) rmcpPlus(payloadType byte, p []byte) []byte {
	switch payloadType {
	case ipmiPayloadOpenSession:
		return st.openSession(p)
	case ipmiPayloadRAKP1:
		return st.rakp1(p)
	case ipmiPayloadIPMI:
		return st.ipmi15(p)
	}
	st.s.AddCommand(fmt.Sprintf("ipmi payload=0x%02x", payloadType))
	return nil
}

// openSession answers an RMCP+ Open Session Request. The request is a message
// tag, requested privilege, two reserved bytes, the console session ID and
// three 8 byte algorithm payloads (authentication, integrity, confidentiality)
// whose fifth byte names the algorithm. The response grants administrator
// privilege (0x04), assigns a random BMC session ID and echoes the payloads.
// Only the most recent ipmiMaxSessions exchanges are remembered, so a source
// that opens sessions in a loop cannot grow this list.
func (st *ipmiState) openSession(p []byte) []byte {
	if len(p) < 32 {
		st.errors++
		return nil
	}
	open := ipmiOpen{console: append([]byte(nil), p[4:8]...), bmc: make([]byte, 4)}
	rand.Read(open.bmc)
	if len(st.sessions) >= ipmiMaxSessions {
		st.sessions = st.sessions[1:]
	}
	st.sessions = append(st.sessions, open)
	st.s.AddCommand(fmt.Sprintf("ipmi open session auth=%d integrity=%d confidentiality=%d", p[12], p[20], p[28]))
	// Echo the requested algorithms, as a BMC that supports them does.
	r := []byte{p[0], 0x00, 0x04, 0x00}
	r = append(r, open.console...)
	r = append(r, open.bmc...)
	r = append(r, p[8:32]...)
	return ipmiWrap(ipmiPayloadOpenReply, r)
}

// rakp1 answers RAKP message 1: message tag, three reserved bytes, the BMC
// session ID, the console's 16 byte random number, the requested role, two
// reserved bytes, the user name length (at most 16 by specification) and the
// name. The RAKP 2 HMAC-SHA1 is computed exactly as the IPMI v2.0
// specification lays it out, over the console session ID, BMC session ID,
// console random, BMC random, BMC GUID, role, name length and name, so that
// offline crackers verify it against the fake password.
func (st *ipmiState) rakp1(p []byte) []byte {
	if len(p) < 28 {
		st.errors++
		return nil
	}
	ulen := int(p[27])
	if ulen > 16 || len(p) < 28+ulen {
		st.errors++
		return nil
	}
	var open *ipmiOpen
	for i := range st.sessions {
		if hmac.Equal(st.sessions[i].bmc, p[4:8]) {
			open = &st.sessions[i]
		}
	}
	user := string(p[28 : 28+ulen])
	st.s.SetAttackType("ipmi_hash_dump")
	st.s.AddCommand(fmt.Sprintf("ipmi rakp1 user=%q role=0x%02x", user, p[24]))
	if open == nil {
		// Only a source that read our Open Session reply knows this ID.
		return nil
	}
	st.s.SetVerifiedSource()
	st.s.AddCredential(user, "")
	consoleRand, role := p[8:24], p[24]
	if !ipmiUsers[user] {
		// Status 0x0d is "unauthorized name"; scanners use it to tell
		// valid accounts from invalid ones.
		r := []byte{p[0], 0x0d, 0x00, 0x00}
		return ipmiWrap(ipmiPayloadRAKP2, append(r, open.console...))
	}
	bmcRand := make([]byte, 16)
	rand.Read(bmcRand)
	mac := hmac.New(sha1.New, []byte(ipmiFakePassword))
	for _, b := range [][]byte{open.console, open.bmc, consoleRand, bmcRand, ipmiGUID, {role, byte(ulen)}, []byte(user)} {
		mac.Write(b)
	}
	sum := mac.Sum(nil)
	r := []byte{p[0], 0x00, 0x00, 0x00}
	r = append(r, open.console...)
	r = append(r, bmcRand...)
	r = append(r, ipmiGUID...)
	r = append(r, sum...)
	st.s.AddCommand(fmt.Sprintf("ipmi rakp2 user=%q hmac_sha1=%s", user, hex.EncodeToString(sum)))
	return ipmiWrap(ipmiPayloadRAKP2, r)
}
