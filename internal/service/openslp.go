package service

// OpenSLP, the Service Location Protocol version 2 (RFC 2608), on UDP 427.
//
// VMware ESXi runs the OpenSLP daemon on port 427 so management tools can
// discover it. That daemon carries a heap overflow (CVE-2021-21974) which the
// ESXiArgs ransomware campaign exploited at scale in early 2023, and SLP as a
// protocol can be abused for reflected, amplified denial of service
// (CVE-2023-29552). Both kinds of traffic arrive here: discovery requests from
// scanners building ESXi target lists and the exploit itself, which sends a
// message whose header lengths disagree with the bytes actually sent.
//
// Every SLPv2 message starts with a 14 byte header plus a language tag:
// version, function ID, a 24 bit total length, flags, a 24 bit next extension
// offset, a 16 bit transaction ID (XID) and the language tag length. The
// emulator implements three request and reply pairs, answering as the slpd of
// an unpatched ESXi 6.7 host does:
//
//   - SrvTypeRqst, answered with the service types VMwareInfrastructure and
//     wbem;
//   - SrvRqst, answered with one service:VMwareInfrastructure URL naming the
//     address the probe reached;
//   - AttrRqst, answered with the ESXi product and build string that
//     scanners match against vulnerable versions.
//
// It captures the requested service type and URL, the function code of every
// other message and every malformed one, which is flagged as the
// CVE-2021-21974 entry point. Registration, directory agents, multicast,
// scopes and authentication blocks are not implemented; nothing an attacker
// sends is reflected in a reply except the XID and a short language tag.
// Reflection is further held in check by the datagram layer, which keeps
// replies to an unproven source no larger than what it sent.

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
)

func init() {
	RegisterUDP("openslp", []int{427}, serveOpenSLP)
}

const (
	openslpSrvRqst     = 1
	openslpSrvRply     = 2
	openslpAttrRqst    = 6
	openslpAttrRply    = 7
	openslpSrvTypeRqst = 9
	openslpSrvTypeRply = 10

	openslpMaxMessages = 1000
	openslpMaxErrors   = 20
	// openslpMaxDatagram is the largest UDP payload, so the whole of an
	// oversized exploit datagram is read and its true length compared with
	// the length it declares.
	openslpMaxDatagram = 65535
	// openslpMaxField bounds a recorded service type or URL; real ones are
	// a few dozen bytes.
	openslpMaxField = 256

	openslpSrvTypes = "service:VMwareInfrastructure,service:wbem"
	openslpAttrs    = "(product=\"VMware ESXi 6.7.0 build-16316930\")"
)

// serveOpenSLP answers like the slpd of an unpatched ESXi host. Datagram
// sources are never marked verified here: SLP replies are a known reflection
// vector, so nothing a source sends proves it is the one reading them.
func serveOpenSLP(_ context.Context, s *Session) {
	buf := make([]byte, openslpMaxDatagram)
	messages, errors := 0, 0
	for messages < openslpMaxMessages && errors < openslpMaxErrors {
		n, err := s.Read(buf)
		if n > 0 {
			messages++
			s.SetAttackType("esxi_slp_exploit")
			reply, ok := openslpHandle(s, buf[:n])
			if !ok {
				errors++
			}
			if reply != nil {
				s.Write(reply)
			}
		}
		if err != nil {
			return
		}
	}
}

// openslpField reads one length-prefixed string at off and returns it
// truncated for recording, with the offset after it.
func openslpField(d []byte, off int) (string, int, bool) {
	if off+2 > len(d) {
		return "", off, false
	}
	n := int(binary.BigEndian.Uint16(d[off:]))
	off += 2
	if n > len(d)-off {
		return "", off, false
	}
	return string(d[off : off+min(n, openslpMaxField)]), off + n, true
}

// openslpHandle parses one message and returns the reply, if any, and whether
// the message was well formed. Only SLP version 2 is accepted: ESXi's slpd
// speaks nothing else and the exploit targets that parser.
func openslpHandle(s *Session, d []byte) ([]byte, bool) {
	if len(d) < 14 || d[0] != 2 {
		s.AddCommand(fmt.Sprintf("slp malformed len=%d", len(d)))
		return nil, false
	}
	fn := d[1]
	declared := int(d[2])<<16 | int(d[3])<<8 | int(d[4])
	langLen := int(binary.BigEndian.Uint16(d[12:14]))
	if declared != len(d) || 14+langLen > len(d) {
		// The ESXiArgs entry point is a message whose lengths disagree with
		// what was sent.
		s.AddCommand(fmt.Sprintf("slp malformed function=%d declared=%d len=%d", fn, declared, len(d)))
		s.AddExploit("OpenSLP malformed message (CVE-2021-21974)")
		return nil, false
	}
	xid := d[10:12]
	lang := d[14 : 14+langLen]
	if len(lang) > 16 {
		// No real language tag is this long; echoing it would only pad replies.
		lang = []byte("en")
	}
	body := 14 + langLen
	switch fn {
	case openslpSrvRqst:
		_, off, ok1 := openslpField(d, body)
		typ, _, ok2 := openslpField(d, off)
		s.AddCommand(fmt.Sprintf("slp SrvRqst type=%q", typ))
		if !ok1 || !ok2 {
			return nil, false
		}
		url := "service:VMwareInfrastructure://" + openslpHost(s)
		// Error code 0, one URL entry: reserved byte, lifetime 0xffff
		// (the maximum), URL length, URL and zero URL authentication
		// blocks.
		b := binary.BigEndian.AppendUint16(nil, 0)
		b = binary.BigEndian.AppendUint16(b, 1)
		b = append(b, 0)
		b = binary.BigEndian.AppendUint16(b, 0xffff)
		b = binary.BigEndian.AppendUint16(b, uint16(len(url)))
		b = append(b, url...)
		b = append(b, 0)
		return openslpReply(openslpSrvRply, xid, lang, b), true
	case openslpSrvTypeRqst:
		s.AddCommand("slp SrvTypeRqst")
		b := binary.BigEndian.AppendUint16(nil, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(len(openslpSrvTypes)))
		return openslpReply(openslpSrvTypeRply, xid, lang, append(b, openslpSrvTypes...)), true
	case openslpAttrRqst:
		_, off, ok1 := openslpField(d, body)
		url, _, ok2 := openslpField(d, off)
		s.AddCommand(fmt.Sprintf("slp AttrRqst url=%q", url))
		if !ok1 || !ok2 {
			return nil, false
		}
		b := binary.BigEndian.AppendUint16(nil, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(len(openslpAttrs)))
		b = append(b, openslpAttrs...)
		return openslpReply(openslpAttrRply, xid, lang, append(b, 0)), true
	}
	s.AddCommand(fmt.Sprintf("slp function=%d len=%d", fn, len(d)))
	return nil, true
}

// openslpReply builds an SLPv2 header around body, echoing the request's XID
// and language tag as RFC 2608 requires. Flags and the extension offset are
// zero: no overflow, no extensions.
func openslpReply(fn byte, xid, lang, body []byte) []byte {
	n := 14 + len(lang) + len(body)
	h := []byte{2, fn, byte(n >> 16), byte(n >> 8), byte(n), 0, 0, 0, 0, 0, xid[0], xid[1]}
	h = binary.BigEndian.AppendUint16(h, uint16(len(lang)))
	h = append(h, lang...)
	return append(h, body...)
}

// openslpHost is the host part of the advertised service URL: the address the
// probe was sent to, bracketed when IPv6, or a plausible host name when the
// socket is bound to the wildcard address and that address is unknown.
func openslpHost(s *Session) string {
	if a, ok := s.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsUnspecified() {
		if a.IP.To4() == nil {
			return "[" + a.IP.String() + "]"
		}
		return a.IP.String()
	}
	return "esxi01"
}
