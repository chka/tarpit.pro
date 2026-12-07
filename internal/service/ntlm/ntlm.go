// Package ntlm speaks just enough NTLMSSP and SPNEGO for a decoy server to
// send a CHALLENGE and read back who the client is and its NetNTLMv2
// response. It never verifies anything: the server has no password to verify
// against.
//
// # Protocol
//
// NTLM authentication, as specified in Microsoft's [MS-NLMP], is a three
// message exchange carried inside some other protocol's security blob (SMB2
// SESSION_SETUP, RDP's CredSSP TSRequest, MSSQL's SSPI token, HTTP
// "Authorization: NTLM"):
//
//  1. NEGOTIATE (type 1): the client announces the features it supports as a
//     flag word.
//  2. CHALLENGE (type 2): the server answers with the flags it grants, an
//     8 byte random server challenge and a TargetInfo list of AV pairs naming
//     itself (NetBIOS and DNS domain and computer names and a timestamp).
//  3. AUTHENTICATE (type 3): the client returns its user, domain and
//     workstation names and a response computed from the password hash and
//     the server challenge.
//
// In NTLMv2 the NT response is a 16 byte NTProofStr (an HMAC-MD5 keyed with
// the NT hash) followed by the client's blob (timestamp, client challenge and
// a copy of TargetInfo). Together with the server challenge that is exactly
// what an offline password cracker needs, so [NetNTLMv2] emits it in the
// "user::domain:challenge:ntproofstr:blob" layout hashcat calls mode 5600.
// Nothing is cracked here; the line is recorded as evidence of which
// account an attacker tried and what they knew about it.
//
// # Why answer at all
//
// A client that is refused before AUTHENTICATE gives away nothing. Sending a
// well formed CHALLENGE whose flags and AV pairs match what a real Windows
// server sends is what makes credential sprayers, relay tools and
// pass-the-hash tooling proceed to step 3. The flag mask and version stamp
// below are chosen for that reason.
//
// # SPNEGO
//
// SMB and CredSSP wrap NTLMSSP in SPNEGO ([RFC 4178]). This package builds
// the two server tokens those protocols need (NegTokenInit and
// NegTokenResp) with a minimal DER encoder, and never parses incoming ASN.1:
// [Find] locates the NTLMSSP signature inside whatever wrapper arrived, which
// avoids an ASN.1 parser on attacker input entirely.
//
// Every offset and length in a client message is attacker controlled and is
// bounds checked before use; decoded names are capped at maxField runes and
// stripped of control characters so they stay on one recorded line.
//
// [MS-NLMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/
// [RFC 4178]: https://www.rfc-editor.org/rfc/rfc4178
package ntlm

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf16"
)

// signature opens every NTLMSSP message (MS-NLMP 2.2.1).
var signature = []byte("NTLMSSP\x00")

// NEGOTIATE flag bits (MS-NLMP 2.2.2.5), named after the NTLMSSP_NEGOTIATE_*
// and NTLMSSP_REQUEST_* constants they stand for.

const (
	flagUnicode     = 0x00000001
	flagOEM         = 0x00000002
	flagReqTarget   = 0x00000004
	flagSign        = 0x00000010
	flagSeal        = 0x00000020
	flagNTLM        = 0x00000200
	flagAlwaysSign  = 0x00008000
	flagTypeDomain  = 0x00010000
	flagExtSecurity = 0x00080000
	flagTargetInfo  = 0x00800000
	flagVersion     = 0x02000000
	flag128         = 0x20000000
	flagKeyExch     = 0x40000000
	flag56          = 0x80000000

	// grantable is what a Windows server grants out of what the client asks
	// for: the server echoes these bits only when the client set them, so a
	// client fingerprinting the reply sees the same intersection it would
	// see from Windows. alwaysSet is what a Windows server sets regardless:
	// it names a domain target and always carries TargetInfo, which NTLMv2
	// clients need in order to build their blob.
	grantable = flagUnicode | flagOEM | flagSign | flagSeal | flagAlwaysSign |
		flagExtSecurity | flagVersion | flag128 | flagKeyExch | flag56
	alwaysSet = flagReqTarget | flagNTLM | flagTypeDomain | flagTargetInfo

	// maxField bounds any one decoded string; NTLM names are short, and a
	// longer one only makes the recorded command line bigger.
	maxField = 256
)

var ErrMalformed = errors.New("ntlm: malformed message")

// Find returns the NTLMSSP message inside a security blob (raw, SPNEGO
// wrapped or CredSSP wrapped), or nil. Trailing wrapper bytes after the
// message are harmless because every field is addressed by offset.
func Find(b []byte) []byte {
	i := bytes.Index(b, signature)
	if i < 0 || len(b)-i < 12 {
		return nil
	}
	return b[i:]
}

// MessageType is 1 (NEGOTIATE), 2 (CHALLENGE) or 3 (AUTHENTICATE) for a
// message Find returned, 0 otherwise.
func MessageType(b []byte) uint32 {
	if len(b) < 12 || !bytes.HasPrefix(b, signature) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[8:])
}

// Target is what the CHALLENGE claims the server is.
type Target struct {
	NetBIOSDomain   string
	NetBIOSComputer string
	DNSDomain       string
	DNSComputer     string
}

// Challenge builds a CHALLENGE answering negotiate (nil is fine) with a fresh
// random server challenge, which the caller needs to format the hash later.
//
// When there is no NEGOTIATE (CredSSP and some HTTP clients may open with
// AUTHENTICATE material only after a server prompt) a typical modern client
// flag set is assumed. The TargetInfo AV pairs are emitted in the order
// Windows uses (MsvAvNbDomainName, MsvAvNbComputerName, MsvAvDnsDomainName,
// MsvAvDnsComputerName, MsvAvTimestamp, MsvAvEOL); the timestamp is what
// makes a client choose NTLMv2 over v1.
func Challenge(negotiate []byte, t Target) ([]byte, [8]byte) {
	var ch [8]byte
	rand.Read(ch[:])

	clientFlags := uint32(flagUnicode | flagExtSecurity | flagAlwaysSign | flagVersion | flag128 | flag56)
	if MessageType(negotiate) == 1 && len(negotiate) >= 16 {
		clientFlags = binary.LittleEndian.Uint32(negotiate[12:])
	}
	flags := clientFlags&grantable | alwaysSet
	if flags&flagUnicode != 0 {
		flags &^= flagOEM
	}

	name := utf16le(t.NetBIOSDomain)
	var info []byte
	av := func(id uint16, v []byte) {
		info = binary.LittleEndian.AppendUint16(info, id)
		info = binary.LittleEndian.AppendUint16(info, uint16(len(v)))
		info = append(info, v...)
	}
	av(2, utf16le(t.NetBIOSDomain))
	av(1, utf16le(t.NetBIOSComputer))
	av(4, utf16le(t.DNSDomain))
	av(3, utf16le(t.DNSComputer))
	av(7, binary.LittleEndian.AppendUint64(nil, Filetime(time.Now())))
	av(0, nil)

	// hdr is the fixed CHALLENGE header including the 8 byte VERSION field,
	// after which the TargetName and TargetInfo payloads follow.
	const hdr = 56
	m := make([]byte, hdr, hdr+len(name)+len(info))
	copy(m, signature)
	binary.LittleEndian.PutUint32(m[8:], 2)
	putField(m[12:], len(name), hdr)
	binary.LittleEndian.PutUint32(m[20:], flags)
	copy(m[24:], ch[:])
	putField(m[40:], len(info), hdr+len(name))
	// Windows 10 build 19041, NTLM revision 15.
	copy(m[48:], []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15})
	m = append(m, name...)
	m = append(m, info...)
	return m, ch
}

// ParseAuthenticate reads an AUTHENTICATE message. Every offset and length
// in it is the client's, so each is checked against what arrived before it
// is sliced; nothing is allocated beyond the returned values.
func ParseAuthenticate(b []byte) (user, domain, workstation string, ntResponse []byte, err error) {
	if MessageType(b) != 3 || len(b) < 52 {
		return "", "", "", nil, ErrMalformed
	}
	unicode := true
	// NegotiateFlags sits at offset 60; a truncated message is assumed
	// Unicode, which is what every current client sends.
	if len(b) >= 64 {
		unicode = binary.LittleEndian.Uint32(b[60:])&flagUnicode != 0
	}
	field := func(at int) ([]byte, error) {
		n := uint64(binary.LittleEndian.Uint16(b[at:]))
		off := uint64(binary.LittleEndian.Uint32(b[at+4:]))
		if n == 0 {
			return nil, nil
		}
		if off+n > uint64(len(b)) {
			return nil, ErrMalformed
		}
		return b[off : off+n], nil
	}
	// Field descriptors in AUTHENTICATE order: NtChallengeResponse,
	// DomainName, UserName, Workstation (the LM response at 12 is ignored).
	var raw [4][]byte
	for i, at := range []int{20, 28, 36, 44} {
		if raw[i], err = field(at); err != nil {
			return "", "", "", nil, err
		}
	}
	str := func(v []byte) string {
		if unicode {
			return decodeUTF16(v)
		}
		return clean(string(v[:min(len(v), maxField)]))
	}
	return str(raw[2]), str(raw[1]), str(raw[3]), append([]byte(nil), raw[0]...), nil
}

// NetNTLMv2 formats a response for hashcat mode 5600. ok is false for an
// NTLMv1 or empty response, which has no NTProofStr and blob to split: a v1
// NT response is exactly 24 bytes, a v2 one is 16 bytes of NTProofStr plus a
// blob of at least 28 bytes, so the length alone tells them apart.
func NetNTLMv2(user, domain string, challenge [8]byte, ntResponse []byte) (string, bool) {
	if len(ntResponse) <= 24 {
		return "", false
	}
	return user + "::" + domain + ":" + hex.EncodeToString(challenge[:]) + ":" +
		hex.EncodeToString(ntResponse[:16]) + ":" + hex.EncodeToString(ntResponse[16:]), true
}

// Filetime is t in Windows FILETIME units: 100 ns intervals since
// 1601-01-01 UTC. The constant is the offset from 1601 to the Unix epoch.
func Filetime(t time.Time) uint64 {
	return uint64(t.UnixNano()/100) + 116444736000000000
}

// putField writes an MS-NLMP field descriptor: Len, MaxLen (always equal to
// Len on the wire from Windows) and the payload offset from the start of the
// message.
func putField(b []byte, n, off int) {
	binary.LittleEndian.PutUint16(b[0:], uint16(n))
	binary.LittleEndian.PutUint16(b[2:], uint16(n))
	binary.LittleEndian.PutUint32(b[4:], uint32(off))
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2*len(u))
	for _, r := range u {
		b = binary.LittleEndian.AppendUint16(b, r)
	}
	return b
}

func decodeUTF16(b []byte) string {
	n := min(len(b)/2, maxField)
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return clean(string(utf16.Decode(u)))
}

// clean keeps a client-chosen name on one recorded line.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// SPNEGO. Only the shapes SMB and CredSSP servers send are built; incoming
// tokens are never parsed as ASN.1 because Find locates the NTLM message.

var (
	oidSPNEGO  = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLMSSP = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
)

// DER encodes one ASN.1 element with a short or long form length; contents
// stay under 64 KiB in every token built here.
func DER(tag byte, content ...[]byte) []byte {
	n := 0
	for _, c := range content {
		n += len(c)
	}
	b := []byte{tag}
	switch {
	case n < 0x80:
		b = append(b, byte(n))
	case n < 0x100:
		b = append(b, 0x81, byte(n))
	default:
		b = append(b, 0x82, byte(n>>8), byte(n))
	}
	for _, c := range content {
		b = append(b, c...)
	}
	return b
}

// NegTokenInit is the server's initial SPNEGO token offering NTLMSSP only,
// with the negHints principal Samba sends. Offering Kerberos would invite an
// AP-REQ the decoy cannot answer, and the client would then fall back to
// NTLM anyway after a round trip.
func NegTokenInit() []byte {
	hint := DER(0x30, DER(0xa0, DER(0x1b, []byte("not_defined_in_RFC4178@please_ignore"))))
	tok := DER(0x30, DER(0xa0, DER(0x30, oidNTLMSSP)), DER(0xa3, hint))
	return DER(0x60, oidSPNEGO, DER(0xa0, tok))
}

// SPNEGO negState values.
const (
	AcceptCompleted  = 0
	AcceptIncomplete = 1
	Reject           = 2
)

// NegTokenResp wraps token (nil for none) in a negTokenResp. supportedMech
// is included only on the first, accept-incomplete reply, as RFC 4178
// requires.
func NegTokenResp(state int, token []byte) []byte {
	parts := [][]byte{DER(0xa0, []byte{0x0a, 0x01, byte(state)})}
	if state == AcceptIncomplete {
		parts = append(parts, DER(0xa1, oidNTLMSSP))
	}
	if token != nil {
		parts = append(parts, DER(0xa2, DER(0x04, token)))
	}
	return DER(0xa1, DER(0x30, parts...))
}
