package service

// Remote Desktop Protocol emulator.
//
// An RDP connection, as specified in Microsoft's [MS-RDPBCGR], opens with a
// TPKT header (RFC 1006) carrying an X.224 Connection Request TPDU (ITU-T
// X.224 class 0). After the TPDU header the client may send a routing
// token or a "Cookie: mstshash=<user>\r\n" line, then an RDP_NEG_REQ
// listing the security protocols it supports: standard RDP security (0),
// TLS (1), CredSSP (2, "Network Level Authentication") and CredSSP with
// Early User Authorization (8). The server answers with an X.224 Connection
// Confirm carrying either RDP_NEG_RSP (the selected protocol) or
// RDP_NEG_FAILURE.
//
// With CredSSP selected, the client starts TLS and then runs the CredSSP
// protocol ([MS-CSSP]): DER encoded TSRequest messages whose negoTokens
// carry SPNEGO or raw NTLMSSP. The client sends NEGOTIATE, the server
// CHALLENGE, the client AUTHENTICATE together with pubKeyAuth (its proof of
// the server's TLS key). Only after that would the client send real
// credentials (TSCredentials) and the RDP session itself begin.
//
// The emulator behaves like a Windows host that requires NLA, which is the
// default on every supported Windows version and therefore what scanners
// expect to see:
//
//   - A client that offers only standard RDP security or TLS is refused with
//     HYBRID_REQUIRED_BY_SERVER. Its requested protocols and mstshash cookie
//     (which most tools fill with the user name they are about to try) are
//     still recorded.
//   - A CredSSP client gets a TLS handshake with the agent's self-signed
//     certificate, then an NTLM CHALLENGE naming the same fake server
//     identity the SMB emulator uses, so the two agree when probed together.
//     Its AUTHENTICATE yields user, domain, workstation and the NetNTLMv2
//     response in a crackable form, after which the client is told
//     STATUS_LOGON_FAILURE.
//
// pubKeyAuth is never checked and TSCredentials are never requested: the
// exchange stops at AUTHENTICATE, so no account is ever accepted and no
// graphical session, virtual channel or clipboard exists. This is enough to
// catch RDP password spraying and NTLM hash harvesting, which is what nearly
// all traffic to 3389 is.
//
// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
// [MS-CSSP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cssp/

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/tarpit-pro/tarpit-agent/internal/service/ntlm"
)

func init() {
	Register("rdp", []int{3389}, serveRDP)
}

const (
	// rdpMaxCR bounds the X.224 Connection Request; a real one is under 100
	// bytes even with a long cookie and correlation info.
	rdpMaxCR = 4096
	// rdpMaxTSRequest bounds one CredSSP message. An AUTHENTICATE with its
	// pubKeyAuth and nonce is a couple of kilobytes.
	rdpMaxTSRequest = 16 << 10
	// rdpMaxRounds bounds CredSSP messages per session; a real exchange is
	// three, so a client looping on NEGOTIATE cannot draw out more challenges.
	rdpMaxRounds = 8
	// rdpMaxCookie bounds a recorded cookie. rdpMaxNTResponse bounds a
	// recorded NetNTLMv2 line: a genuine response is a few hundred bytes,
	// so a larger one is padding and is only counted.
	rdpMaxCookie     = 128
	rdpMaxNTResponse = 2048

	// RDP_NEG_REQ requestedProtocols bits (MS-RDPBCGR 2.2.1.1.1).
	rdpProtoHybrid   = 0x02
	rdpProtoHybridEx = 0x08

	// RDP_NEG_RSP and RDP_NEG_FAILURE type codes.
	rdpNegRsp     = 0x02
	rdpNegFailure = 0x03
	// What a Windows 10 or Server 2016+ host sets in its negotiation
	// response: extended client data, graphics pipeline, the reserved bit,
	// restricted admin mode and redirected authentication. Scanners such as
	// nmap's rdp-enum-encryption read these flags to identify the OS.
	rdpNegRspFlags = 0x1f
	// HYBRID_REQUIRED_BY_SERVER: the failure code Windows sends when NLA is
	// enforced and the client did not offer CredSSP.
	rdpFailHybridRequired = 0x05
	// STATUS_LOGON_FAILURE, the NTSTATUS a wrong password produces.
	rdpStatusLogonFailure = 0xc000006d
	// rdpCredSSPVersion is the highest TSRequest version answered; the
	// reply uses the lower of this and the client's. errorCode exists from
	// version 3 on, so older clients just see the connection close.
	rdpCredSSPVersion      = 6
	rdpCredSSPErrorVersion = 3
)

var errRDPMalformed = errors.New("rdp: malformed message")

// rdpConn tracks one connection. seen and authSeen decide the attack type at
// the end; versioned makes the client's CredSSP version recorded once.
type rdpConn struct {
	s          *Session
	challenge  [8]byte
	challenged bool
	seen       bool
	authSeen   bool
	versioned  bool
}

// serveRDP answers like a host that requires Network Level Authentication:
// standard RDP security is refused, and a CredSSP client gets an NTLM
// CHALLENGE, gives up its identity and NetNTLMv2 response in AUTHENTICATE,
// then gets a logon failure. Nothing past CredSSP is ever reached.
func serveRDP(ctx context.Context, s *Session) {
	st := &rdpConn{s: s}
	defer st.finish()

	protos, ok := st.connectionRequest()
	if !ok || ctx.Err() != nil {
		return
	}
	// HYBRID is preferred over HYBRID_EX because it is enough to get the
	// AUTHENTICATE and avoids the extra Early User Authorization PDU.
	var selected uint32
	switch {
	case protos&rdpProtoHybrid != 0:
		selected = rdpProtoHybrid
	case protos&rdpProtoHybridEx != 0:
		selected = rdpProtoHybridEx
	default:
		s.AddCommand(fmt.Sprintf("rdp standard security refused protocols=%#x", protos))
		s.Write(rdpConfirm(rdpNegFailure, 0, rdpFailHybridRequired))
		return
	}
	if _, err := s.Write(rdpConfirm(rdpNegRsp, rdpNegRspFlags, selected)); err != nil {
		return
	}

	conf, err := selfSignedTLS()
	if err != nil {
		return
	}
	// The shared config advertises HTTP ALPN values; an RDP endpoint
	// offers none.
	conf = conf.Clone()
	conf.NextProtos = nil
	// The Connection Request was read with exact lengths straight from the
	// session, so nothing the client pipelined behind it is lost to TLS.
	tc := tls.Server(s, conf)
	if err := tc.HandshakeContext(ctx); err != nil {
		s.AddCommand("rdp tls handshake failed")
		return
	}
	st.credssp(ctx, tc)
}

// connectionRequest reads the TPKT framed X.224 Connection Request and
// returns the protocols the client asked for (0 for standard RDP security).
func (st *rdpConn) connectionRequest() (uint32, bool) {
	var h [4]byte
	n, err := io.ReadFull(st.s, h[:])
	if n > 0 {
		st.seen = true
	}
	if err != nil {
		return 0, false
	}
	if h[0] != 3 || h[1] != 0 {
		st.s.AddCommand(fmt.Sprintf("rdp not tpkt %x", h))
		return 0, false
	}
	size := int(binary.BigEndian.Uint16(h[2:]))
	if size < 11 || size > rdpMaxCR {
		st.s.AddCommand(fmt.Sprintf("rdp connection request of %d bytes", size))
		return 0, false
	}
	body := make([]byte, size-4)
	if _, err := io.ReadFull(st.s, body); err != nil {
		st.s.AddCommand("rdp truncated connection request")
		return 0, false
	}
	// body[0] is the X.224 length indicator, body[1] the TPDU code: 0xE0
	// is Connection Request (the low nibble carries credit, normally 0).
	if body[1]&0xf0 != 0xe0 {
		st.s.AddCommand(fmt.Sprintf("rdp x224 tpdu %#x", body[1]))
		return 0, false
	}
	// Skip LI, code, destination reference, source reference and class.
	data := body[7:]
	if bytes.HasPrefix(data, []byte("Cookie: ")) {
		cookie := data
		data = nil
		if i := bytes.Index(cookie, []byte("\r\n")); i >= 0 {
			cookie, data = cookie[:i], cookie[i+2:]
		}
		cookie = cookie[len("Cookie: "):]
		if name, ok := bytes.CutPrefix(cookie, []byte("mstshash=")); ok {
			// The client fills mstshash with the username it will log in as.
			st.s.AddCommand("rdp cookie mstshash=" + rdpPrintable(name))
		} else {
			st.s.AddCommand("rdp cookie " + rdpPrintable(cookie))
		}
	}
	// RDP_NEG_REQ: type 0x01, flags, length 8, requestedProtocols. Old
	// clients and some scanners omit it entirely, which means standard RDP
	// security.
	if len(data) < 8 || data[0] != 0x01 {
		st.s.AddCommand("rdp negotiate absent")
		return 0, true
	}
	protos := binary.LittleEndian.Uint32(data[4:])
	st.s.AddCommand(fmt.Sprintf("rdp negotiate protocols=%#x", protos))
	return protos, true
}

// rdpConfirm builds the X.224 Connection Confirm carrying a negotiation
// response or failure; 0x1234 is the source reference Windows uses. The
// layout is TPKT (version 3, length 19), X.224 CC (LI 14, code 0xD0,
// destination reference 0, source reference, class 0), then the 8 byte
// negotiation structure (type, flags, length 8, 32 bit value).
func rdpConfirm(typ, flags byte, v uint32) []byte {
	b := []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, typ, flags, 8, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[15:], v)
	return b
}

// credssp runs the TSRequest exchange inside TLS until AUTHENTICATE (or a
// token that is not NTLM) arrives, at most rdpMaxRounds messages. The
// reply always carries the version negotiated down to what both sides
// support, and never less than 2, the oldest version any client sends.
func (st *rdpConn) credssp(ctx context.Context, tc *tls.Conn) {
	br := bufio.NewReaderSize(tc, 4096)
	for round := 0; round < rdpMaxRounds && ctx.Err() == nil; round++ {
		req, err := rdpReadTSRequest(br)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				st.s.AddCommand("credssp malformed request")
			}
			return
		}
		version, token, ok := rdpParseTSRequest(req)
		if !ok {
			st.s.AddCommand("credssp malformed request")
			return
		}
		if !st.versioned {
			st.versioned = true
			st.s.AddCommand(fmt.Sprintf("credssp version %d", version))
		}
		v := max(min(version, rdpCredSSPVersion), 2)
		msg := ntlm.Find(token)
		switch ntlm.MessageType(msg) {
		case 1:
			_, target := smbIdentity()
			challenge, ch := ntlm.Challenge(msg, target)
			st.challenge, st.challenged = ch, true
			// Answer in the framing the client used: FreeRDP sends raw
			// NTLMSSP, some tools wrap it in SPNEGO.
			if !bytes.HasPrefix(token, []byte("NTLMSSP\x00")) {
				challenge = ntlm.NegTokenResp(ntlm.AcceptIncomplete, challenge)
			}
			if _, err := tc.Write(rdpTSRequest(v, challenge, 0)); err != nil {
				return
			}
		case 3:
			st.authenticate(msg)
			tc.Write(rdpTSRequest(v, nil, rdpStatusLogonFailure))
			return
		default:
			st.s.AddCommand("credssp without ntlm")
			tc.Write(rdpTSRequest(v, nil, rdpStatusLogonFailure))
			return
		}
	}
}

// authenticate records the identity and response in an AUTHENTICATE. An
// AUTHENTICATE without a preceding CHALLENGE cannot be turned into a
// crackable line (there is no server challenge to pair it with), and an
// anonymous one carries nothing, so both are only noted.
func (st *rdpConn) authenticate(msg []byte) {
	st.authSeen = true
	if !st.challenged {
		st.s.AddCommand("ntlm authenticate without challenge")
		return
	}
	user, domain, ws, nt, err := ntlm.ParseAuthenticate(msg)
	if err != nil {
		st.s.AddCommand("ntlm malformed authenticate")
		return
	}
	if user == "" && len(nt) == 0 {
		st.s.AddCommand("ntlm anonymous")
		return
	}
	st.s.AddCommand(fmt.Sprintf("ntlm %s\\%s workstation=%s", domain, user, ws))
	switch line, ok := ntlm.NetNTLMv2(user, domain, st.challenge, nt); {
	case ok && len(nt) <= rdpMaxNTResponse:
		st.s.AddCommand("netntlmv2 " + line)
	case ok:
		st.s.AddCommand(fmt.Sprintf("netntlmv2 response of %d bytes not recorded", len(nt)))
	default:
		st.s.AddCommand(fmt.Sprintf("ntlm response of %d bytes (not NTLMv2)", len(nt)))
	}
}

// finish labels the session: rdp_auth when an AUTHENTICATE arrived, rdp_probe
// when the client sent anything at all. A connection that sent nothing is
// left for the caller's default.
func (st *rdpConn) finish() {
	switch {
	case st.authSeen:
		st.s.SetAttackType("rdp_auth")
	case st.seen:
		st.s.SetAttackType("rdp_probe")
	}
}

// rdpReadTSRequest reads one DER encoded TSRequest and returns its content.
// The declared length is checked against rdpMaxTSRequest before anything is
// allocated for it.
func rdpReadTSRequest(br *bufio.Reader) ([]byte, error) {
	tag, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	if tag != 0x30 {
		return nil, errRDPMalformed
	}
	l, err := br.ReadByte()
	if err != nil {
		return nil, errRDPMalformed
	}
	n := int(l)
	if l&0x80 != 0 {
		k := int(l & 0x7f)
		if k == 0 || k > 3 {
			return nil, errRDPMalformed
		}
		n = 0
		for range k {
			b, err := br.ReadByte()
			if err != nil {
				return nil, errRDPMalformed
			}
			n = n<<8 | int(b)
		}
	}
	if n > rdpMaxTSRequest {
		return nil, errRDPMalformed
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(br, b); err != nil {
		return nil, errRDPMalformed
	}
	return b, nil
}

// rdpTLV splits one DER element off b. Lengths are the client's, so each is
// checked against the bytes present; indefinite and over 3-byte lengths are
// refused.
func rdpTLV(b []byte) (tag byte, val, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag, i, n := b[0], 2, int(b[1])
	if b[1]&0x80 != 0 {
		k := int(b[1] & 0x7f)
		if k == 0 || k > 3 || len(b) < 2+k {
			return 0, nil, nil, false
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		i = 2 + k
	}
	if n > len(b)-i {
		return 0, nil, nil, false
	}
	return tag, b[i : i+n], b[i+n:], true
}

// rdpParseTSRequest returns the version and first negoToken of a TSRequest
// (MS-CSSP 2.2.1). Every step consumes at least two bytes, so the walk ends
// within the bounded message.
func rdpParseTSRequest(b []byte) (version int, token []byte, ok bool) {
	haveVersion := false
	for len(b) > 0 {
		tag, val, rest, good := rdpTLV(b)
		if !good {
			return 0, nil, false
		}
		b = rest
		switch tag {
		case 0xa0:
			t, v, _, good := rdpTLV(val)
			if !good || t != 0x02 || len(v) == 0 || len(v) > 4 {
				return 0, nil, false
			}
			for _, c := range v {
				version = version<<8 | int(c)
			}
			haveVersion = true
		case 0xa1:
			// negoTokens: SEQUENCE OF SEQUENCE { [0] OCTET STRING }
			for _, want := range []byte{0x30, 0x30, 0xa0, 0x04} {
				t, v, _, good := rdpTLV(val)
				if !good || t != want {
					return 0, nil, false
				}
				val = v
			}
			token = val
		}
	}
	return version, token, haveVersion
}

// rdpTSRequest builds a TSRequest with an optional negoToken and, from
// CredSSP version 3, an optional errorCode.
func rdpTSRequest(version int, token []byte, errCode uint32) []byte {
	parts := [][]byte{ntlm.DER(0xa0, ntlm.DER(0x02, []byte{byte(version)}))}
	if token != nil {
		parts = append(parts, ntlm.DER(0xa1, ntlm.DER(0x30, ntlm.DER(0x30, ntlm.DER(0xa0, ntlm.DER(0x04, token))))))
	}
	if errCode != 0 && version >= rdpCredSSPErrorVersion {
		// An NTSTATUS has the top bit set, which in a DER INTEGER is the
		// four bytes as they stand: negative, as Windows encodes it.
		parts = append(parts, ntlm.DER(0xa4, ntlm.DER(0x02, binary.BigEndian.AppendUint32(nil, errCode))))
	}
	return ntlm.DER(0x30, parts...)
}

// rdpPrintable makes a client supplied cookie safe for one recorded line:
// capped, valid UTF-8, no control characters and no replacement characters
// left from invalid input.
func rdpPrintable(b []byte) string {
	b = b[:min(len(b), rdpMaxCookie)]
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '�' {
			return -1
		}
		return r
	}, strings.ToValidUTF8(string(b), ""))
}
