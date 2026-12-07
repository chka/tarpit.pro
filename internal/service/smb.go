package service

// SMB emulator.
//
// SMB on port 445 runs over "direct hosted" TCP: each message is prefixed by
// a 4 byte NetBIOS session service header (RFC 1001/1002 framing, with the
// length widened to 24 bits for direct TCP). Inside, a message starts with
// "\xffSMB" for SMB1 ([MS-SMB], [MS-CIFS]), "\xfeSMB" for SMB2 and SMB3
// ([MS-SMB2]) or "\xfdSMB" for an SMB3 encryption transform header.
//
// The emulator plays a Windows or Samba file server with SMB1 disabled and
// dialects 2.0.2 to 3.1.1 enabled, which is how a patched server looks today:
//
//   - SMB1 NEGOTIATE that offers "SMB 2.???" or "SMB 2.002" is answered
//     with an SMB2 NEGOTIATE response (the multi protocol negotiate of
//     MS-SMB2 3.3.5.3.1), so modern clients that open with SMB1 move to SMB2.
//     Any other SMB1 traffic is what MS17-010 (EternalBlue) scanners and
//     worms send; it is recorded by command name and the connection is
//     closed, exactly as a host without SMB1 would.
//   - SMB2 NEGOTIATE records the dialects offered and selects the highest
//     one in common. 3.1.1 carries a preauth integrity context (SHA-512);
//     encryption is never offered, so traffic stays readable.
//   - SESSION_SETUP runs NTLM inside SPNEGO (see package ntlm). Every
//     AUTHENTICATE yields the client's domain, user, workstation and its
//     NetNTLMv2 response as a hashcat line, the material credential
//     sprayers and relay tools expose. Logons fail with
//     STATUS_LOGON_FAILURE until the source has made DefaultLoginAfter
//     attempts (see logins.go); then a guest session is granted, as Samba's
//     "map to guest" does, so the attacker reveals what it does next. An
//     anonymous (null) session is accepted but may only reach IPC$.
//   - TREE_CONNECT to any share succeeds and is recorded (ADMIN$, C$ and
//     IPC$ are the usual targets). CREATE opens or creates any name, WRITE
//     stores the data and CLOSE hands the file to the session as a capture.
//     This is how lateral movement tools and worms drop their payload: the
//     service binary or script is captured instead of stored.
//   - Writes to named pipes on IPC$ are DCE/RPC (srvsvc for share
//     enumeration, svcctl for PsExec style service creation). They are
//     recorded by size only and no RPC reply is ever produced, so remote
//     service creation and command execution cannot proceed.
//
// READ, QUERY_DIRECTORY, QUERY_INFO, IOCTL, SET_INFO, LOCK and the rest are
// refused with STATUS_ACCESS_DENIED, so nothing is ever served from disk
// and no directory listing exists. Compound requests (several SMB2 headers
// chained with NextCommand, MS-SMB2 3.3.5.2.7) are handled, including
// related operations that inherit the session, tree and file of the previous
// request, because Windows clients send CREATE+WRITE+CLOSE that way.
//
// [MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
// [MS-SMB]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb/
// [MS-CIFS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/tarpit-pro/tarpit-agent/internal/service/ntlm"
)

func init() {
	Register("smb", []int{445}, serveSMB)
}

// Session limits. Every table a client can grow (sessions, tree connects,
// open handles, recorded lines, dialects parsed) has its own small cap,
// because each is keyed by values the client chooses.
const (
	// smbMaxWrite is the MaxWriteSize advertised for SMB 2.1 and later, and
	// so the largest WRITE a conforming client sends.
	smbMaxWrite = 1 << 20
	// smbMaxFrame is the largest NetBIOS frame read: a full write at the
	// advertised size plus its headers. A bigger declared length ends the
	// session before anything is allocated for it.
	smbMaxFrame = smbMaxWrite + 64<<10
	// smbMaxRequests and smbMaxErrors bound replies per session, so a flood
	// of tiny requests cannot be turned into an equal flood of answers.
	smbMaxRequests = 1000
	smbMaxErrors   = 20
	smbMaxCompound = 32
	smbMaxAuths    = 100
	smbMaxSessions = 16
	smbMaxTrees    = 32
	smbMaxOpens    = 64
	smbMaxRecorded = 500
	smbMaxDialects = 64
	smbPathLen     = 512
	// smbMaxNTResponse bounds a recorded hashcat line; real NTLMv2 blobs are
	// a few hundred bytes, a bigger one is padding sent to inflate the record.
	smbMaxNTResponse = 2048
)

// SMB2 command codes, NTSTATUS values and header fields used below (MS-SMB2
// 2.2 and MS-ERREF).
const (
	smb2Negotiate      = 0x00
	smb2SessionSetup   = 0x01
	smb2Logoff         = 0x02
	smb2TreeConnect    = 0x03
	smb2TreeDisconnect = 0x04
	smb2Create         = 0x05
	smb2Close          = 0x06
	smb2Write          = 0x09
	smb2Cancel         = 0x0c
	smb2Echo           = 0x0d

	statusOK              = 0x00000000
	statusMoreProcessing  = 0xc0000016
	statusInvalidParam    = 0xc000000d
	statusAccessDenied    = 0xc0000022
	statusLogonFailure    = 0xc000006d
	statusNotSupported    = 0xc00000bb
	statusNetNameDeleted  = 0xc00000c9
	statusFileClosed      = 0xc0000128
	statusSessionDeleted  = 0xc0000203
	smb2FlagResponse      = 0x1
	smb2FlagRelated       = 0x4
	smbSessionFlagGuest   = 0x1
	smbSessionFlagNull    = 0x2
	smbFileDirectoryFile  = 0x1
	smbFullAccess         = 0x001f01ff
	smbWildcardDialect    = 0x02ff
	smbHeaderLen          = 64
	smbPreauthSHA512      = 0x0001
	smbPreauthContextType = 0x0001
)

// errSMBClose ends the session after something already recorded why.
var errSMBClose = errors.New("smb: close")

// smbDialects is what the server accepts, best first: 3.1.1, 3.0.2, 3.0,
// 2.1 and 2.0.2, the set a current Windows Server enables by default.
var smbDialects = []uint16{0x0311, 0x0302, 0x0300, 0x0210, 0x0202}

// smb1Names labels the SMB1 commands exploit probes use, so the recorded line
// says "smb1 TRANS2" rather than a bare opcode.
var smb1Names = map[byte]string{
	0x24: "LOCKING_ANDX", 0x25: "TRANS", 0x2b: "ECHO", 0x2d: "OPEN_ANDX", 0x2e: "READ_ANDX",
	0x2f: "WRITE_ANDX", 0x32: "TRANS2", 0x71: "TREE_DISCONNECT", 0x72: "NEGOTIATE",
	0x73: "SESSION_SETUP_ANDX", 0x74: "LOGOFF_ANDX", 0x75: "TREE_CONNECT_ANDX",
	0xa0: "NT_TRANS", 0xa2: "NT_CREATE_ANDX",
}

var (
	smbIdentOnce sync.Once
	smbGUID      [16]byte
	smbTarget    ntlm.Target
)

// smbIdentity is what every connection sees: one server GUID and one name
// for the life of the process, as a real server keeps them. A standalone Samba
// server advertises no DNS domain.
func smbIdentity() ([16]byte, ntlm.Target) {
	smbIdentOnce.Do(func() {
		// A random version 4 GUID; Windows server GUIDs are of that form.
		rand.Read(smbGUID[:])
		smbGUID[7] = smbGUID[7]&0x0f | 0x40
		smbGUID[8] = smbGUID[8]&0x3f | 0x80
		h := hostnameShort()
		smbTarget = ntlm.Target{
			NetBIOSDomain:   "WORKGROUP",
			NetBIOSComputer: strings.ToUpper(h),
			DNSComputer:     h,
		}
	})
	return smbGUID, smbTarget
}

// smbSess is one SMB2 session. pending is set between CHALLENGE and
// AUTHENTICATE; valid once a logon (or null session) is accepted; null for
// an anonymous session, which may only connect to IPC$.
type smbSess struct {
	challenge [8]byte
	pending   bool
	valid     bool
	null      bool
}

// smbOpen is one open handle and the bytes written to it so far. gap notes
// that the client wrote past the end at least once (recorded once per
// file); pipe marks a named pipe on IPC$.
type smbOpen struct {
	id   uint64
	tree uint32
	name string
	data []byte
	gap  bool
	pipe bool
}

// smbConn is one TCP connection. fileKey is a per connection random value
// mixed into the volatile half of each file id, so a client cannot guess a
// handle it was not given.
type smbConn struct {
	s        *Session
	bw       *bufio.Writer
	buf      []byte
	dialect  uint16
	sessions map[uint64]*smbSess
	trees    map[uint32]string
	opens    map[uint64]*smbOpen
	nextTree uint32
	nextFile uint64
	fileKey  uint64

	reqs, errs, auths, recorded int
	fileBytes                   int64
	probe, authSeen, uploaded   bool

	// The previous request's IDs, for related compound operations.
	lastSess uint64
	lastTree uint32
	lastFile uint64
}

func serveSMB(ctx context.Context, s *Session) {
	br := bufio.NewReaderSize(s, 64<<10)
	st := &smbConn{
		s:        s,
		bw:       bufio.NewWriterSize(s, 16<<10),
		sessions: map[uint64]*smbSess{},
		trees:    map[uint32]string{},
		opens:    map[uint64]*smbOpen{},
		nextTree: 1,
		nextFile: 1,
	}
	var k [8]byte
	rand.Read(k[:])
	st.fileKey = binary.LittleEndian.Uint64(k[:])
	defer st.finish()
	defer st.bw.Flush()

	for ctx.Err() == nil {
		typ, msg, err := st.readFrame(br)
		if err != nil {
			return
		}
		switch typ {
		case 0x00:
			if !st.handle(msg) {
				return
			}
		case 0x81:
			// A session request is a port 139 habit some scanners keep on 445.
			st.reqs++
			st.bw.Write([]byte{0x82, 0, 0, 0})
		case 0x85:
			// NetBIOS keepalive: no reply.
		default:
			return
		}
		if st.reqs >= smbMaxRequests || st.errs >= smbMaxErrors {
			return
		}
		if br.Buffered() == 0 && st.bw.Flush() != nil {
			return
		}
	}
}

// readFrame reads one NetBIOS session frame into a buffer reused across
// frames, growing it only as bytes arrive, so a declared length costs
// nothing until the client actually sends that much.
func (st *smbConn) readFrame(br *bufio.Reader) (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if n > smbMaxFrame {
		st.record(fmt.Sprintf("oversized frame %d", n))
		return 0, nil, errSMBClose
	}
	buf := st.buf[:0]
	for len(buf) < n {
		p, err := br.Peek(min(n-len(buf), br.Size()))
		buf = append(buf, p...)
		br.Discard(len(p))
		if err != nil {
			st.buf = buf
			return 0, nil, err
		}
	}
	st.buf = buf
	return h[0], buf, nil
}

// record adds a line, capped in length and in number per session.
func (st *smbConn) record(cmd string) {
	if st.recorded >= smbMaxRecorded {
		return
	}
	st.recorded++
	st.s.AddCommand(cmd[:min(len(cmd), smbPathLen)])
}

// handle routes one NetBIOS session message by its protocol signature.
func (st *smbConn) handle(msg []byte) bool {
	switch {
	case len(msg) >= 4 && string(msg[:4]) == "\xffSMB":
		return st.smb1(msg)
	case len(msg) >= 4 && string(msg[:4]) == "\xfeSMB":
		return st.smb2(msg)
	case len(msg) >= 4 && string(msg[:4]) == "\xfdSMB":
		// An encrypted message on a session we never offered encryption on.
		st.record("smb3 transform")
		return false
	}
	return false
}

// smb1 answers a negotiate that offers SMB2 with the wildcard dialect, the
// way a server with SMB1 disabled does, and treats anything else on SMB1 as
// what it almost always is today: an MS17-010 style probe. It is recorded
// and the connection closed, as on a box without SMB1.
func (st *smbConn) smb1(msg []byte) bool {
	st.reqs++
	if len(msg) < 33 {
		st.record("smb1 malformed")
		st.probe = true
		return false
	}
	cmd := msg[4]
	if cmd != 0x72 || st.dialect != 0 {
		name := smb1Names[cmd]
		if name == "" {
			name = fmt.Sprintf("0x%02x", cmd)
		}
		st.record("smb1 " + name)
		st.probe = true
		return false
	}
	// SMB1 NEGOTIATE: WordCount at 32 (0 for NEGOTIATE), then ByteCount and
	// a list of 0x02 prefixed NUL terminated dialect strings.
	var dialects []string
	wc := int(msg[32])
	if at := 33 + 2*wc; at+2 <= len(msg) {
		data := msg[at+2:]
		data = data[:min(len(data), int(binary.LittleEndian.Uint16(msg[at:])))]
		for len(data) > 1 && data[0] == 0x02 && len(dialects) < smbMaxDialects {
			end := 1
			for end < len(data) && data[end] != 0 {
				end++
			}
			dialects = append(dialects, string(data[1:end]))
			data = data[min(end+1, len(data)):]
		}
	}
	st.record("smb1 negotiate " + strings.Join(dialects, ","))
	dialect := uint16(0)
	for _, d := range dialects {
		switch d {
		case "SMB 2.???":
			dialect = smbWildcardDialect
		case "SMB 2.002":
			if dialect == 0 {
				dialect = 0x0202
			}
		}
	}
	if dialect == 0 {
		st.probe = true
		return false
	}
	// The reply is an SMB2 header (CreditCharge 0, Command NEGOTIATE,
	// credits granted 1, response flag) even though the request was SMB1.
	// The wildcard dialect 0x02FF tells the client to send an SMB2
	// NEGOTIATE next.
	st.dialect = dialect
	h := make([]byte, smbHeaderLen)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], smbHeaderLen)
	binary.LittleEndian.PutUint16(h[14:], 1)
	binary.LittleEndian.PutUint32(h[16:], smb2FlagResponse)
	st.writeFrame(append(h, st.negotiateBody(dialect)...))
	return true
}

// writeFrame prefixes msg with a NetBIOS session message header.
func (st *smbConn) writeFrame(msg []byte) {
	n := len(msg)
	st.bw.Write([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)})
	st.bw.Write(msg)
}

// smb2 handles one frame, which may chain several requests (a compound).
// Their replies go back chained in one frame, as Windows does.
func (st *smbConn) smb2(msg []byte) bool {
	var out []byte
	prev := -1
	keep := true
	for off, n := 0, 0; ; n++ {
		m := msg[off:]
		if len(m) < smbHeaderLen || n >= smbMaxCompound {
			keep = false
			break
		}
		// NextCommand must be 8 byte aligned and inside the frame; a bad
		// one ends the session, as it does on Windows.
		next := int(binary.LittleEndian.Uint32(m[20:]))
		if next != 0 {
			if next < smbHeaderLen || next%8 != 0 || next > len(m) {
				keep = false
				break
			}
			m = m[:next]
		}
		st.reqs++
		resp, ok := st.dispatch(m)
		if resp != nil {
			// Chain the reply: pad the previous one to 8 bytes and point
			// its NextCommand at this one.
			if prev >= 0 {
				for len(out)%8 != 0 {
					out = append(out, 0)
				}
				binary.LittleEndian.PutUint32(out[prev+20:], uint32(len(out)-prev))
			}
			prev = len(out)
			out = append(out, resp...)
		}
		if !ok || st.reqs >= smbMaxRequests || st.errs >= smbMaxErrors {
			keep = false
			break
		}
		if next == 0 {
			break
		}
		off += next
	}
	if len(out) > 0 {
		st.writeFrame(out)
	}
	return keep
}

// dispatch answers one request; ok false closes the connection after the
// reply (if any) is sent. The checks run in the order a server applies
// them: negotiate state, then session, then tree, so the status a probe gets
// for an unknown session or tree is the one Windows returns.
func (st *smbConn) dispatch(m []byte) (resp []byte, ok bool) {
	cmd := binary.LittleEndian.Uint16(m[12:])
	sessID := binary.LittleEndian.Uint64(m[40:])
	tree := binary.LittleEndian.Uint32(m[36:])
	if binary.LittleEndian.Uint32(m[16:])&smb2FlagRelated != 0 {
		sessID, tree = st.lastSess, st.lastTree
	}
	st.lastSess, st.lastTree = sessID, tree
	body := m[smbHeaderLen:]

	if cmd == smb2Negotiate {
		return st.negotiate(m, body)
	}
	// Windows drops a connection whose first SMB2 request is not NEGOTIATE.
	if st.dialect == 0 || st.dialect == smbWildcardDialect {
		st.record(fmt.Sprintf("smb2 command 0x%02x before negotiate", cmd))
		return nil, false
	}
	switch cmd {
	case smb2SessionSetup:
		return st.sessionSetup(m, body, sessID)
	case smb2Echo:
		return st.reply(m, statusOK, sessID, tree, []byte{4, 0, 0, 0}), true
	case smb2Cancel:
		return nil, true
	}
	sess := st.sessions[sessID]
	if sess == nil || !sess.valid {
		return st.fail(m, statusSessionDeleted, sessID, tree), true
	}
	switch cmd {
	case smb2Logoff:
		delete(st.sessions, sessID)
		return st.reply(m, statusOK, sessID, 0, []byte{4, 0, 0, 0}), true
	case smb2TreeConnect:
		return st.treeConnect(m, body, sess, sessID), true
	}
	path, ok := st.trees[tree]
	if !ok {
		return st.fail(m, statusNetNameDeleted, sessID, tree), true
	}
	switch cmd {
	case smb2TreeDisconnect:
		delete(st.trees, tree)
		return st.reply(m, statusOK, sessID, tree, []byte{4, 0, 0, 0}), true
	case smb2Create:
		return st.create(m, body, sessID, tree, path), true
	case smb2Write:
		return st.write(m, body, sessID, tree), true
	case smb2Close:
		return st.close(m, body, sessID, tree), true
	}
	return st.fail(m, statusAccessDenied, sessID, tree), true
}

// reply builds a response header for request m around body. A body whose
// structure size is odd is padded with the one byte of buffer it promises.
//
// Errors count towards smbMaxErrors except STATUS_MORE_PROCESSING_REQUIRED
// (a normal step of SESSION_SETUP) and STATUS_LOGON_FAILURE (a brute force
// is expected to see many and is bounded by smbMaxAuths instead).
// Credits granted are what the client asked for, capped at 128, but never
// less than the request's charge or one, so a well behaved client never
// stalls for lack of credit and a greedy one gains nothing.
func (st *smbConn) reply(m []byte, status uint32, sessID uint64, tree uint32, body []byte) []byte {
	if status&0xc0000000 == 0xc0000000 && status != statusMoreProcessing && status != statusLogonFailure {
		st.errs++
	}
	h := make([]byte, smbHeaderLen, smbHeaderLen+len(body)+1)
	copy(h, m[:smbHeaderLen])
	binary.LittleEndian.PutUint32(h[8:], status)
	charge := binary.LittleEndian.Uint16(m[6:])
	grant := max(1, min(binary.LittleEndian.Uint16(m[14:]), 128), charge)
	binary.LittleEndian.PutUint16(h[14:], grant)
	binary.LittleEndian.PutUint32(h[16:], binary.LittleEndian.Uint32(m[16:])&smb2FlagRelated|smb2FlagResponse)
	binary.LittleEndian.PutUint32(h[20:], 0)
	binary.LittleEndian.PutUint32(h[32:], binary.LittleEndian.Uint32(m[32:]))
	binary.LittleEndian.PutUint32(h[36:], tree)
	binary.LittleEndian.PutUint64(h[40:], sessID)
	clear(h[48:64])
	h = append(h, body...)
	if len(body) >= 2 && binary.LittleEndian.Uint16(body)&1 == 1 && len(body) == int(binary.LittleEndian.Uint16(body))-1 {
		h = append(h, 0)
	}
	return h
}

// fail answers with an SMB2 ERROR response (StructureSize 9, no error data).
func (st *smbConn) fail(m []byte, status uint32, sessID uint64, tree uint32) []byte {
	return st.reply(m, status, sessID, tree, []byte{9, 0, 0, 0, 0, 0, 0, 0, 0})
}

// negotiate handles SMB2 NEGOTIATE. A second NEGOTIATE on a connection
// that already chose a real dialect is a protocol violation and closes it;
// one following the SMB1 wildcard reply is the expected next step. The
// dialect array starts at byte 36 of the request body.
func (st *smbConn) negotiate(m, body []byte) ([]byte, bool) {
	if st.dialect != 0 && st.dialect != smbWildcardDialect {
		st.record("smb2 renegotiate")
		return nil, false
	}
	if len(body) < 36 {
		return st.fail(m, statusInvalidParam, 0, 0), false
	}
	count := min(int(binary.LittleEndian.Uint16(body[2:])), (len(body)-36)/2, smbMaxDialects)
	offered := make([]string, 0, count)
	chosen := uint16(0)
	for i := 0; i < count; i++ {
		d := binary.LittleEndian.Uint16(body[36+2*i:])
		offered = append(offered, fmt.Sprintf("%04x", d))
		for _, ours := range smbDialects {
			if d == ours && d > chosen {
				chosen = d
			}
		}
	}
	st.record("smb2 negotiate " + strings.Join(offered, ","))
	if chosen == 0 {
		return st.fail(m, statusNotSupported, 0, 0), false
	}
	st.dialect = chosen
	return st.reply(m, statusOK, 0, 0, st.negotiateBody(chosen)), true
}

// negotiateBody builds the SMB2 NEGOTIATE response body (StructureSize 65)
// with the SPNEGO NegTokenInit as its security buffer at offset 128. For
// 3.1.1 it appends one negotiate context, SMB2_PREAUTH_INTEGRITY_CAPABILITIES
// with SHA-512 and a 32 byte salt, 8 byte aligned from the start of the SMB2
// header as the specification requires. 2.0.2 and the wildcard reply use
// the 64 KiB maximum and DFS only, as 2.0.2 has no large MTU.
func (st *smbConn) negotiateBody(dialect uint16) []byte {
	guid, _ := smbIdentity()
	sec := ntlm.NegTokenInit()
	caps, maxIO := uint32(0x1), uint32(64<<10)
	if dialect != 0x0202 && dialect != smbWildcardDialect {
		// DFS, leasing and large MTU, but no encryption: a session that asked
		// for it could not be read.
		caps, maxIO = 0x7, smbMaxWrite
	}
	b := make([]byte, 64, 64+len(sec)+64)
	binary.LittleEndian.PutUint16(b[0:], 65)
	// Signing enabled, not required, like a stock member or workgroup server.
	binary.LittleEndian.PutUint16(b[2:], 0x1)
	binary.LittleEndian.PutUint16(b[4:], dialect)
	copy(b[8:24], guid[:])
	binary.LittleEndian.PutUint32(b[24:], caps)
	binary.LittleEndian.PutUint32(b[28:], maxIO)
	binary.LittleEndian.PutUint32(b[32:], maxIO)
	binary.LittleEndian.PutUint32(b[36:], maxIO)
	binary.LittleEndian.PutUint64(b[40:], ntlm.Filetime(time.Now()))
	binary.LittleEndian.PutUint16(b[56:], smbHeaderLen+64)
	binary.LittleEndian.PutUint16(b[58:], uint16(len(sec)))
	b = append(b, sec...)
	if dialect == 0x0311 {
		for (smbHeaderLen+len(b))%8 != 0 {
			b = append(b, 0)
		}
		binary.LittleEndian.PutUint16(b[6:], 1)
		binary.LittleEndian.PutUint32(b[60:], uint32(smbHeaderLen+len(b)))
		ctx := make([]byte, 8+6+32)
		binary.LittleEndian.PutUint16(ctx[0:], smbPreauthContextType)
		binary.LittleEndian.PutUint16(ctx[2:], 6+32)
		binary.LittleEndian.PutUint16(ctx[8:], 1)
		binary.LittleEndian.PutUint16(ctx[10:], 32)
		binary.LittleEndian.PutUint16(ctx[12:], smbPreauthSHA512)
		rand.Read(ctx[14:])
		b = append(b, ctx...)
	}
	return b
}

// smbSlice returns m[off:off+n] when the client's offset and length both lie
// inside what arrived.
func smbSlice(m []byte, off, n int) ([]byte, bool) {
	if off < 0 || n < 0 || off > len(m) || n > len(m)-off {
		return nil, false
	}
	return m[off : off+n], true
}

// smbString decodes a UTF-16LE path, capped at smbPathLen characters and
// stripped of control characters so it stays on one recorded line.
func smbString(b []byte) string {
	n := min(len(b)/2, smbPathLen)
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, string(utf16.Decode(u)))
}

// sessionSetup handles SESSION_SETUP. A NEGOTIATE token with SessionId 0
// creates a session with a fresh random id (as Windows assigns them) and gets
// a CHALLENGE with STATUS_MORE_PROCESSING_REQUIRED; the AUTHENTICATE must
// then arrive on that same session id. The security buffer offset is
// relative to the start of the SMB2 header, hence slicing m, not body.
func (st *smbConn) sessionSetup(m, body []byte, sessID uint64) ([]byte, bool) {
	if len(body) < 24 {
		return st.fail(m, statusInvalidParam, sessID, 0), true
	}
	blob, ok := smbSlice(m, int(binary.LittleEndian.Uint16(body[12:])), int(binary.LittleEndian.Uint16(body[14:])))
	if !ok {
		return st.fail(m, statusInvalidParam, sessID, 0), true
	}
	tok := ntlm.Find(blob)
	switch ntlm.MessageType(tok) {
	case 1:
		sess := st.sessions[sessID]
		if sessID == 0 {
			if len(st.sessions) >= smbMaxSessions {
				return nil, false
			}
			var k [8]byte
			for sessID == 0 || st.sessions[sessID] != nil {
				rand.Read(k[:])
				sessID = binary.LittleEndian.Uint64(k[:])
			}
			sess = &smbSess{}
			st.sessions[sessID] = sess
		}
		if sess == nil {
			return st.fail(m, statusSessionDeleted, sessID, 0), true
		}
		_, target := smbIdentity()
		msg, ch := ntlm.Challenge(tok, target)
		sess.challenge, sess.pending = ch, true
		return st.reply(m, statusMoreProcessing, sessID, 0, smbSetupBody(0, ntlm.NegTokenResp(ntlm.AcceptIncomplete, msg))), true
	case 3:
		sess := st.sessions[sessID]
		if sess == nil || !sess.pending {
			return st.fail(m, statusSessionDeleted, sessID, 0), true
		}
		return st.authenticate(m, tok, sess, sessID)
	}
	st.record("session setup without NTLMSSP")
	return st.fail(m, statusLogonFailure, sessID, 0), true
}

// authenticate records who the client is and the response hashcat can crack,
// then fails the logon until the attempt that DefaultLoginAfter allows. The
// session that gets in is marked guest, as Samba's "map to guest" does: no
// session key is known without the password, so it cannot be signed.
func (st *smbConn) authenticate(m, tok []byte, sess *smbSess, sessID uint64) ([]byte, bool) {
	st.auths++
	st.authSeen = true
	if st.auths > smbMaxAuths {
		return nil, false
	}
	sess.pending = false
	user, domain, ws, nt, err := ntlm.ParseAuthenticate(tok)
	if err != nil {
		st.record("ntlm malformed authenticate")
		delete(st.sessions, sessID)
		return st.fail(m, statusLogonFailure, sessID, 0), true
	}
	if user == "" && len(nt) == 0 {
		st.record("ntlm anonymous")
		sess.valid, sess.null = true, true
		return st.reply(m, statusOK, sessID, 0, smbSetupBody(smbSessionFlagNull, ntlm.NegTokenResp(ntlm.AcceptCompleted, nil))), true
	}
	st.record(fmt.Sprintf("ntlm %s\\%s workstation=%s", domain, user, ws))
	switch line, ok := ntlm.NetNTLMv2(user, domain, sess.challenge, nt); {
	case ok && len(nt) <= smbMaxNTResponse:
		if st.recorded < smbMaxRecorded {
			st.recorded++
			st.s.AddCommand("netntlmv2 " + line)
		}
	case ok:
		st.record(fmt.Sprintf("netntlmv2 response of %d bytes not recorded", len(nt)))
	default:
		st.record(fmt.Sprintf("ntlm response of %d bytes (not NTLMv2)", len(nt)))
	}
	st.s.AddLoginAttempt()
	if st.s.LoginAttempts() < DefaultLoginAfter {
		delete(st.sessions, sessID)
		return st.fail(m, statusLogonFailure, sessID, 0), true
	}
	sess.valid = true
	return st.reply(m, statusOK, sessID, 0, smbSetupBody(smbSessionFlagGuest, ntlm.NegTokenResp(ntlm.AcceptCompleted, nil))), true
}

// smbSetupBody builds a SESSION_SETUP response body (StructureSize 9) with
// SessionFlags and the SPNEGO token as its security buffer.
func smbSetupBody(flags uint16, sec []byte) []byte {
	b := make([]byte, 8, 8+len(sec))
	binary.LittleEndian.PutUint16(b[0:], 9)
	binary.LittleEndian.PutUint16(b[2:], flags)
	binary.LittleEndian.PutUint16(b[4:], smbHeaderLen+8)
	binary.LittleEndian.PutUint16(b[6:], uint16(len(sec)))
	return append(b, sec...)
}

// treeConnect accepts any \\server\share path, so a scan for ADMIN$ or C$
// finds them open, and records the path. The response (StructureSize 16)
// gives full MaximalAccess and ShareType DISK (PIPE for IPC$).
func (st *smbConn) treeConnect(m, body []byte, sess *smbSess, sessID uint64) []byte {
	if len(body) < 8 {
		return st.fail(m, statusInvalidParam, sessID, 0)
	}
	raw, ok := smbSlice(m, int(binary.LittleEndian.Uint16(body[4:])), int(binary.LittleEndian.Uint16(body[6:])))
	if !ok {
		return st.fail(m, statusInvalidParam, sessID, 0)
	}
	path := smbString(raw)
	st.record("tree connect " + path)
	share := strings.ToUpper(path[strings.LastIndexByte(path, '\\')+1:])
	ipc := share == "IPC$"
	if (sess.null && !ipc) || len(st.trees) >= smbMaxTrees {
		return st.fail(m, statusAccessDenied, sessID, 0)
	}
	tree := st.nextTree
	st.nextTree++
	st.trees[tree] = path
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:], 16)
	b[2] = 0x01
	if ipc {
		b[2] = 0x02
	}
	binary.LittleEndian.PutUint32(b[12:], smbFullAccess)
	return st.reply(m, statusOK, sessID, tree, b)
}

// create opens any name under the tree and records it. The name buffer is at
// NameOffset/NameLength (body bytes 44 and 46) and CreateOptions at 40 says
// whether a directory is wanted. The response (StructureSize 89) carries
// current timestamps and reports FILE_CREATED with the ARCHIVE attribute
// (FILE_OPENED with DIRECTORY for a directory or the share root). Nothing on
// disk is consulted.
func (st *smbConn) create(m, body []byte, sessID uint64, tree uint32, share string) []byte {
	pipe := strings.HasSuffix(strings.ToUpper(share), `\IPC$`)
	if len(body) < 56 {
		return st.fail(m, statusInvalidParam, sessID, tree)
	}
	raw, ok := smbSlice(m, int(binary.LittleEndian.Uint16(body[44:])), int(binary.LittleEndian.Uint16(body[46:])))
	if !ok {
		return st.fail(m, statusInvalidParam, sessID, tree)
	}
	name := share
	if n := smbString(raw); n != "" {
		name += `\` + n
	}
	st.record("create " + name)
	if len(st.opens) >= smbMaxOpens {
		return st.fail(m, statusAccessDenied, sessID, tree)
	}
	dir := len(raw) == 0 || binary.LittleEndian.Uint32(body[40:])&smbFileDirectoryFile != 0
	id := st.nextFile
	st.nextFile++
	st.opens[id] = &smbOpen{id: id, tree: tree, name: name, pipe: pipe}
	st.lastFile = id

	now := ntlm.Filetime(time.Now())
	b := make([]byte, 88)
	binary.LittleEndian.PutUint16(b[0:], 89)
	action, attrs := uint32(2), uint32(0x20)
	if dir {
		action, attrs = 1, 0x10
	}
	binary.LittleEndian.PutUint32(b[4:], action)
	for i := 8; i < 40; i += 8 {
		binary.LittleEndian.PutUint64(b[i:], now)
	}
	binary.LittleEndian.PutUint32(b[56:], attrs)
	binary.LittleEndian.PutUint64(b[64:], id)
	binary.LittleEndian.PutUint64(b[72:], id^st.fileKey)
	return st.reply(m, statusOK, sessID, tree, b)
}

// open finds the handle a request names; all ones is "the file the previous
// request in this compound created".
func (st *smbConn) open(fid []byte, tree uint32) *smbOpen {
	id := binary.LittleEndian.Uint64(fid)
	if id == ^uint64(0) && binary.LittleEndian.Uint64(fid[8:]) == ^uint64(0) {
		id = st.lastFile
	} else if binary.LittleEndian.Uint64(fid[8:]) != id^st.fileKey {
		return nil
	}
	o := st.opens[id]
	if o == nil || o.tree != tree {
		return nil
	}
	return o
}

// write keeps what arrives for the file. A write that would leave a hole is
// appended instead, so a tiny request naming a huge offset costs only its
// own bytes; every file shares the session's file budget.
func (st *smbConn) write(m, body []byte, sessID uint64, tree uint32) []byte {
	if len(body) < 48 {
		return st.fail(m, statusInvalidParam, sessID, tree)
	}
	data, ok := smbSlice(m, int(binary.LittleEndian.Uint16(body[2:])), int(binary.LittleEndian.Uint32(body[4:])))
	if !ok {
		return st.fail(m, statusInvalidParam, sessID, tree)
	}
	o := st.open(body[16:32], tree)
	if o == nil {
		return st.fail(m, statusFileClosed, sessID, tree)
	}
	// Pipe writes are RPC (srvsvc, svcctl), not files; what was asked for is
	// worth a line, the bytes stay in the transcript.
	if o.pipe {
		st.record(fmt.Sprintf("pipe write %s %d bytes", o.name, len(data)))
		return st.writeReply(m, sessID, tree, len(data))
	}
	off := binary.LittleEndian.Uint64(body[8:])
	if off > uint64(len(o.data)) {
		if !o.gap {
			o.gap = true
			st.record(fmt.Sprintf("write gap %s at offset %d", o.name, off))
		}
		off = uint64(len(o.data))
	}
	// end is where this write stops: the request's own end, or as far as
	// the session's remaining file budget allows. fileBytes never exceeds
	// MaxBytes, so the subtraction cannot go negative.
	end := min(off+uint64(len(data)), uint64(len(o.data))+uint64(st.s.lim.MaxBytes-st.fileBytes))
	if end > off {
		grow := int64(max(0, int(end)-len(o.data)))
		if int(end) > len(o.data) {
			o.data = append(o.data, make([]byte, int(end)-len(o.data))...)
		}
		copy(o.data[off:end], data)
		st.fileBytes += grow
		st.uploaded = true
	}
	// The full length is acknowledged even when the budget cut it short,
	// so the client carries on and the start of the payload is kept.
	return st.writeReply(m, sessID, tree, len(data))
}

// writeReply builds a WRITE response (StructureSize 17) reporting n bytes
// written.
func (st *smbConn) writeReply(m []byte, sessID uint64, tree uint32, n int) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:], 17)
	binary.LittleEndian.PutUint32(b[4:], uint32(n))
	return st.reply(m, statusOK, sessID, tree, b)
}

// close releases a handle and hands its data to the session as a captured
// file. The response (StructureSize 60) carries no attributes, which is valid
// when the client did not ask for them.
func (st *smbConn) close(m, body []byte, sessID uint64, tree uint32) []byte {
	if len(body) < 24 {
		return st.fail(m, statusInvalidParam, sessID, tree)
	}
	o := st.open(body[8:24], tree)
	if o == nil {
		return st.fail(m, statusFileClosed, sessID, tree)
	}
	delete(st.opens, o.id)
	st.keep(o)
	b := make([]byte, 60)
	binary.LittleEndian.PutUint16(b[0:], 60)
	return st.reply(m, statusOK, sessID, tree, b)
}

func (st *smbConn) keep(o *smbOpen) {
	if len(o.data) > 0 {
		st.s.AddFile(o.name, o.data)
		o.data = nil
	}
}

// finish keeps files the client never closed, since a dropped connection
// mid-upload is exactly when the payload matters.
func (st *smbConn) finish() {
	ids := make([]uint64, 0, len(st.opens))
	for id := range st.opens {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		st.keep(st.opens[id])
	}
	switch {
	case st.uploaded:
		st.s.SetAttackType("smb_upload")
	case st.probe:
		st.s.SetAttackType("smb_exploit_probe")
	case st.authSeen:
		st.s.SetAttackType("smb_auth")
	}
}
