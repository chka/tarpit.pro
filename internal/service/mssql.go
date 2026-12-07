package service

// Microsoft SQL Server emulator.
//
// SQL Server clients speak TDS, the Tabular Data Stream protocol specified
// in Microsoft's [MS-TDS]. A TDS message is one or more packets, each with
// an 8 byte header: type, status (bit 0 marks the last packet of the
// message), a big endian length including the header, SPID, packet id and
// window. Message types used here: 0x12 PRELOGIN, 0x10 LOGIN7, 0x01 SQL
// batch, 0x03 RPC and 0x06 attention, with 0x04 for every server reply. A reply
// body is a stream of tokens (LOGINACK, ENVCHANGE, ERROR, COLMETADATA, ROW,
// DONE and so on).
//
// The login sequence is PRELOGIN (version and encryption negotiation)
// followed by LOGIN7. The emulator answers PRELOGIN with version 15.0.4261
// (SQL Server 2019 CU18) and ENCRYPT_NOT_SUP, so the LOGIN7 that follows is
// sent in clear. LOGIN7 carries the password "obfuscated" with a fixed
// nibble swap and XOR, which is trivially reversible, so the emulator
// records the actual password together with the user and database. Drivers
// configured to require encryption will refuse the connection at this
// point; the brute force tooling that hits port 1433 does not.
//
// Failed logins get error 18456, class 14, state 1 and the "Login failed for
// user" text, which is what sa brute forcers look for. After
// DefaultLoginAfter attempts from one source (see logins.go) the login
// succeeds with ENVCHANGE (database master, packet size 4096) and LOGINACK.
// From then on SQL batches and RPC calls are recorded. @@VERSION is answered
// with a believable version banner, and any batch that mentions xp_cmdshell
// is marked as command execution and answered with the output a "whoami"
// would give, so the attacker sends the next stage. Nothing is executed.
// RPC requests are decoded far enough to find the procedure name and, for
// sp_executesql, the first NVARCHAR parameter, which is where ODBC and JDBC
// drivers put the statement text.
//
// TLS inside PRELOGIN, integrated (SSPI/NTLM) authentication, federated
// authentication, transactions and real result sets are not implemented.
//
// [MS-TDS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
)

func init() {
	Register("mssql", []int{1433}, serveMSSQL)
}

// mssqlChunk is the payload room in a 4096 byte packet, the default packet
// size the server confirms in its ENVCHANGE. mssqlMaxField is the LOGIN7
// limit of 128 characters for user name, password and database.
const (
	mssqlMaxMessage  = 1 << 20
	mssqlMaxPackets  = 512
	mssqlMaxCommands = 1000
	mssqlMaxErrors   = 20
	mssqlMaxAuths    = 20
	mssqlRecordLen   = 4096
	mssqlChunk       = 4096 - 8
	mssqlMaxField    = 128
	mssqlVersionText = "Microsoft SQL Server 2019 (RTM-CU18) (KB5017593) - 15.0.4261.1 (X64) \n\tSep 19 2022 10:10:50 \n\tCopyright (C) 2019 Microsoft Corporation\n\tStandard Edition (64-bit) on Linux (Ubuntu 20.04.5 LTS) <X64>"
)

// mssqlState is one connection. tds holds the TDS version echoed in
// LOGINACK, in the byte order LOGINACK uses; it defaults to TDS 7.4 and is
// replaced by the version the client asked for in LOGIN7.
type mssqlState struct {
	s         *Session
	bw        *bufio.Writer
	tds       [4]byte
	cmds      int
	prelogins int
	errs      int
	authed    bool
	rce       bool
}

// mssqlDeobfuscate undoes the LOGIN7 password scrambling (MS-TDS LOGIN7:
// the client swaps the nibbles of each byte, then XORs with 0xA5, so the
// server XORs first and swaps after) and decodes the UTF-16LE result.
func mssqlDeobfuscate(b []byte) string {
	p := make([]byte, len(b))
	for i, c := range b {
		c ^= 0xa5
		p[i] = c<<4 | c>>4
	}
	return mssqlUTF16(p)
}

// mssqlUTF16 decodes UTF-16LE; a trailing odd byte is dropped.
func mssqlUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func mssqlEncode(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

// mssqlReadMessage reassembles one TDS message, at most mssqlMaxMessage bytes
// and mssqlMaxPackets packets, growing only with bytes that arrive.
func mssqlReadMessage(br *bufio.Reader) (byte, []byte, error) {
	var typ byte
	var msg bytes.Buffer
	for i := 0; i < mssqlMaxPackets; i++ {
		var h [8]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			return 0, nil, err
		}
		n := int(binary.BigEndian.Uint16(h[2:])) - 8
		if n < 0 || msg.Len()+n > mssqlMaxMessage {
			return 0, nil, errors.New("mssql: bad packet length")
		}
		typ = h[0]
		if _, err := io.CopyN(&msg, br, int64(n)); err != nil {
			return 0, nil, err
		}
		if h[1]&1 != 0 {
			return typ, msg.Bytes(), nil
		}
	}
	return 0, nil, errors.New("mssql: too many packets")
}

// send writes payload as one TDS message, split into packets of at most
// mssqlChunk payload bytes with EOM set on the last. An empty payload still
// produces one packet. SPID is 0 and the packet id is always 1, which
// clients do not check.
func (st *mssqlState) send(typ byte, payload []byte) {
	for first := true; first || len(payload) > 0; first = false {
		n := min(len(payload), mssqlChunk)
		status := byte(0)
		if n == len(payload) {
			status = 1
		}
		l := n + 8
		st.bw.Write([]byte{typ, status, byte(l >> 8), byte(l), 0, 0, 1, 0})
		st.bw.Write(payload[:n])
		payload = payload[n:]
	}
}

// mssqlBVar encodes a B_VARCHAR: a one byte character count then UTF-16LE.
func mssqlBVar(s string) []byte {
	e := mssqlEncode(s)
	return append([]byte{byte(len(e) / 2)}, e...)
}

// mssqlDone builds a DONE token (0xFD): status, current command 0 and the 8
// byte row count used since TDS 7.2. Status bits used: 0x0002 DONE_ERROR,
// 0x0010 DONE_COUNT, 0x0020 DONE_ATTN.
func mssqlDone(status uint16, count uint64) []byte {
	d := []byte{0xfd, byte(status), byte(status >> 8), 0, 0}
	return binary.LittleEndian.AppendUint64(d, count)
}

// fail is the only writer of an ERROR token, so the error cap holds. The
// token carries number, state, class, message text, server name ("SQL01"),
// an empty procedure name and line number 1, followed by DONE_ERROR.
func (st *mssqlState) fail(num uint32, state, class byte, text string) bool {
	st.errs++
	m := mssqlEncode(text)
	var e []byte
	e = binary.LittleEndian.AppendUint32(e, num)
	e = append(e, state, class)
	e = binary.LittleEndian.AppendUint16(e, uint16(len(m)/2))
	e = append(e, m...)
	e = append(e, mssqlBVar("SQL01")...)
	e = append(e, 0)
	e = binary.LittleEndian.AppendUint32(e, 1)
	out := []byte{0xaa, byte(len(e)), byte(len(e) >> 8)}
	out = append(out, e...)
	out = append(out, mssqlDone(0x0002, 0)...)
	st.send(4, out)
	return st.errs < mssqlMaxErrors
}

func serveMSSQL(ctx context.Context, s *Session) {
	br := bufio.NewReaderSize(s, 16<<10)
	bw := bufio.NewWriterSize(s, 16<<10)
	defer bw.Flush()
	st := &mssqlState{s: s, bw: bw, tds: [4]byte{0x74, 0, 0, 4}}
	for ctx.Err() == nil {
		typ, p, err := mssqlReadMessage(br)
		if err != nil {
			return
		}
		if !st.handle(typ, p) {
			return
		}
		if br.Buffered() == 0 && bw.Flush() != nil {
			return
		}
	}
}

func (st *mssqlState) handle(typ byte, p []byte) bool {
	// Every message counts, before login too: a PRELOGIN flood would
	// otherwise be answered without limit at three times its size.
	if st.cmds++; st.cmds > mssqlMaxCommands {
		return false
	}
	if !st.authed {
		switch typ {
		case 0x12:
			// SQL Server answers PRELOGIN once and drops a client that
			// repeats it; one retry is allowed for clients that resend after
			// a TLS hiccup.
			if st.prelogins++; st.prelogins > 2 {
				return false
			}
			st.prelogin()
			return true
		case 0x10:
			return st.login(p)
		}
		return false
	}
	switch typ {
	case 0x01:
		st.batch(mssqlBatchText(p))
	case 0x03:
		st.rpc(p)
	case 0x06:
		st.send(4, mssqlDone(0x0020, 0))
	default:
		return st.fail(8144, 1, 16, "The incoming tabular data stream (TDS) protocol stream is incorrect.")
	}
	return true
}

// prelogin answers PRELOGIN with an option table (token, offset, length)
// and the option data: VERSION 15.0.4261.0 and ENCRYPTION 2.
func (st *mssqlState) prelogin() {
	// VERSION and ENCRYPTION only; ENCRYPT_NOT_SUP keeps the login in clear.
	p := []byte{0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff}
	p = append(p, 15, 0, 0x10, 0xa5, 0, 0, 2)
	st.send(4, p)
}

// mssqlField returns the UTF-16 string a LOGIN7 offset/length pair names, or
// nil when it points outside the packet.
func mssqlField(p []byte, at int) []byte {
	if len(p) < at+4 {
		return nil
	}
	off := int(binary.LittleEndian.Uint16(p[at:]))
	n := int(binary.LittleEndian.Uint16(p[at+2:]))
	if n > mssqlMaxField || off+2*n > len(p) {
		return nil
	}
	return p[off : off+2*n]
}

// login reads a LOGIN7. The fixed part is 94 bytes; the variable fields are
// (offset, character count) pairs at fixed positions: 40 UserName, 44
// Password, 68 Database. TDSVersion at offset 4 is little endian on the
// wire while LOGINACK sends it most significant byte first, hence the byte
// reversal; anything below 7.0 keeps the default.
func (st *mssqlState) login(p []byte) bool {
	if len(p) < 94 {
		return false
	}
	if v := [4]byte{p[7], p[6], p[5], p[4]}; v[0] >= 0x70 {
		st.tds = v
	}
	user := mssqlUTF16(mssqlField(p, 40))
	pass := mssqlDeobfuscate(mssqlField(p, 44))
	if db := mssqlUTF16(mssqlField(p, 68)); db != "" {
		st.s.AddCommand("database " + db)
	}
	st.s.AddCredential(user, pass)
	if !st.rce {
		st.s.SetAttackType("mssql_bruteforce")
	}
	if st.s.LoginAttempts() < DefaultLoginAfter {
		return st.fail(18456, 1, 14, "Login failed for user '"+user+"'.") && st.s.LoginAttempts() < mssqlMaxAuths
	}
	st.authed = true
	var out []byte
	env := func(kind byte, a, b string) {
		e := append([]byte{kind}, mssqlBVar(a)...)
		e = append(e, mssqlBVar(b)...)
		out = append(out, 0xe3, byte(len(e)), byte(len(e)>>8))
		out = append(out, e...)
	}
	env(1, "master", "master")
	env(4, "4096", "4096")
	// LOGINACK: interface 1 (SQL_TSQL), TDS version, program name and
	// program version 15.0.4261.
	ack := []byte{1}
	ack = append(ack, st.tds[:]...)
	ack = append(ack, mssqlBVar("Microsoft SQL Server")...)
	ack = append(ack, 15, 0, 0x10, 0xa5)
	out = append(out, 0xad, byte(len(ack)), byte(len(ack)>>8))
	out = append(out, ack...)
	out = append(out, mssqlDone(0, 0)...)
	st.send(4, out)
	return true
}

// mssqlBatchText strips the ALL_HEADERS block (its first DWORD is its own
// total length) that TDS 7.2 and later put before the SQL text of a batch.
func mssqlBatchText(p []byte) string {
	if len(p) >= 4 {
		if h := int(binary.LittleEndian.Uint32(p)); h >= 4 && h <= len(p) {
			p = p[h:]
		}
	}
	return mssqlUTF16(p)
}

// result sends a one column NVARCHAR(2000) result set: COLMETADATA (one
// column, user type 0, nullable, type 0xE7 with max length 4000 bytes and a
// Latin1_General_CI_AS style collation), one ROW per value and DONE_COUNT.
// Every value passed here is far shorter than the declared maximum.
func (st *mssqlState) result(col string, rows []string) {
	out := []byte{0x81, 1, 0, 0, 0, 0, 0, 0x01, 0, 0xe7, 0xa0, 0x0f, 9, 4, 0xd0, 0, 0x34}
	out = append(out, mssqlBVar(col)...)
	for _, r := range rows {
		e := mssqlEncode(r)
		out = append(out, 0xd1, byte(len(e)), byte(len(e)>>8))
		out = append(out, e...)
	}
	out = append(out, mssqlDone(0x0010, uint64(len(rows)))...)
	st.send(4, out)
}

// batch records a SQL batch and answers the two statements that matter to
// an attacker: xp_cmdshell (command execution, which gets a fake one row
// output) and SELECT @@VERSION. Anything else completes with no result.
func (st *mssqlState) batch(q string) {
	st.s.AddCommand(mysqlTrunc(q, mssqlRecordLen))
	if strings.Contains(mysqlLower(q), "xp_cmdshell") {
		st.rce = true
		st.s.SetAttackType("mssql_rce")
		st.result("output", []string{"nt service\\mssqlserver"})
		return
	}
	if mysqlNorm(q) == "select @@version" {
		st.result("", []string{mssqlVersionText})
		return
	}
	st.send(4, mssqlDone(0, 0))
}

// rpc records the procedure name and, for sp_executesql, the statement text,
// which is where ODBC and JDBC clients put what they run.
func (st *mssqlState) rpc(p []byte) {
	if len(p) >= 4 {
		if h := int(binary.LittleEndian.Uint32(p)); h >= 4 && h <= len(p) {
			p = p[h:]
		}
	}
	if len(p) < 2 {
		st.send(4, mssqlDone(0, 0))
		return
	}
	// The procedure is named either by ProcIDSwitch 0xFFFF and a well known
	// id (10 is sp_executesql) or by a US_VARCHAR name.
	name := ""
	if id := binary.LittleEndian.Uint16(p); id == 0xffff {
		if len(p) >= 4 {
			name = "proc_id_" + strconv.Itoa(int(binary.LittleEndian.Uint16(p[2:])))
			if binary.LittleEndian.Uint16(p[2:]) == 10 {
				name = "sp_executesql"
			}
			p = p[4:]
		}
	} else if n := int(id); len(p) >= 2+2*n {
		name = mssqlUTF16(p[2 : 2+2*n])
		p = p[2+2*n:]
	}
	st.s.AddCommand("rpc " + mysqlTrunc(name, 128))
	// Skip OptionFlags, then the first parameter's B_VARCHAR name.
	if len(p) >= 2 {
		p = p[2:]
		if len(p) >= 1 {
			p = p[1+min(2*int(p[0]), len(p)-1):]
		}
		// status, type 0xE7, max length, collation, value length, value.
		// A length of 0xFFFF means NVARCHAR(MAX) sent as PLP chunks,
		// which is not decoded.
		if len(p) >= 1+1+2+5+2 && p[1] == 0xe7 {
			if n := int(binary.LittleEndian.Uint16(p[9:])); n != 0xffff && len(p) >= 11+n {
				q := mssqlUTF16(p[11 : 11+n])
				st.batch(q)
				return
			}
		}
	}
	// RETURNSTATUS 0, then completion.
	st.send(4, append([]byte{0x79, 0, 0, 0, 0}, mssqlDone(0, 0)...))
}
