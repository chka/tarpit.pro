package service

// MySQL emulator.
//
// The MySQL client/server protocol (MySQL Internals documentation, "Client/
// Server Protocol") frames everything as packets: a 3 byte little endian
// payload length, a 1 byte sequence id, then the payload. The sequence id
// restarts at 0 for every command and each reply packet takes the next
// number; clients reject a reply whose sequence is out of step.
//
// A connection runs in two phases:
//
//  1. Connection phase. The server speaks first with a HandshakeV10 packet:
//     protocol 10, server version string, connection id, a 20 byte random
//     scramble split across two fields, capability flags, character set and
//     the default authentication plugin name. The client answers with a
//     HandshakeResponse41: its capability flags, user name, an
//     authentication response computed from the password and the scramble,
//     and optionally a database name. The server replies OK or ERR.
//  2. Command phase. Each packet starts with a command byte; the ones
//     implemented are COM_QUIT, COM_INIT_DB, COM_QUERY, COM_FIELD_LIST and
//     COM_PING. A query returns OK, ERR or a text result set (column count,
//     column definitions, EOF, rows, EOF).
//
// The emulator plays MySQL Community Server 8.0 announcing
// mysql_native_password. Brute forcers are matched on the real error (1045,
// SQLSTATE 28000, "Access denied for user 'u'@'host' (using password:
// YES)"), which is why the client's own address is substituted into it. The
// user name and the authentication response are recorded for every
// attempt; with mysql_native_password the response is a SHA-1 based proof,
// not the password, so the recorded value is the proof in hex. After
// DefaultLoginAfter attempts from one source (see logins.go) the login is
// accepted, so the bot shows what it does with access.
//
// After login every query is recorded. The probes bots run first
// (@@version_comment, VERSION(), DATABASE(), SHOW DATABASES, SHOW TABLES)
// return single column results naming databases and tables that look
// valuable; everything else returns OK with no rows. Two command execution
// paths are recognised and captured, never performed: SELECT ... INTO
// OUTFILE/DUMPFILE (writing a web shell or cron file; the literal content
// and target path are kept as a file) and user defined function loading
// (CREATE FUNCTION ... SONAME, sys_exec, sys_eval). No data exists, no file
// is written and no library is loaded.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

func init() {
	Register("mysql", []int{3306}, serveMySQL)
}

// mysqlMaxPacket is far below the protocol's 16 MiB packet limit; no client
// needs more than a few KiB to log in or run a probe query. The capability
// bits are the CLIENT_* flags the login parser needs to read a
// HandshakeResponse41.
const (
	mysqlVersion     = "8.0.35"
	mysqlMaxPacket   = 1 << 20
	mysqlMaxCommands = 1000
	mysqlMaxErrors   = 20
	mysqlRecordLen   = 4096
	mysqlMaxAuths    = 20

	mysqlCapConnectWithDB = 0x00000008
	mysqlCapSecureConn    = 0x00008000
	mysqlCapPluginAuth    = 0x00080000
	mysqlCapLenencData    = 0x00200000
)

// mysqlNull marks a row value that goes out as SQL NULL.
const mysqlNull = "\x00null"

// mysqlDatabases is what SHOW DATABASES lists: the two system schemas every
// server has plus names that suggest data worth stealing.
var mysqlDatabases = []string{"information_schema", "mysql", "customers", "billing"}

type mysqlState struct {
	s      *Session
	bw     *bufio.Writer
	remote string
	db     string
	cmds   int
	errs   int
	rce    bool
	authed bool
}

// mysqlReadPacket reads one packet of at most mysqlMaxPacket bytes. The
// buffer grows only with bytes that arrive, never to the declared length.
func mysqlReadPacket(br *bufio.Reader) (seq byte, payload []byte, err error) {
	var h [4]byte
	if _, err = io.ReadFull(br, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if n > mysqlMaxPacket {
		return 0, nil, errors.New("mysql: packet too large")
	}
	var b bytes.Buffer
	if _, err = io.CopyN(&b, br, int64(n)); err != nil {
		return 0, nil, err
	}
	return h[3], b.Bytes(), nil
}

// packet writes one packet with the given sequence id. Payloads here are
// always below 16 MiB, so the multi packet continuation case never arises.
func (st *mysqlState) packet(seq byte, payload []byte) {
	n := len(payload)
	st.bw.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), seq})
	st.bw.Write(payload)
}

// mysqlLenenc writes a length encoded string with the one byte length form,
// valid for strings under 251 bytes. Every string passed here is a column
// name, database name, version or short row value, all well under that.
func mysqlLenenc(s string) []byte {
	b := []byte{byte(len(s))}
	return append(b, s...)
}

// ok sends an OK packet: header 0x00, affected rows 0, last insert id 0,
// status SERVER_STATUS_AUTOCOMMIT, warnings 0.
func (st *mysqlState) ok(seq byte) {
	st.packet(seq, []byte{0, 0, 0, 2, 0, 0, 0})
}

// fail is the only way an ERR packet is written, so the error cap holds.
// The packet is 0xff, the error code, '#' and the five character SQLSTATE,
// then the message, which is the 4.1 protocol layout every client expects.
func (st *mysqlState) fail(seq byte, code uint16, state, msg string) bool {
	st.errs++
	p := []byte{0xff, byte(code), byte(code >> 8), '#'}
	p = append(p, state...)
	p = append(p, msg...)
	st.packet(seq, p)
	return st.errs < mysqlMaxErrors
}

// resultSet sends a one column text result set using the pre-8.0 EOF
// framing, which every client accepts because the server never advertises
// CLIENT_DEPRECATE_EOF. The column definition declares a utf8 (collation
// 33) VAR_STRING of length 65535 in the "def" catalog with no table, which
// is how the server describes an expression column such as VERSION().
func (st *mysqlState) resultSet(seq byte, col string, rows []string) {
	st.packet(seq, []byte{1})
	seq++
	def := []byte{}
	for _, f := range []string{"def", "", "", "", col, col} {
		def = append(def, mysqlLenenc(f)...)
	}
	def = append(def, 0x0c, 0x21, 0, 0xff, 0xff, 0, 0, 0xfd, 0, 0, 0, 0, 0)
	st.packet(seq, def)
	seq++
	st.packet(seq, []byte{0xfe, 0, 0, 2, 0})
	seq++
	for _, r := range rows {
		if r == mysqlNull {
			st.packet(seq, []byte{0xfb})
		} else {
			st.packet(seq, mysqlLenenc(r))
		}
		seq++
	}
	st.packet(seq, []byte{0xfe, 0, 0, 2, 0})
}

func serveMySQL(ctx context.Context, s *Session) {
	br := bufio.NewReaderSize(s, 16<<10)
	bw := bufio.NewWriterSize(s, 16<<10)
	defer bw.Flush()
	host := "localhost"
	if a, ok := s.RemoteAddr().(*net.TCPAddr); ok {
		host = a.IP.String()
	}
	st := &mysqlState{s: s, bw: bw, remote: host}

	// The scramble is printable ASCII and NUL free, as the real server's
	// is; some clients treat the second half as a C string.
	var salt [20]byte
	rand.Read(salt[:])
	for i := range salt {
		salt[i] = salt[i]%94 + 33
	}
	// HandshakeV10: protocol 10, version, connection id 42, scramble part
	// 1, filler, capability flags low 0xf7ff, charset 33 (utf8), status
	// AUTOCOMMIT, capability flags high 0x003f (includes PLUGIN_AUTH and
	// PLUGIN_AUTH_LENENC_CLIENT_DATA), scramble length 21, 10 reserved
	// bytes, scramble part 2 with its NUL, plugin name.
	g := []byte{10}
	g = append(g, mysqlVersion+"\x00"...)
	g = append(g, 0x2a, 0, 0, 0)
	g = append(g, salt[:8]...)
	g = append(g, 0)
	g = append(g, 0xff, 0xf7, 0x21, 2, 0, 0x3f, 0, 21)
	g = append(g, make([]byte, 10)...)
	g = append(g, salt[8:]...)
	g = append(g, 0)
	g = append(g, "mysql_native_password\x00"...)
	st.packet(0, g)
	if bw.Flush() != nil {
		return
	}

	for ctx.Err() == nil {
		seq, p, err := mysqlReadPacket(br)
		if err != nil {
			return
		}
		if !st.authed {
			if !st.login(seq, p) {
				return
			}
		} else {
			if st.cmds++; st.cmds > mysqlMaxCommands || !st.command(seq, p) {
				return
			}
		}
		if br.Buffered() == 0 && bw.Flush() != nil {
			return
		}
	}
}

// mysqlCStr takes a NUL terminated string from b, tolerating a missing
// terminator, and returns it with the rest.
func mysqlCStr(b []byte) (string, []byte) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return string(b), nil
	}
	return string(b[:i]), b[i+1:]
}

func mysqlTrunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// login parses a HandshakeResponse41 and reports whether the session goes on.
// The fixed part is 32 bytes (capabilities, max packet size, charset, 23
// reserved bytes). How the auth response is framed depends on the client's
// capability bits: length encoded, one byte length or NUL terminated for
// very old clients. A length encoded prefix of 0xfb or more would mean a
// multi byte length, which no honest client sends for a 20 byte proof, so it
// is treated as malformed. The pre-4.1 HandshakeResponse320 is not
// supported.
func (st *mysqlState) login(seq byte, p []byte) bool {
	if len(p) < 33 {
		return false
	}
	caps := binary.LittleEndian.Uint32(p)
	user, rest := mysqlCStr(p[32:])
	var auth []byte
	switch {
	case caps&mysqlCapLenencData != 0 && len(rest) > 0:
		n := int(rest[0])
		if n >= 0xfb || len(rest) < 1+n {
			return false
		}
		auth, rest = rest[1:1+n], rest[1+n:]
	case caps&mysqlCapSecureConn != 0 && len(rest) > 0:
		n := int(rest[0])
		if len(rest) < 1+n {
			return false
		}
		auth, rest = rest[1:1+n], rest[1+n:]
	default:
		var a string
		a, rest = mysqlCStr(rest)
		auth = []byte(a)
	}
	db := ""
	if caps&mysqlCapConnectWithDB != 0 {
		db, _ = mysqlCStr(rest)
	}
	user = mysqlTrunc(user, 128)
	st.s.AddCredential(user, hex.EncodeToString(auth[:min(len(auth), 64)]))
	if db != "" {
		st.s.AddCommand("database " + mysqlTrunc(db, 128))
	}
	if !st.rce {
		st.s.SetAttackType("mysql_bruteforce")
	}
	if st.s.LoginAttempts() >= DefaultLoginAfter {
		st.authed = true
		st.db = mysqlTrunc(db, 128)
		st.ok(seq + 1)
		return true
	}
	using := "YES"
	if len(auth) == 0 {
		using = "NO"
	}
	return st.fail(seq+1, 1045, "28000", fmt.Sprintf("Access denied for user '%s'@'%s' (using password: %s)", user, st.remote, using)) &&
		st.s.LoginAttempts() < mysqlMaxAuths
}

// mysqlNorm lower cases a query, collapses whitespace and drops a trailing
// semicolon so the probe statements match exactly however the client typed
// them. Only the first 512 bytes matter for that.
func mysqlNorm(q string) string {
	q = strings.ToLower(mysqlTrunc(q, 512))
	q = strings.Join(strings.Fields(q), " ")
	return strings.TrimSpace(strings.TrimSuffix(q, ";"))
}

// mysqlQuoted returns the first quoted literal in q and what follows it.
// Backslash escapes and doubled quotes are unescaped, the two escape forms
// MySQL accepts. PostgreSQL also uses this to pull the program out of COPY,
// where the difference in escaping rules does not matter for recording.
func mysqlQuoted(q string) (string, string, bool) {
	i := strings.IndexAny(q, "'\"")
	if i < 0 {
		return "", "", false
	}
	quote := q[i]
	var b strings.Builder
	for j := i + 1; j < len(q); j++ {
		switch {
		case q[j] == '\\' && j+1 < len(q):
			j++
			b.WriteByte(q[j])
		case q[j] == quote && j+1 < len(q) && q[j+1] == quote:
			b.WriteByte(quote)
			j++
		case q[j] == quote:
			return b.String(), q[j+1:], true
		default:
			b.WriteByte(q[j])
		}
	}
	return "", "", false
}

// command dispatches one command phase packet. Command bytes: 0x01
// COM_QUIT, 0x02 COM_INIT_DB, 0x03 COM_QUERY, 0x04 COM_FIELD_LIST (answered
// with an empty column list, an EOF), 0x0e COM_PING. The prepared statement
// commands are refused as unknown, as a server built without them would.
func (st *mysqlState) command(seq byte, p []byte) bool {
	if len(p) == 0 {
		return false
	}
	next := seq + 1
	switch p[0] {
	case 0x01:
		return false
	case 0x0e:
		st.ok(next)
	case 0x02:
		st.use(next, string(p[1:min(len(p), 129)]))
	case 0x04:
		st.packet(next, []byte{0xfe, 0, 0, 2, 0})
	case 0x03:
		return st.query(next, string(p[1:]))
	default:
		return st.fail(next, 1047, "08S01", "Unknown command")
	}
	return true
}

// use switches to one of mysqlDatabases or fails with error 1049, so a
// client probing for a specific schema gets the real answer.
func (st *mysqlState) use(seq byte, db string) bool {
	for _, d := range mysqlDatabases {
		if strings.EqualFold(d, db) {
			st.db = d
			st.ok(seq)
			return true
		}
	}
	return st.fail(seq, 1049, "42000", "Unknown database '"+mysqlTrunc(db, 64)+"'")
}

// query records and answers one COM_QUERY.
func (st *mysqlState) query(seq byte, q string) bool {
	st.s.AddCommand(mysqlTrunc(q, mysqlRecordLen))
	n := mysqlNorm(q)
	lq := mysqlLower(q)

	// The statement is only recorded, never executed; the file content is
	// what the attacker meant to write to disk.
	if i := strings.Index(lq, "into outfile"); i >= 0 || strings.Contains(lq, "into dumpfile") {
		if i < 0 {
			i = strings.Index(lq, "into dumpfile")
		}
		name := "outfile"
		if f, _, ok := mysqlQuoted(q[i:]); ok && f != "" {
			name = mysqlTrunc(f, 200)
		}
		data := q[:i]
		if lit, _, ok := mysqlQuoted(data); ok {
			data = lit
		}
		st.s.AddFile(name, []byte(data))
		st.rce = true
		st.s.SetAttackType("mysql_rce")
		st.ok(seq)
		return true
	}
	if (strings.Contains(lq, "create") && strings.Contains(lq, "function") && strings.Contains(lq, "soname")) ||
		strings.Contains(lq, "sys_exec(") || strings.Contains(lq, "sys_eval(") {
		st.rce = true
		st.s.SetAttackType("mysql_rce")
		st.ok(seq)
		return true
	}

	switch {
	case n == "select @@version_comment limit 1" || n == "select @@version_comment":
		st.resultSet(seq, "@@version_comment", []string{"MySQL Community Server - GPL"})
	case n == "select version()" || n == "select @@version":
		col := "VERSION()"
		if n == "select @@version" {
			col = "@@version"
		}
		st.resultSet(seq, col, []string{mysqlVersion})
	case n == "select database()":
		v := st.db
		if v == "" {
			v = mysqlNull
		}
		st.resultSet(seq, "DATABASE()", []string{v})
	case n == "show databases" || n == "show schemas":
		st.resultSet(seq, "Database", mysqlDatabases)
	case n == "show tables":
		if st.db == "" {
			return st.fail(seq, 1046, "3D000", "No database selected")
		}
		st.resultSet(seq, "Tables_in_"+st.db, []string{"accounts", "orders", "payments", "users"})
	case strings.HasPrefix(n, "use "):
		return st.use(seq, strings.Trim(n[4:], "`; "))
	default:
		st.ok(seq)
	}
	return true
}

// mysqlLower folds ASCII only, so indexes into the result stay valid for the
// original string.
func mysqlLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
