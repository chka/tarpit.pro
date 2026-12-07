package service

// PostgreSQL emulator.
//
// PostgreSQL clients speak the frontend/backend protocol version 3.0
// (PostgreSQL documentation, "Frontend/Backend Protocol" chapter). The
// client opens with an untyped startup packet (int32 length, int32 protocol
// code, then NUL terminated name/value pairs such as user and database). Two
// special codes may precede it: SSLRequest (80877103) and GSSENCRequest
// (80877104), each answered with a single byte, 'N' meaning "not
// supported". After startup every message is a type byte, an int32 length
// that includes itself and a body.
//
// The emulator plays PostgreSQL 15 on Debian, refuses TLS so that the
// password crosses the wire in a form it can record, and asks for it with
// AuthenticationCleartextPassword (R, code 3) instead of the SCRAM-SHA-256
// exchange a stock server would use. Every client library supports the
// cleartext method, and with it the PasswordMessage carries the actual
// password rather than a salted proof. After DefaultLoginAfter attempts
// from the same source (counted across connections, see logins.go) the
// login succeeds with the ParameterStatus set, BackendKeyData and
// ReadyForQuery a real server sends, so the bot proceeds to its payload.
//
// Post login, simple queries (Q) are recorded and answered with an empty
// result and a plausible command tag; version(), current_user and
// current_database() return a one row text result, because those are the
// checks bots make before choosing a payload. The extended query protocol
// (Parse, Bind, Describe, Execute, Sync) is acknowledged message by message
// with empty results. The attack this exists to catch is "COPY ... FROM
// PROGRAM '<shell command>'" (the superuser command execution path,
// CVE-2019-9193 in scanner tooling): the quoted program is extracted and
// recorded, and the session is marked as RCE. Nothing is executed and no
// table exists; every SELECT returns zero rows.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

func init() {
	Register("postgres", []int{5432}, servePostgres)
}

// pgMaxStartup matches the 10000 byte startup packet limit of the real
// server. pgMaxPreludes bounds how many SSL and GSS requests may precede the
// real startup packet; a client needs at most two.
const (
	pgVersion     = "PostgreSQL 15.5 (Debian 15.5-1.pgdg120+1) on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit"
	pgMaxStartup  = 10000
	pgMaxMessage  = 1 << 20
	pgMaxCommands = 1000
	pgMaxErrors   = 20
	pgMaxAuths    = 20
	pgMaxPreludes = 4
	pgRecordLen   = 4096
)

type pgState struct {
	s    *Session
	bw   *bufio.Writer
	user string
	db   string
	cmds int
	errs int
	rce  bool
}

// pgReadBody reads a message body of declared length n. The buffer grows
// with the bytes that actually arrive, so a declared length near max that
// never materialises costs nothing.
func pgReadBody(br *bufio.Reader, n int, max int) ([]byte, error) {
	if n < 0 || n > max {
		return nil, errors.New("postgres: bad length")
	}
	var b bytes.Buffer
	if _, err := io.CopyN(&b, br, int64(n)); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func pgReadStartup(br *bufio.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, err
	}
	return pgReadBody(br, int(binary.BigEndian.Uint32(h[:]))-4, pgMaxStartup)
}

func pgReadMessage(br *bufio.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return 0, nil, err
	}
	b, err := pgReadBody(br, int(binary.BigEndian.Uint32(h[1:]))-4, pgMaxMessage)
	return h[0], b, err
}

// msg writes one backend message: type byte, int32 length including itself
// but not the type, body.
func (st *pgState) msg(t byte, body []byte) {
	var h [5]byte
	h[0] = t
	binary.BigEndian.PutUint32(h[1:], uint32(len(body)+4))
	st.bw.Write(h[:])
	st.bw.Write(body)
}

// fail is the only writer of ErrorResponse, so the error cap holds. The
// fields are the ones libpq shows: S (localised severity), V (severity, not
// localised, since 9.6), C (SQLSTATE) and M (message). It returns false once
// pgMaxErrors is reached.
func (st *pgState) fail(severity, code, text string) bool {
	st.errs++
	var b []byte
	for _, f := range [][2]string{{"S", severity}, {"V", severity}, {"C", code}, {"M", text}} {
		b = append(b, f[0]...)
		b = append(b, f[1]...)
		b = append(b, 0)
	}
	b = append(b, 0)
	st.msg('E', b)
	return st.errs < pgMaxErrors
}

// ready sends ReadyForQuery with transaction status 'I' (idle).
func (st *pgState) ready() { st.msg('Z', []byte{'I'}) }

// pgCStr splits a NUL terminated string off b. A missing terminator takes
// the rest of b rather than failing, which is as lenient as needed for
// recording.
func pgCStr(b []byte) (string, []byte) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return string(b), nil
	}
	return string(b[:i]), b[i+1:]
}

func servePostgres(ctx context.Context, s *Session) {
	br := bufio.NewReaderSize(s, 16<<10)
	bw := bufio.NewWriterSize(s, 16<<10)
	defer bw.Flush()
	st := &pgState{s: s, bw: bw}

	if !st.startup(br) {
		return
	}
	for ctx.Err() == nil {
		t, body, err := pgReadMessage(br)
		if err != nil {
			return
		}
		if st.cmds++; st.cmds > pgMaxCommands || !st.message(t, body) {
			return
		}
		if br.Buffered() == 0 && bw.Flush() != nil {
			return
		}
	}
}

// startup runs the pre-auth phase and reports whether a login succeeded.
func (st *pgState) startup(br *bufio.Reader) bool {
	for range pgMaxPreludes {
		b, err := pgReadStartup(br)
		if err != nil || len(b) < 4 {
			st.bw.Flush()
			st.s.Close()
			return false
		}
		// The protocol code is major<<16 | minor; anything but 3.x (or an
		// SSL/GSS request) is answered as the server answers protocol 2.
		// A CancelRequest (80877102) falls through to that error too.
		switch code := binary.BigEndian.Uint32(b); {
		case code == 80877103 || code == 80877104:
			st.bw.WriteByte('N')
			st.bw.Flush()
			continue
		case code>>16 != 3:
			st.fail("FATAL", "0A000", "unsupported frontend protocol")
			st.bw.Flush()
			st.s.Close()
			return false
		}
		params := b[4:]
		st.user, st.db = "", ""
		for len(params) > 1 {
			var k, v string
			k, params = pgCStr(params)
			v, params = pgCStr(params)
			switch k {
			case "user":
				st.user = pgTrunc(v, 128)
			case "database":
				st.db = pgTrunc(v, 128)
			}
		}
		if st.user == "" {
			st.fail("FATAL", "28000", "no PostgreSQL user name specified in startup packet")
			st.bw.Flush()
			st.s.Close()
			return false
		}
		// The server defaults the database to the user name.
		if st.db == "" {
			st.db = st.user
		}
		st.s.AddCommand("startup user=" + st.user + " database=" + st.db)
		st.msg('R', []byte{0, 0, 0, 3})
		if st.bw.Flush() != nil {
			return false
		}
		return st.password(br)
	}
	st.s.Close()
	return false
}

// password reads PasswordMessages until one is accepted; false means the
// session is over. Every password is recorded. Until the source has made
// DefaultLoginAfter attempts each is refused with SQLSTATE 28P01 and the
// exact message text a real server sends, which is what brute forcers match
// to decide the guess was wrong.
func (st *pgState) password(br *bufio.Reader) bool {
	for {
		t, body, err := pgReadMessage(br)
		if err != nil || t != 'p' {
			st.s.Close()
			return false
		}
		pass, _ := pgCStr(body)
		st.s.AddCredential(st.user, pgTrunc(pass, 256))
		if !st.rce {
			st.s.SetAttackType("postgres_bruteforce")
		}
		if st.s.LoginAttempts() >= DefaultLoginAfter {
			break
		}
		if !st.fail("FATAL", "28P01", `password authentication failed for user "`+st.user+`"`) || st.s.LoginAttempts() >= pgMaxAuths {
			st.bw.Flush()
			st.s.Close()
			return false
		}
		st.bw.Flush()
		// A client that kept the connection open starts over.
		b, err := pgReadStartup(br)
		if err != nil || len(b) < 4 {
			st.s.Close()
			return false
		}
		st.msg('R', []byte{0, 0, 0, 3})
		st.bw.Flush()
	}
	st.msg('R', []byte{0, 0, 0, 0})
	for _, kv := range [][2]string{
		{"application_name", ""}, {"client_encoding", "UTF8"}, {"DateStyle", "ISO, MDY"},
		{"integer_datetimes", "on"}, {"IntervalStyle", "postgres"}, {"is_superuser", "on"},
		{"server_encoding", "UTF8"}, {"server_version", "15.5 (Debian 15.5-1.pgdg120+1)"},
		{"session_authorization", st.user}, {"standard_conforming_strings", "on"}, {"TimeZone", "Etc/UTC"},
	} {
		st.msg('S', []byte(kv[0]+"\x00"+kv[1]+"\x00"))
	}
	// BackendKeyData: process id and cancel secret. Fixed values are fine;
	// the cancel path is never honoured.
	st.msg('K', []byte{0, 0, 0x0b, 0x4d, 0x3a, 0x91, 0x6e, 0x02})
	st.ready()
	return st.bw.Flush() == nil
}

func pgTrunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// message answers one post login frontend message. Extended query messages
// get the matching completion (ParseComplete '1', BindComplete '2', NoData
// 'n' for Describe, CommandComplete for Execute, CloseComplete '3',
// ReadyForQuery for Sync); Flush ('H') needs no reply. Unknown types end the
// session with a protocol violation, as the real server does.
func (st *pgState) message(t byte, body []byte) bool {
	switch t {
	case 'X':
		return false
	case 'Q':
		q, _ := pgCStr(body)
		return st.query(q)
	case 'P':
		_, rest := pgCStr(body)
		q, _ := pgCStr(rest)
		st.record(q)
		st.msg('1', nil)
	case 'B':
		st.msg('2', nil)
	case 'D':
		st.msg('n', nil)
	case 'E':
		st.msg('C', []byte("SELECT 0\x00"))
	case 'C':
		st.msg('3', nil)
	case 'S':
		st.ready()
	case 'H':
	default:
		st.fail("ERROR", "08P01", "invalid frontend message type")
		return false
	}
	return true
}

// record logs a query and pulls out the shell command of a COPY ... FROM
// PROGRAM or TO PROGRAM statement, which is the command execution path. The
// quoted string after "program" is the command line the attacker meant to
// run. The SQL helpers are shared with the MySQL emulator.
func (st *pgState) record(q string) {
	st.s.AddCommand(pgTrunc(q, pgRecordLen))
	lq := mysqlLower(q)
	i := strings.Index(lq, "program")
	if i < 0 || !strings.Contains(lq, "copy") {
		return
	}
	if cmd, _, ok := mysqlQuoted(q[i:]); ok {
		st.s.AddCommand("program " + pgTrunc(cmd, pgRecordLen))
		st.rce = true
		st.s.SetAttackType("postgres_rce")
	}
}

func (st *pgState) query(q string) bool {
	if strings.TrimSpace(q) == "" {
		st.msg('I', nil)
		st.ready()
		return true
	}
	st.record(q)
	n := mysqlNorm(q)
	var col, val string
	switch n {
	case "select version()":
		col, val = "version", pgVersion
	case "select current_user":
		col, val = "current_user", st.user
	case "select current_database()":
		col, val = "current_database", st.db
	}
	if col != "" {
		// RowDescription for one text column: field count 1, name, table
		// OID 0, attribute number 0, type OID 25 (text), typlen -1,
		// typmod -1, format 0 (text). Then one DataRow and its tag.
		var t []byte
		t = append(t, 0, 1)
		t = append(t, col...)
		t = append(t, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)
		st.msg('T', t)
		d := []byte{0, 1, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(d[2:], uint32(len(val)))
		st.msg('D', append(d, val...))
		st.msg('C', []byte("SELECT 1\x00"))
	} else {
		st.msg('C', []byte(pgTag(n)+"\x00"))
	}
	st.ready()
	return true
}

// pgTag returns the CommandComplete tag for a statement the emulator does not
// model, shaped as the server would print it for zero affected rows ("INSERT
// 0 0" carries the legacy OID field). Unknown statements are tagged as an
// empty SELECT rather than an error so the client keeps going.
func pgTag(n string) string {
	f := strings.Fields(mysqlTrunc(n, 64))
	if len(f) == 0 {
		return "SELECT 0"
	}
	w := strings.ToUpper(f[0])
	switch w {
	case "SELECT", "UPDATE", "DELETE", "COPY":
		return w + " 0"
	case "INSERT":
		return "INSERT 0 0"
	case "CREATE", "DROP", "ALTER":
		if len(f) > 1 {
			return w + " " + strings.ToUpper(pgTrunc(f[1], 16))
		}
	case "SET", "BEGIN", "COMMIT", "ROLLBACK", "SHOW", "DO", "TRUNCATE", "GRANT", "REVOKE", "VACUUM", "ANALYZE":
		return w
	}
	return "SELECT 0"
}
