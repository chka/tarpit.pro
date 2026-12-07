package service

// SMTP emulator.
//
// SMTP is specified in RFC 5321: a line-based dialogue of HELO or EHLO, MAIL
// FROM, one or more RCPT TO and DATA, whose message ends with a line holding
// a single dot (lines that begin with a dot are sent with it doubled, "dot
// stuffing"). Extensions are advertised in the EHLO reply: STARTTLS (RFC
// 3207) upgrades the connection in place and AUTH (RFC 4954) authenticates
// with a SASL mechanism, here PLAIN (RFC 4616) or LOGIN. Enhanced status
// codes (RFC 3463) add the "x.y.z" detail after the reply code. Port 25 is
// server-to-server relay, 587 is submission (RFC 6409) and 465 is submission
// over implicit TLS (RFC 8314).
//
// Who connects: open relay testers, which send a probe message to an
// external address and wait to see whether it arrives; spammers who found a
// relay; and credential stuffers who guess AUTH logins, because a mailbox
// that authenticates can send through its own provider's reputation.
//
// Why it answers the way it does: the banner, EHLO capabilities and reply
// texts are those of Postfix on Ubuntu, the most common MTA scanners see.
// Every recipient is accepted, local or external, and every message is
// answered "queued as" with a Postfix-style queue ID. That is the answer a
// relay tester is waiting for, and the only way to receive the spam run that
// follows. AUTH fails until the source has made DefaultLoginAfter attempts,
// then succeeds.
//
// What it captures: every command line (AUTH is recorded by mechanism only,
// the secret goes to the credentials list); every AUTH username and password,
// decoded from base64; and every message body, kept as a .eml file. After
// STARTTLS or on port 465, the decrypted session is also kept, so the
// encrypted part of the dialogue is as visible as the plain part.
//
// Where it stops: nothing is ever delivered or relayed. Queued messages are
// stored as evidence and discarded; ETRN and HELP are refused, VRFY confirms
// nothing (252, as Postfix does by default).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
)

func init() {
	Register("smtp", []int{25, 587}, func(ctx context.Context, s *Session) { serveSMTP(ctx, s, false) })
	Register("smtps", []int{465}, func(ctx context.Context, s *Session) { serveSMTP(ctx, s, true) })
}

const (
	// smtpMaxErrors ends a session of junk lines like Postfix's hard error
	// limit, so replies cannot amplify a flood of short invalid commands.
	smtpMaxErrors = 20
	// smtpMaxTotal bounds non-error commands (NOOP, RSET, VRFY) the same way.
	smtpMaxTotal = 1000
	// smtpMaxSize is Postfix's default message_size_limit, advertised in
	// the EHLO SIZE keyword and enforced on DATA.
	smtpMaxSize = 10240000
	// smtpMaxLine is well above the 1000 octets RFC 5321 allows a command
	// line, so real clients are never cut, while bounding one read.
	smtpMaxLine = 4096
	// smtpMaxRcpts is RFC 5321's minimum recipient buffer, 100, and the
	// limit after which a server may answer 452.
	smtpMaxRcpts    = 100
	smtpMaxAuths    = 100
	smtpMaxMessages = 40
	// smtpMaxCommands bounds the commands recorded; commands past it are
	// still served.
	smtpMaxCommands = 500
	smtpCmdLen      = 512
	// smtpDataSlack leaves room under the session's inbound cap for the 552
	// to be written before the session itself cuts the connection.
	smtpDataSlack = 64 << 10
)

// smtpHost is the name the banner claims, fully qualified as Postfix's
// myhostname is.
func smtpHost() string {
	h := Hostname()
	if !strings.Contains(h, ".") {
		h += ".localdomain"
	}
	return h
}

// smtpState tracks one dialogue. external records that a RCPT named a domain
// other than ours, which is what makes the session a relay attempt; spam
// records that a message was accepted.
type smtpState struct {
	s        *Session
	host     string
	domain   string
	tlsOn    bool
	canTLS   bool
	from     bool
	rcpts    int
	external bool
	msgs     int
	auths    int
	cmds     int
	spam     bool
	errs     int
	total    int
	rcptSeen bool
}

// serveSMTP runs one SMTP dialogue. With implicitTLS (port 465) the TLS
// handshake comes first; otherwise STARTTLS is offered until it is used.
// Replies are buffered and flushed only when the client has nothing more
// queued, which is how PIPELINING (RFC 2920) looks from a real server.
func serveSMTP(ctx context.Context, s *Session, implicitTLS bool) {
	host := smtpHost()
	st := &smtpState{s: s, host: host, domain: strings.TrimPrefix(host, "mail."), canTLS: !implicitTLS}
	var conn io.ReadWriteCloser = s
	var plain *cappedBuffer
	var conf *tls.Config

	startTLS := func() bool {
		if conf == nil {
			c, err := selfSignedTLS()
			if err != nil {
				return false
			}
			// SMTP has no ALPN identifier, so the shared HTTPS
			// configuration's protocol list is dropped.
			conf = c.Clone()
			conf.NextProtos = nil
		}
		tc := tls.Server(s, conf)
		if err := tc.Handshake(); err != nil {
			return false
		}
		conn = tc
		plain = &cappedBuffer{max: int(s.lim.MaxBytes)}
		st.tlsOn, st.canTLS = true, false
		return true
	}
	defer func() {
		if plain != nil && plain.Len() > 0 {
			s.AddFile("decrypted-smtp.txt", plain.Bytes())
		}
		st.classify()
	}()

	if implicitTLS && !startTLS() {
		return
	}

	newIO := func() (*bufio.Reader, *bufio.Writer) {
		var r io.Reader = conn
		if plain != nil {
			r = io.TeeReader(conn, plain)
		}
		return bufio.NewReaderSize(r, 16<<10), bufio.NewWriterSize(conn, 16<<10)
	}
	br, bw := newIO()
	// bw is replaced by STARTTLS, so the closure picks up the current one.
	defer func() { bw.Flush() }()

	reply := func(format string, a ...any) {
		if format[0] == '4' || format[0] == '5' {
			st.errs++
		}
		fmt.Fprintf(bw, format+"\r\n", a...)
	}
	reply("220 %s ESMTP Postfix (Ubuntu)", host)
	if bw.Flush() != nil {
		return
	}

	for ctx.Err() == nil {
		line, long, err := readSMTPLine(br)
		if err != nil {
			return
		}
		if long {
			reply("500 5.5.2 Error: line too long")
			bw.Flush()
			continue
		}
		if st.total++; st.total > smtpMaxTotal {
			fmt.Fprint(bw, "421 4.7.0 Error: too many commands\r\n")
			return
		}
		verb, arg, _ := strings.Cut(strings.TrimSpace(line), " ")
		arg = strings.TrimSpace(arg)
		if line != "" && st.cmds < smtpMaxCommands {
			st.cmds++
			c := strings.TrimSpace(line)
			if strings.EqualFold(verb, "AUTH") {
				c = "AUTH " + strings.ToUpper(strings.SplitN(arg, " ", 2)[0])
			}
			s.AddCommand(c[:min(len(c), smtpCmdLen)])
		}
		switch strings.ToUpper(verb) {
		case "EHLO":
			reply("250-%s", host)
			reply("250-PIPELINING")
			reply("250-SIZE %d", smtpMaxSize)
			reply("250-VRFY")
			reply("250-ETRN")
			if st.canTLS {
				reply("250-STARTTLS")
			}
			reply("250-AUTH PLAIN LOGIN")
			reply("250-ENHANCEDSTATUSCODES")
			reply("250-8BITMIME")
			reply("250 DSN")
		case "HELO":
			reply("250 %s", host)
		case "MAIL":
			if !strings.HasPrefix(strings.ToUpper(arg), "FROM:") {
				reply("501 5.5.4 Syntax: MAIL FROM:<address>")
				break
			}
			st.from, st.rcpts, st.rcptSeen = true, 0, false
			reply("250 2.1.0 Ok")
		case "RCPT":
			if !strings.HasPrefix(strings.ToUpper(arg), "TO:") {
				reply("501 5.5.4 Syntax: RCPT TO:<address>")
				break
			}
			if st.rcpts >= smtpMaxRcpts {
				reply("452 4.5.3 Error: too many recipients")
				break
			}
			st.rcpts++
			st.rcptSeen = true
			if !st.local(arg[3:]) {
				st.external = true
			}
			reply("250 2.1.5 Ok")
		case "DATA":
			if !st.rcptSeen {
				if st.from {
					reply("554 5.5.1 Error: no valid recipients")
				} else {
					reply("503 5.5.1 Error: need RCPT command")
				}
				break
			}
			if st.msgs >= smtpMaxMessages {
				reply("452 4.3.1 Insufficient system storage")
				break
			}
			reply("354 End data with <CR><LF>.<CR><LF>")
			if bw.Flush() != nil {
				return
			}
			msg, status, err := st.readData(br)
			st.msgs++
			s.AddFile(fmt.Sprintf("message-%d.eml", st.msgs), msg)
			st.spam = true
			st.from, st.rcptSeen, st.rcpts = false, false, 0
			if err != nil {
				return
			}
			if status == 552 {
				reply("552 5.3.4 Error: message file too big")
			} else {
				reply("250 2.0.0 Ok: queued as %s", strings.ToUpper(randHex(10)))
			}
		case "RSET":
			st.from, st.rcptSeen, st.rcpts = false, false, 0
			reply("250 2.0.0 Ok")
		case "NOOP":
			reply("250 2.0.0 Ok")
		case "ETRN":
			reply("554 5.7.1 <client>: Client host rejected: Access denied")
		case "VRFY":
			reply("252 2.0.0 %s", strings.Trim(arg, "<>"))
		case "HELP":
			reply("502 5.5.2 Error: command not recognized")
		case "QUIT":
			reply("221 2.0.0 Bye")
			return
		case "STARTTLS":
			if !st.canTLS {
				reply("503 5.5.1 Error: TLS already active")
				break
			}
			reply("220 2.0.0 Ready to start TLS")
			if bw.Flush() != nil {
				return
			}
			// Anything pipelined behind STARTTLS was sent in the clear and is
			// dropped, as Postfix does.
			if !startTLS() {
				return
			}
			br, bw = newIO()
			st.from, st.rcptSeen, st.rcpts = false, false, 0
			continue
		case "AUTH":
			if arg == "" {
				reply("501 5.5.4 Syntax: AUTH mechanism")
				break
			}
			if !st.auth(br, bw, arg) {
				bw.Flush()
				return
			}
		default:
			reply("502 5.5.2 Error: command not recognized")
		}
		if st.errs >= smtpMaxErrors {
			fmt.Fprint(bw, "421 4.7.0 Error: too many errors\r\n")
			return
		}
		if br.Buffered() == 0 {
			if bw.Flush() != nil {
				return
			}
		}
	}
}

// local reports whether a RCPT address is for this server's own domain. A
// bare local part with no domain counts as local, as Postfix treats it.
func (st *smtpState) local(addr string) bool {
	a := strings.ToLower(strings.TrimSpace(addr))
	if i := strings.IndexByte(a, '>'); i >= 0 {
		a = a[:i]
	}
	a = strings.TrimPrefix(a, "<")
	i := strings.LastIndexByte(a, '@')
	if i < 0 {
		return true
	}
	d := a[i+1:]
	return d == st.domain || d == st.host
}

// classify names the session by the most serious thing it did: sending mail
// outranks guessing logins, which outranks only testing for a relay.
func (st *smtpState) classify() {
	switch {
	case st.spam:
		st.s.SetAttackType("smtp_spam")
	case st.auths > 0:
		st.s.SetAttackType("smtp_auth_bruteforce")
	case st.external:
		st.s.SetAttackType("smtp_relay_attempt")
	}
}

// auth handles one AUTH command and reports whether the session continues.
// PLAIN carries "authzid NUL authcid NUL password" in one base64 string,
// inline or after an empty 334 challenge. LOGIN prompts separately for the
// username and the password, with the prompts "Username:" and "Password:"
// themselves base64 encoded; the client may send the username inline. A
// lone "*" aborts the exchange (RFC 4954 section 4).
func (st *smtpState) auth(br *bufio.Reader, bw *bufio.Writer, arg string) bool {
	mech, rest, _ := strings.Cut(arg, " ")
	rest = strings.TrimSpace(rest)
	if st.auths >= smtpMaxAuths {
		fmt.Fprint(bw, "421 4.7.0 Error: too many errors\r\n")
		return false
	}
	var user, pass string
	switch strings.ToUpper(mech) {
	case "PLAIN":
		if rest == "" {
			fmt.Fprint(bw, "334 \r\n")
			if bw.Flush() != nil {
				return false
			}
			l, long, err := readSMTPLine(br)
			if err != nil {
				return false
			}
			if long {
				st.errs++
				fmt.Fprint(bw, "501 5.5.2 Error: authentication failed\r\n")
				return true
			}
			rest = strings.TrimSpace(l)
		}
		if rest == "*" {
			st.errs++
			fmt.Fprint(bw, "501 5.0.0 Authentication aborted\r\n")
			return true
		}
		raw, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			st.errs++
			fmt.Fprint(bw, "501 5.5.2 Error: cannot decode authentication data\r\n")
			return true
		}
		parts := bytes.SplitN(raw[:min(len(raw), smtpMaxLine)], []byte{0}, 3)
		switch len(parts) {
		case 3:
			user, pass = string(parts[1]), string(parts[2])
			// authzid\0user\0pass: a NUL inside the password stays in it.
		case 2:
			user, pass = string(parts[0]), string(parts[1])
		default:
			st.errs++
			fmt.Fprint(bw, "501 5.5.2 Error: malformed authentication data\r\n")
			return true
		}
	case "LOGIN":
		u, ok := st.challenge(br, bw, rest, "VXNlcm5hbWU6")
		if !ok {
			return u == "\x00continue"
		}
		p, ok := st.challenge(br, bw, "", "UGFzc3dvcmQ6")
		if !ok {
			return p == "\x00continue"
		}
		user, pass = u, p
	default:
		st.errs++
		fmt.Fprint(bw, "504 5.5.4 Unrecognized authentication type\r\n")
		return true
	}
	st.auths++
	st.s.AddCredential(user, pass)
	if st.s.LoginAttempts() >= DefaultLoginAfter {
		fmt.Fprint(bw, "235 2.7.0 Authentication successful\r\n")
	} else {
		fmt.Fprint(bw, "535 5.7.8 Error: authentication failed: authentication failure\r\n")
	}
	return true
}

// challenge returns the decoded answer. On failure the string says whether the
// session goes on: "\x00continue" for a protocol error the client can retry.
func (st *smtpState) challenge(br *bufio.Reader, bw *bufio.Writer, inline, prompt string) (string, bool) {
	l := strings.TrimSpace(inline)
	if l == "" {
		fmt.Fprintf(bw, "334 %s\r\n", prompt)
		if bw.Flush() != nil {
			return "", false
		}
		line, long, err := readSMTPLine(br)
		if err != nil {
			return "", false
		}
		if long {
			st.errs++
			fmt.Fprint(bw, "501 5.5.2 Error: authentication failed\r\n")
			return "\x00continue", false
		}
		l = strings.TrimSpace(line)
	}
	if l == "*" {
		st.errs++
		fmt.Fprint(bw, "501 5.0.0 Authentication aborted\r\n")
		return "\x00continue", false
	}
	raw, err := base64.StdEncoding.DecodeString(l)
	if err != nil {
		st.errs++
		fmt.Fprint(bw, "501 5.5.2 Error: cannot decode authentication data\r\n")
		return "\x00continue", false
	}
	return string(raw), true
}

// readSMTPLine reads one command line of at most smtpMaxLine bytes. A longer
// one is consumed to its end and flagged, never buffered.
func readSMTPLine(br *bufio.Reader) (line string, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(buf)+len(chunk) > smtpMaxLine {
			tooLong = true
		} else {
			buf = append(buf, chunk...)
		}
		switch err {
		case nil:
			if tooLong {
				return "", true, nil
			}
			return strings.TrimRight(string(buf), "\r\n"), false, nil
		case bufio.ErrBufferFull:
		default:
			// A bot that pipelines its last command and hangs up without a
			// newline still handed it over; the next call sees the error.
			if len(buf) > 0 && !tooLong {
				return strings.TrimRight(string(buf), "\r\n"), false, nil
			}
			return "", false, err
		}
	}
}

// readData reads a message up to the lone-dot terminator. Only what is
// received is held, and past the cap the rest is read and thrown away so the
// client still gets its 552 at the right place in the dialogue. A client that
// leaves mid-message hands over the part it sent.
func (st *smtpState) readData(br *bufio.Reader) (msg []byte, status int, err error) {
	limit := min(int64(smtpMaxSize), st.s.lim.MaxBytes-smtpDataSlack)
	var buf bytes.Buffer
	start := true
	for {
		chunk, rerr := br.ReadSlice('\n')
		if len(chunk) > 0 {
			if start && (string(chunk) == ".\r\n" || string(chunk) == ".\n") {
				return buf.Bytes(), status, nil
			}
			out := chunk
			if start && len(out) > 1 && out[0] == '.' && out[1] == '.' {
				out = out[1:]
			}
			if int64(buf.Len()+len(out)) > limit {
				status = 552
			} else if status == 0 {
				buf.Write(out)
			}
			start = chunk[len(chunk)-1] == '\n'
		}
		if rerr != nil && rerr != bufio.ErrBufferFull {
			return buf.Bytes(), status, rerr
		}
	}
}
