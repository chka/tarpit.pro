package service

// POP3 and IMAP emulators.
//
// POP3 (RFC 1939) and IMAP4rev1 (RFC 3501) are the two mailbox access
// protocols. POP3 is a line protocol of USER and PASS (or SASL through AUTH,
// RFC 5034) with "+OK" and "-ERR" replies, and lists its extensions with CAPA
// (RFC 2449). IMAP prefixes every command with a client-chosen tag that the
// final reply repeats and logs in with LOGIN or AUTHENTICATE; an argument may
// be sent as a length-prefixed literal ("{n}" followed by n bytes). Both
// upgrade to TLS in place (STLS and STARTTLS, RFC 2595) or run TLS from the
// first byte on ports 995 and 993 (RFC 8314).
//
// Who connects: credential stuffers. A mailbox login is worth money: it opens
// password resets for every account registered to the address and sends mail
// with the provider's reputation. Bots work through breached
// address and password lists against any host that answers on these ports.
//
// Why it answers the way it does: the greeting, capability lists and reply
// texts are Dovecot's on Ubuntu, the most widely deployed IMAP and POP3
// server. Capabilities are advertised the way Dovecot does before login,
// including SASL-IR (RFC 4959) and LITERAL+ (RFC 7888), so clients choose the
// same path they would on a real server. Unlike the shell protocols, logins
// here never succeed: a mailbox that accepted would have to show mail, and
// the credentials are the whole prize, so there is nothing further to learn.
//
// What it captures: every username and password from POP3 USER and PASS,
// IMAP LOGIN and SASL PLAIN in either protocol; every command line, with
// credential-bearing commands recorded by verb only; and after a TLS upgrade,
// the decrypted client stream.
//
// Where it stops: no mailbox exists, no message is ever listed or served,
// and only the PLAIN SASL mechanism is offered.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"
)

func init() {
	Register("pop3", []int{110}, func(ctx context.Context, s *Session) { servePOP3(ctx, s, false) })
	Register("pop3s", []int{995}, func(ctx context.Context, s *Session) { servePOP3(ctx, s, true) })
	Register("imap", []int{143}, func(ctx context.Context, s *Session) { serveIMAP(ctx, s, false) })
	Register("imaps", []int{993}, func(ctx context.Context, s *Session) { serveIMAP(ctx, s, true) })
}

// Per-session bounds shared by POP3 and IMAP. The error and command caps end
// sessions that only loop; mailpiMaxCmds bounds what is recorded, not what is
// served.
const (
	mailpiMaxErrors = 20
	mailpiMaxTotal  = 1000
	mailpiMaxAuths  = 100
	mailpiMaxCmds   = 500
	mailpiCmdLen    = 512
	// mailpiLiteral caps one IMAP literal. Its size is the client's claim
	// and the buffer is allocated up front, so the cap is small: a login or
	// password never needs more.
	mailpiLiteral = 1024
	// mailpiMaxLits caps literals in one command, which LOGIN needs at most
	// two of.
	mailpiMaxLits = 4
)

// mailpiTLS lets a line protocol start TLS mid-session or from the first byte
// and keeps what the client sent inside the tunnel, since the transcript
// otherwise holds only ciphertext.
type mailpiTLS struct {
	s     *Session
	conn  io.ReadWriteCloser
	plain *cappedBuffer
	conf  *tls.Config
	on    bool
	name  string
}

func newMailpiTLS(s *Session, name string) *mailpiTLS {
	return &mailpiTLS{s: s, conn: s, name: name}
}

// upgrade runs the server side of the TLS handshake on the raw session and
// from then on tees the decrypted client stream into plain. ALPN is cleared
// because the shared configuration offers HTTP protocols, which a mail
// server would not.
func (l *mailpiTLS) upgrade() bool {
	if l.conf == nil {
		c, err := selfSignedTLS()
		if err != nil {
			return false
		}
		l.conf = c.Clone()
		l.conf.NextProtos = nil
	}
	tc := tls.Server(l.s, l.conf)
	if tc.Handshake() != nil {
		return false
	}
	l.conn = tc
	l.plain = &cappedBuffer{max: int(l.s.lim.MaxBytes)}
	l.on = true
	return true
}

// streams returns fresh buffered streams over the current connection. They
// must be replaced after an upgrade: any bytes buffered from before the
// handshake were sent in the clear and are dropped, which also defeats the
// STARTTLS command injection trick (RFC 3207 section 4.2 describes the same
// rule for SMTP).
func (l *mailpiTLS) streams() (*bufio.Reader, *bufio.Writer) {
	var r io.Reader = l.conn
	if l.plain != nil {
		r = io.TeeReader(l.conn, l.plain)
	}
	return bufio.NewReaderSize(r, 16<<10), bufio.NewWriterSize(l.conn, 16<<10)
}

func (l *mailpiTLS) finish() {
	if l.plain != nil && l.plain.Len() > 0 {
		l.s.AddFile("decrypted-"+l.name+".txt", l.plain.Bytes())
	}
}

// mailpiPlain extracts user and password from a SASL PLAIN blob (RFC 4616):
// base64 of "authzid NUL authcid NUL password", where clients often omit the
// authzid and send only two fields.
func mailpiPlain(b64 string) (user, pass string, ok bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", "", false
	}
	parts := bytes.SplitN(raw[:min(len(raw), smtpMaxLine)], []byte{0}, 3)
	switch len(parts) {
	case 3:
		return string(parts[1]), string(parts[2]), true
	case 2:
		return string(parts[0]), string(parts[1]), true
	}
	return "", "", false
}

// servePOP3 runs a POP3 session in the AUTHORIZATION state, which is as far
// as it ever goes. Failed logins are not counted towards the error limit
// (fail writes past reply), so a credential list is limited only by
// mailpiMaxAuths.
func servePOP3(ctx context.Context, s *Session, implicit bool) {
	l := newMailpiTLS(s, "pop3")
	auths := 0
	defer func() {
		l.finish()
		if auths > 0 {
			s.SetAttackType("mail_bruteforce")
		}
	}()
	if implicit && !l.upgrade() {
		return
	}
	br, bw := l.streams()
	defer func() { bw.Flush() }()
	errs, total, cmds := 0, 0, 0
	reply := func(format string, a ...any) {
		if strings.HasPrefix(format, "-ERR") {
			errs++
		}
		fmt.Fprintf(bw, format+"\r\n", a...)
	}
	fail := func() {
		auths++
		fmt.Fprint(bw, "-ERR [AUTH] Authentication failed.\r\n")
	}
	reply("+OK Dovecot (Ubuntu) ready.")
	if bw.Flush() != nil {
		return
	}
	user := ""
	for ctx.Err() == nil {
		line, long, err := readSMTPLine(br)
		if err != nil {
			return
		}
		if long {
			reply("-ERR Input line too long.")
			bw.Flush()
			continue
		}
		if total++; total > mailpiMaxTotal || auths >= mailpiMaxAuths {
			reply("-ERR Disconnected: too many commands.")
			return
		}
		line = strings.TrimSpace(line)
		verb, arg, _ := strings.Cut(line, " ")
		arg = strings.TrimSpace(arg)
		uv := strings.ToUpper(verb)
		if line != "" && cmds < mailpiMaxCmds {
			cmds++
			c := line
			if uv == "PASS" || uv == "AUTH" {
				c = uv
			}
			s.AddCommand(c[:min(len(c), mailpiCmdLen)])
		}
		switch uv {
		case "CAPA":
			fmt.Fprint(bw, "+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nUSER\r\nSASL PLAIN\r\n")
			if !l.on {
				fmt.Fprint(bw, "STLS\r\n")
			}
			fmt.Fprint(bw, ".\r\n")
		case "STLS":
			if l.on {
				reply("-ERR TLS already active.")
				break
			}
			reply("+OK Begin TLS negotiation now.")
			if bw.Flush() != nil || !l.upgrade() {
				return
			}
			br, bw = l.streams()
			user = ""
			continue
		case "USER":
			if arg == "" {
				reply("-ERR Missing username.")
				break
			}
			user = arg
			reply("+OK")
		case "PASS":
			if user == "" {
				reply("-ERR No username given.")
				break
			}
			s.AddCredential(user, arg)
			user = ""
			fail()
		case "AUTH":
			mech, rest, _ := strings.Cut(arg, " ")
			switch strings.ToUpper(mech) {
			case "":
				fmt.Fprint(bw, "+OK\r\nPLAIN\r\n.\r\n")
			case "PLAIN":
				if strings.TrimSpace(rest) == "" {
					fmt.Fprint(bw, "+ \r\n")
					if bw.Flush() != nil {
						return
					}
					r, long, err := readSMTPLine(br)
					if err != nil {
						return
					}
					if long {
						reply("-ERR Input line too long.")
						break
					}
					rest = r
				}
				if u, p, ok := mailpiPlain(rest); ok {
					s.AddCredential(u, p)
					fail()
				} else {
					reply("-ERR Invalid authentication data.")
				}
			default:
				reply("-ERR Unsupported authentication mechanism.")
			}
		case "QUIT":
			reply("+OK Logging out.")
			return
		case "NOOP":
			reply("+OK")
		default:
			reply("-ERR Unknown command.")
		}
		if errs >= mailpiMaxErrors {
			reply("-ERR Disconnected: too many bad commands.")
			return
		}
		if br.Buffered() == 0 && bw.Flush() != nil {
			return
		}
	}
}

// imapTokens splits the arguments of a command into atoms and quoted strings.
// A literal ({n}) is read after a continuation request, capped small, since
// its size comes from the client. A non-synchronising literal ({n+}, from
// LITERAL+) follows without one. At most 16 tokens are kept, far more than
// any pre-login command takes.
func imapTokens(br *bufio.Reader, bw *bufio.Writer, rest string) ([]string, bool) {
	var toks []string
	lits := 0
	for {
		rest = strings.TrimLeft(rest, " ")
		if rest == "" {
			return toks, true
		}
		if len(toks) >= 16 {
			return toks, true
		}
		switch rest[0] {
		case '"':
			var sb strings.Builder
			i := 1
			for i < len(rest) && rest[i] != '"' {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				sb.WriteByte(rest[i])
				i++
			}
			toks = append(toks, sb.String())
			rest = rest[min(i+1, len(rest)):]
		case '{':
			end := strings.IndexByte(rest, '}')
			if end < 0 {
				toks = append(toks, rest)
				return toks, true
			}
			num := strings.TrimSuffix(rest[1:end], "+")
			n, err := strconv.Atoi(num)
			if err != nil || n < 0 || n > mailpiLiteral || lits >= mailpiMaxLits {
				return toks, false
			}
			lits++
			if !strings.HasSuffix(rest[1:end], "+") {
				fmt.Fprint(bw, "+ Ready for literal data\r\n")
				if bw.Flush() != nil {
					return toks, false
				}
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(br, buf); err != nil {
				return toks, false
			}
			toks = append(toks, string(buf))
			// The rest of the command line follows the literal.
			tail, long, err := readSMTPLine(br)
			if err != nil || long {
				return toks, false
			}
			rest = tail
		default:
			sp := strings.IndexByte(rest, ' ')
			if sp < 0 {
				sp = len(rest)
			}
			toks = append(toks, rest[:sp])
			rest = rest[sp:]
		}
	}
}

// mailpiSafeTag returns the client's tag for echoing in the tagged reply, or
// "*" when it is empty or holds characters RFC 3501 forbids in a tag. The tag
// is attacker text written back into the protocol stream, so anything that
// could read as IMAP syntax is not reflected.
func mailpiSafeTag(t string) string {
	t = t[:min(len(t), 64)]
	if t == "" || strings.ContainsAny(t, " \"\\{}()%*") {
		return "*"
	}
	return t
}

// serveIMAP runs an IMAP session in the not-authenticated state, which it
// never leaves.
func serveIMAP(ctx context.Context, s *Session, implicit bool) {
	l := newMailpiTLS(s, "imap")
	auths := 0
	defer func() {
		l.finish()
		if auths > 0 {
			s.SetAttackType("mail_bruteforce")
		}
	}()
	if implicit && !l.upgrade() {
		return
	}
	br, bw := l.streams()
	defer func() { bw.Flush() }()
	errs, total, cmds := 0, 0, 0
	caps := func() string {
		c := "IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+"
		if !l.on {
			c += " STARTTLS"
		}
		return c + " AUTH=PLAIN"
	}
	line := func(format string, a ...any) {
		if strings.Contains(format, " NO ") || strings.Contains(format, " BAD ") {
			errs++
		}
		fmt.Fprintf(bw, format+"\r\n", a...)
	}
	line("* OK [CAPABILITY %s] Dovecot (Ubuntu) ready.", caps())
	if bw.Flush() != nil {
		return
	}
	for ctx.Err() == nil {
		raw, long, err := readSMTPLine(br)
		if err != nil {
			return
		}
		if long {
			line("* BAD Command line too long.")
			bw.Flush()
			continue
		}
		if total++; total > mailpiMaxTotal || auths >= mailpiMaxAuths {
			line("* BYE Too many commands.")
			return
		}
		raw = strings.TrimSpace(raw)
		tagRaw, after, _ := strings.Cut(raw, " ")
		verb, rest, _ := strings.Cut(strings.TrimSpace(after), " ")
		tag := mailpiSafeTag(tagRaw)
		uv := strings.ToUpper(verb)
		if raw != "" && cmds < mailpiMaxCmds {
			cmds++
			c := raw
			if uv == "LOGIN" || uv == "AUTHENTICATE" {
				c = tag + " " + uv
			}
			s.AddCommand(c[:min(len(c), mailpiCmdLen)])
		}
		if verb == "" {
			line("%s BAD Error in IMAP command received by server.", tag)
		} else {
			switch uv {
			case "CAPABILITY":
				line("* CAPABILITY %s", caps())
				line("%s OK Pre-login capabilities listed, post-login capabilities have more.", tag)
			case "NOOP":
				line("%s OK NOOP completed.", tag)
			case "ID":
				line("* ID NIL")
				line("%s OK ID completed.", tag)
			case "LOGOUT":
				line("* BYE Logging out")
				line("%s OK Logout completed.", tag)
				return
			case "STARTTLS":
				if l.on {
					line("%s BAD TLS is already active.", tag)
					break
				}
				line("%s OK Begin TLS negotiation now.", tag)
				if bw.Flush() != nil || !l.upgrade() {
					return
				}
				br, bw = l.streams()
				continue
			case "LOGIN":
				toks, ok := imapTokens(br, bw, rest)
				if !ok {
					return
				}
				if len(toks) < 2 {
					line("%s BAD Error in IMAP command LOGIN: Missing arguments.", tag)
					break
				}
				auths++
				s.AddCredential(toks[0], toks[1])
				line("%s NO [AUTHENTICATIONFAILED] Authentication failed.", tag)
			case "AUTHENTICATE":
				mech, ir, _ := strings.Cut(strings.TrimSpace(rest), " ")
				if strings.ToUpper(mech) != "PLAIN" {
					line("%s NO Unsupported authentication mechanism.", tag)
					break
				}
				if strings.TrimSpace(ir) == "" {
					fmt.Fprint(bw, "+ \r\n")
					if bw.Flush() != nil {
						return
					}
					r, long, err := readSMTPLine(br)
					if err != nil {
						return
					}
					if long {
						line("%s BAD Authentication line too long.", tag)
						break
					}
					ir = r
				}
				if strings.TrimSpace(ir) == "*" {
					line("%s BAD Authentication aborted.", tag)
					break
				}
				if u, p, ok := mailpiPlain(ir); ok {
					auths++
					s.AddCredential(u, p)
					line("%s NO [AUTHENTICATIONFAILED] Authentication failed.", tag)
				} else {
					line("%s BAD Invalid authentication data.", tag)
				}
			default:
				line("%s BAD Error in IMAP command received by server.", tag)
			}
		}
		// Every failed login is a NO and so counts as an error; adding auths
		// back keeps a credential list from being cut off by the error cap,
		// which is meant for junk commands.
		if errs >= mailpiMaxErrors+auths {
			line("* BYE Too many invalid commands.")
			return
		}
		if br.Buffered() == 0 && bw.Flush() != nil {
			return
		}
	}
}
