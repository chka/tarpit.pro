package service

// FTP emulator.
//
// FTP (RFC 959) runs a line-based control connection on port 21 and moves
// file data over a separate connection per transfer. In active mode the
// client names an address with PORT, or EPRT for IPv6 (RFC 2428), and the
// server connects to it; in passive mode the client asks with PASV or EPSV
// and connects to a port the server opens. AUTH TLS (RFC 4217, built on RFC
// 2228) upgrades the control connection to TLS.
//
// Who connects: credential stuffers trying anonymous and default logins,
// worms looking for a writable directory to plant a web shell or binary in,
// and bounce scanners that send PORT with a third party's address to use the
// server as a proxy for port scanning (the "FTP bounce" attack, RFC 2577).
//
// Why it answers the way it does: the banner and reply texts are vsftpd
// 3.0.5's, the most common FTP server on Linux, because scanners classify by
// banner and bots parse reply text. AUTH TLS is refused the way vsftpd
// refuses it when TLS is not configured, so clients fall back to plain text
// and hand over the password. Logins succeed on the DefaultLoginAfter
// attempt. The tree after login is small and tempting (a SQL dump, a backup
// directory, a web root) so that a client that lists also tries to upload.
//
// What it captures: every USER and PASS pair; every command line (except
// PASS, already held as a credential); files stored with STOR, APPE or STOU
// over a passive data connection; and the address and port of every PORT or
// EPRT request, which is the bounce target.
//
// Where it stops: the server never makes an outbound connection, so active
// mode transfers fail after the destination is recorded. RETR and SIZE fail,
// so nothing is ever served from the decoy tree, and every mutating command
// other than an upload is refused. A passive listener accepts only the
// session's own client address and serves exactly one transfer.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
)

func init() {
	Register("ftp", []int{21}, serveFTP)
}

// Per-session bounds. Each passive request binds a real listening socket, so
// PASV and transfer counts are capped well above what an upload script needs
// but low enough that one session cannot hold many ports. The error and
// command caps end a session that is only looping.
const (
	ftpMaxErrors = 50
	ftpMaxTotal  = 1000
	ftpMaxPasv   = 20
	ftpMaxXfers  = 30
	// ftpCmdLen truncates a command line as recorded, not as parsed.
	ftpCmdLen = 512
	// ftpNameLen truncates a stored file's name.
	ftpNameLen = 128
	// ftpPasvLife is how long a passive listener stays bound when nobody
	// connects; it never outlives its one transfer either.
	ftpPasvLife = 30 * time.Second
	ftpXferLife = 60 * time.Second
	// ftpStrays bounds foreign connections tolerated on one passive port.
	// A passive port is reachable by anyone, and port scanners sweep the
	// ephemeral range; connections from other addresses are closed, and past
	// this many the listener gives up rather than wait for its client.
	ftpStrays = 10
)

// ftpState is one control connection. portOK marks a PORT or EPRT accepted
// with no passive listener, so the next transfer fails the way an active mode
// connection that could not be made fails on vsftpd.
type ftpState struct {
	s      *Session
	bw     *bufio.Writer
	client netip.Addr
	cwd    string
	user   string
	authed bool
	errs   int
	auths  int
	stored int
	xfers  int
	pasvs  int
	dataIn int64
	portOK bool
	pasv   net.Listener
	timer  *time.Timer
}

// serveFTP runs the control connection. Replies are buffered and flushed only
// when the client has nothing more queued, so a pipelining client gets its
// replies in one write, as from a real server.
func serveFTP(ctx context.Context, s *Session) {
	st := &ftpState{s: s, cwd: "/", bw: bufio.NewWriterSize(s, 16<<10)}
	if ta, ok := s.RemoteAddr().(*net.TCPAddr); ok {
		st.client = ta.AddrPort().Addr().Unmap()
	}
	defer func() {
		st.ftpClosePasv()
		switch {
		case st.stored > 0:
			s.SetAttackType("ftp_upload")
		case st.auths > 0:
			s.SetAttackType("ftp_bruteforce")
		}
		st.bw.Flush()
	}()
	br := bufio.NewReaderSize(s, 16<<10)

	st.reply("220 (vsFTPd 3.0.5)")
	if st.bw.Flush() != nil {
		return
	}
	total := 0
	for ctx.Err() == nil {
		line, long, err := readSMTPLine(br)
		if err != nil {
			return
		}
		if long {
			st.reply("500 Input line too long.")
			st.bw.Flush()
			continue
		}
		if total++; total > ftpMaxTotal {
			st.reply("421 Timeout.")
			return
		}
		line = strings.TrimSpace(line)
		verb, arg, _ := strings.Cut(line, " ")
		arg = strings.TrimSpace(arg)
		verb = strings.ToUpper(verb)
		if line != "" && verb != "PASS" {
			s.AddCommand(line[:min(len(line), ftpCmdLen)])
		}
		if !st.handle(verb, arg) {
			return
		}
		if st.errs >= ftpMaxErrors {
			st.reply("421 Timeout.")
			return
		}
		if br.Buffered() == 0 && st.bw.Flush() != nil {
			return
		}
	}
}

// reply writes one reply line and counts 4xx and 5xx replies towards
// ftpMaxErrors, so a client stuck in a loop of failures is dropped.
func (st *ftpState) reply(format string, a ...any) {
	if format[0] == '4' || format[0] == '5' {
		st.errs++
	}
	fmt.Fprintf(st.bw, format+"\r\n", a...)
}

// handle runs one command and reports whether the session goes on.
func (st *ftpState) handle(verb, arg string) bool {
	switch verb {
	case "":
		st.reply("500 Unknown command.")
		return true
	case "USER":
		st.user, st.authed = arg, false
		st.reply("331 Please specify the password.")
		return true
	case "PASS":
		if st.authed {
			st.reply("230 Already logged in.")
			return true
		}
		if st.user == "" {
			st.reply("503 Login with USER first.")
			return true
		}
		st.auths++
		st.s.AddCredential(st.user, arg)
		if st.s.LoginAttempts() >= DefaultLoginAfter {
			st.authed = true
			st.reply("230 Login successful.")
		} else {
			st.reply("530 Login incorrect.")
		}
		return true
	case "QUIT":
		st.reply("221 Goodbye.")
		return false
	case "NOOP":
		st.reply("200 NOOP ok.")
		return true
	case "FEAT":
		st.bw.WriteString("211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n")
		return true
	case "AUTH", "PBSZ", "PROT":
		st.reply("530 Please login with USER and PASS.")
		return true
	}
	if !st.authed {
		st.reply("530 Please login with USER and PASS.")
		return true
	}
	switch verb {
	case "SYST":
		st.reply("215 UNIX Type: L8")
	case "PWD", "XPWD":
		st.reply("257 \"%s\" is the current directory", st.cwd)
	case "CWD", "XCWD":
		if d, ok := ftpResolve(st.cwd, arg); ok {
			st.cwd = d
			st.reply("250 Directory successfully changed.")
		} else {
			st.reply("550 Failed to change directory.")
		}
	case "CDUP":
		st.cwd = "/"
		st.reply("250 Directory successfully changed.")
	case "TYPE":
		switch strings.ToUpper(arg) {
		case "A", "A N":
			st.reply("200 Switching to ASCII mode.")
		case "I", "L 8":
			st.reply("200 Switching to Binary mode.")
		default:
			st.reply("500 Unrecognised TYPE command.")
		}
	case "MODE", "STRU":
		st.reply("200 %s set to %s.", map[string]string{"MODE": "Mode", "STRU": "Structure"}[verb], strings.ToUpper(arg))
	case "PASV":
		st.openPasv(false)
	case "EPSV":
		st.openPasv(true)
	case "PORT":
		st.port(arg)
	case "EPRT":
		st.eprt(arg)
	case "LIST", "NLST":
		st.list(verb, arg)
	case "STOR", "APPE", "STOU":
		st.stor(arg)
	case "RETR":
		st.reply("550 Failed to open file.")
	case "SIZE", "MDTM":
		st.reply("550 Could not get file size.")
	case "REST":
		st.reply("350 Restart position accepted (0).")
	case "DELE", "RMD", "XRMD", "MKD", "XMKD", "RNFR", "RNTO", "SITE":
		st.reply("550 Permission denied.")
	default:
		st.reply("500 Unknown command.")
	}
	return true
}

// ftpResolve maps a CWD argument onto the three directories of the decoy
// tree. Anything else fails, which keeps the illusion consistent with the
// listings below.
func ftpResolve(cwd, arg string) (string, bool) {
	if arg == "" {
		return "", false
	}
	p := arg
	if !strings.HasPrefix(p, "/") {
		p = path.Join(cwd, p)
	}
	p = path.Clean(p)
	switch p {
	case "/", "/backup", "/www":
		return p, true
	}
	return "", false
}

// ftpListRoot is the root listing in the "ls -l" format vsftpd sends, which
// clients and bots parse by column.
const ftpListRoot = "drwxr-xr-x    2 0        0            4096 Mar 14  2025 backup\r\n" +
	"drwxr-xr-x    2 0        0            4096 Mar 14  2025 www\r\n" +
	"-rw-r--r--    1 0        0        18349002 Jun 02  2025 db_dump_2025.sql\r\n"

func (st *ftpState) listing(verb string) string {
	var full, names string
	switch st.cwd {
	case "/backup":
		full = "-rw-r--r--    1 0        0       104857600 Jun 01  2025 site_2025-06-01.tar.gz\r\n"
		names = "site_2025-06-01.tar.gz\r\n"
	case "/www":
		full = "-rw-r--r--    1 33       33            612 Mar 14  2025 index.html\r\n"
		names = "index.html\r\n"
	default:
		full = ftpListRoot
		names = "backup\r\nwww\r\ndb_dump_2025.sql\r\n"
	}
	if verb == "NLST" {
		return names
	}
	return full
}

// openPasv binds a listener on the address the client reached us on, so the
// data connection follows the same path as the control connection (behind
// NAT that is the only address the client can reach). PASV can describe only
// IPv4, so on IPv6 the client is told to use EPSV, as RFC 2428 recommends.
func (st *ftpState) openPasv(extended bool) {
	st.ftpClosePasv()
	st.portOK = false
	if st.pasvs++; st.pasvs > ftpMaxPasv {
		st.reply("421 Too many data connections.")
		return
	}
	la, ok := st.s.LocalAddr().(*net.TCPAddr)
	if !ok {
		st.reply("425 Can't open data connection.")
		return
	}
	ip := la.AddrPort().Addr().Unmap()
	if !extended && !ip.Is4() {
		st.reply("500 Illegal PASV, use EPSV.")
		return
	}
	l, err := net.Listen("tcp", net.JoinHostPort(la.IP.String(), "0"))
	if err != nil {
		st.reply("425 Can't open data connection.")
		return
	}
	st.pasv = l
	st.timer = time.AfterFunc(ftpPasvLife, func() { l.Close() })
	port := l.Addr().(*net.TCPAddr).Port
	if extended {
		st.reply("229 Entering Extended Passive Mode (|||%d|)", port)
		return
	}
	b := ip.As4()
	st.reply("227 Entering Passive Mode (%d,%d,%d,%d,%d,%d).", b[0], b[1], b[2], b[3], port>>8, port&0xff)
}

func (st *ftpState) ftpClosePasv() {
	if st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}
	if st.pasv != nil {
		st.pasv.Close()
		st.pasv = nil
	}
}

// accept waits for the one data connection, which must come from the
// session's own client. The listener closes with it, so a port serves one
// transfer.
func (st *ftpState) accept() net.Conn {
	l := st.pasv
	if l == nil {
		return nil
	}
	defer st.ftpClosePasv()
	for strays := 0; strays <= ftpStrays; strays++ {
		c, err := l.Accept()
		if err != nil {
			return nil
		}
		if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok && ta.AddrPort().Addr().Unmap() == st.client {
			c.SetDeadline(time.Now().Add(ftpXferLife))
			return c
		}
		c.Close()
	}
	return nil
}

func (st *ftpState) list(verb, arg string) {
	if st.portOK && st.pasv == nil {
		st.reply("425 Failed to establish connection.")
		return
	}
	if st.pasv == nil {
		st.reply("425 Use PORT or PASV first.")
		return
	}
	if st.xfers++; st.xfers > ftpMaxXfers {
		st.ftpClosePasv()
		st.reply("421 Too many transfers.")
		return
	}
	st.reply("150 Here comes the directory listing.")
	if st.bw.Flush() != nil {
		return
	}
	c := st.accept()
	if c == nil {
		st.reply("425 Failed to establish connection.")
		return
	}
	io.WriteString(c, st.listing(verb))
	c.Close()
	st.reply("226 Directory send OK.")
}

func (st *ftpState) stor(arg string) {
	if st.portOK && st.pasv == nil {
		st.reply("425 Failed to establish connection.")
		return
	}
	if st.pasv == nil {
		st.reply("425 Use PORT or PASV first.")
		return
	}
	if st.xfers++; st.xfers > ftpMaxXfers {
		st.ftpClosePasv()
		st.reply("421 Too many transfers.")
		return
	}
	name := path.Base(strings.ReplaceAll(arg, "\\", "/"))
	if name == "." || name == "/" || name == "" {
		name = "upload.bin"
	}
	name = name[:min(len(name), ftpNameLen)]
	st.reply("150 Ok to send data.")
	if st.bw.Flush() != nil {
		return
	}
	c := st.accept()
	if c == nil {
		st.reply("425 Failed to establish connection.")
		return
	}
	// The data channel bypasses the Session wrapper, so it is metered here
	// against the same per-direction budget as the control channel.
	room := st.s.lim.MaxBytes - st.dataIn
	data := st.readData(c, max(room, 0))
	c.Close()
	st.dataIn += int64(len(data))
	st.stored++
	st.s.AddFile(name, data)
	st.s.AddCommand(fmt.Sprintf("stor %s %d bytes", name, len(data)))
	st.reply("226 Transfer complete.")
}

// readData reads an upload of at most room bytes. Its buffer is charged to
// the process-wide memory budget as it grows, since it is not held by the
// Session until the transfer ends, and the transfer stops once the budget is
// spent. The charge is returned when readData returns; AddFile then charges
// its own copy.
func (st *ftpState) readData(c net.Conn, room int64) []byte {
	var buf bytes.Buffer
	chunk := make([]byte, 64<<10)
	held := 0
	defer func() { st.s.unhold(held) }()
	for int64(buf.Len()) < room && !memoryExhausted() {
		n, err := c.Read(chunk[:min(int64(len(chunk)), room-int64(buf.Len()))])
		buf.Write(chunk[:n])
		if grown := buf.Cap() - held; grown > 0 {
			st.s.hold(grown)
			held += grown
		}
		if err != nil {
			break
		}
	}
	return buf.Bytes()
}

// port records where the client wants the server to connect. Nothing is
// dialled, so a later transfer fails. The argument is h1,h2,h3,h4,p1,p2: the
// IPv4 address and the port as two bytes, high first. A destination other
// than the client's own address is the signature of an FTP bounce attempt.
func (st *ftpState) port(arg string) {
	f := strings.Split(arg[:min(len(arg), 64)], ",")
	if len(f) != 6 {
		st.reply("501 Illegal PORT command.")
		return
	}
	var n [6]int
	for i, p := range f {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || v < 0 || v > 255 {
			st.reply("501 Illegal PORT command.")
			return
		}
		n[i] = v
	}
	st.s.AddDestination(fmt.Sprintf("%d.%d.%d.%d:%d", n[0], n[1], n[2], n[3], n[4]<<8|n[5]))
	st.ftpClosePasv()
	st.portOK = true
	st.reply("200 PORT command successful. Consider using PASV.")
}

// eprt is PORT's address-family-neutral form from RFC 2428,
// "<d>proto<d>addr<d>port<d>", where the delimiter d is whatever character
// the client puts first (usually "|"). As with PORT, nothing is dialled.
func (st *ftpState) eprt(arg string) {
	arg = arg[:min(len(arg), 128)]
	if len(arg) < 2 {
		st.reply("501 Illegal EPRT command.")
		return
	}
	f := strings.Split(arg, arg[:1])
	// |proto|addr|port| splits into "", proto, addr, port, "".
	if len(f) != 5 || f[2] == "" {
		st.reply("501 Illegal EPRT command.")
		return
	}
	port, err := strconv.Atoi(f[3])
	if err != nil || port < 0 || port > 65535 {
		st.reply("501 Illegal EPRT command.")
		return
	}
	st.s.AddDestination(net.JoinHostPort(f[2], strconv.Itoa(port)))
	st.ftpClosePasv()
	st.portOK = true
	st.reply("200 EPRT command successful. Consider using EPSV.")
}
