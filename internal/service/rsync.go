package service

// rsync daemon protocol, TCP port 873.
//
// An rsync daemon (rsync --daemon) exports named "modules", each a directory
// tree, optionally protected by a user name and password. Exposed daemons
// regularly leak entire backups, and writable modules have been used to plant
// web shells and cron jobs, so scanners list modules on every 873 they find
// and then try to read from or write to them.
//
// The daemon handshake is line based and documented by the rsync source
// (clientserver.c) rather than a formal specification: both sides send "@RSYNCD: <version>", the
// client names a module (or "#list", or an empty line, to list them), and the
// server answers with "@RSYNCD: OK", "@RSYNCD: AUTHREQD <challenge>" or
// "@ERROR: ...". After OK the client sends its command line arguments and the
// binary rsync protocol begins.
//
// The emulator implements:
//
//   - a module listing with two tempting entries, "backups" and "www";
//   - "backups" demands authentication and records the user name, the
//     challenge and the client's response (a digest of the password and the
//     challenge, crackable offline), then fails it;
//   - "www" accepts the connection, records the arguments (which show whether
//     the client is uploading, downloading or listing), sends the protocol's
//     opening compatibility flags and checksum seed and keeps everything that
//     follows as one file: the filter list, file list and file data of an
//     upload.
//
// It stops there. The binary protocol is not interpreted, no file list is ever
// sent back, so a download receives nothing, and nothing received is written
// anywhere but the session record.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"strings"
)

func init() {
	Register("rsync", []int{873}, serveRsync)
}

const (
	rsyncGreeting = "@RSYNCD: 31.0\n"
	rsyncModules  = "backups        \tNightly server backups\nwww            \tWeb root\n"
	// rsyncMaxLine bounds one handshake line or argument; real ones are
	// short paths and options.
	rsyncMaxLine = 1024
	// rsyncMaxLines counts lines and arguments together across the session.
	rsyncMaxLines = 1000
	// rsyncMaxArgs is far above any real rsync invocation, which sends a
	// few dozen at most.
	rsyncMaxArgs = 256
	// rsyncStreamMax bounds the recorded upload; the session's own cap
	// applies on top.
	rsyncStreamMax = 4 << 20
)

type rsyncConn struct {
	s     *Session
	br    *bufio.Reader
	lines int
}

// line reads one request line, at most rsyncMaxLine long, and counts it.
func (r *rsyncConn) line() (string, bool) {
	r.lines++
	if r.lines > rsyncMaxLines {
		return "", false
	}
	l, err := r.br.ReadSlice('\n')
	if err != nil {
		return "", false
	}
	return strings.TrimRight(string(l[:min(len(l), rsyncMaxLine)]), "\r\n"), true
}

func serveRsync(_ context.Context, s *Session) {
	r := &rsyncConn{s: s, br: bufio.NewReaderSize(s, rsyncMaxLine+64)}
	if _, err := io.WriteString(s, rsyncGreeting); err != nil {
		return
	}
	// The client's own greeting comes first; a bare module request without
	// one is answered the same way.
	l, ok := r.line()
	if !ok {
		return
	}
	if strings.HasPrefix(l, "@RSYNCD:") {
		s.AddCommand("rsync client " + strings.TrimSpace(strings.TrimPrefix(l, "@RSYNCD:")))
		if l, ok = r.line(); !ok {
			return
		}
	}
	module := strings.TrimSpace(l)
	s.SetAttackType("rsync_access")
	switch module {
	case "", "#list":
		s.AddCommand("rsync list")
		io.WriteString(s, rsyncModules+"@RSYNCD: EXIT\n")
	case "backups":
		s.AddCommand("rsync module backups")
		r.auth(module)
	case "www":
		s.AddCommand("rsync module www")
		if _, err := io.WriteString(s, "@RSYNCD: OK\n"); err != nil {
			return
		}
		r.upload()
	default:
		s.AddCommand("rsync module " + module)
		io.WriteString(s, "@ERROR: Unknown module '"+module+"'\n")
	}
}

func (r *rsyncConn) auth(module string) {
	raw := make([]byte, 16)
	rand.Read(raw)
	challenge := base64.RawStdEncoding.EncodeToString(raw)
	if _, err := io.WriteString(r.s, "@RSYNCD: AUTHREQD "+challenge+"\n"); err != nil {
		return
	}
	l, ok := r.line()
	if !ok {
		return
	}
	user, response, _ := strings.Cut(strings.TrimSpace(l), " ")
	// The response is a digest of password and challenge; it is kept with
	// the challenge so it can be cracked offline.
	r.s.AddCredential(user, "")
	r.s.AddCommand("rsync auth module=" + module + " user=" + user + " challenge=" + challenge + " response=" + response)
	io.WriteString(r.s, "@ERROR: auth failed on module "+module+"\n")
}

// upload records the server arguments the client sends, starts the protocol
// the way rsyncd does and keeps everything after as a file: the filter list,
// file list and file data of an upload.
func (r *rsyncConn) upload() {
	var args []string
	for len(args) < rsyncMaxArgs {
		arg, ok := r.arg()
		if !ok {
			return
		}
		if arg == "" {
			break
		}
		args = append(args, arg)
	}
	r.s.AddCommand("rsync args " + strings.Join(args, " "))
	// Protocol 30 and later open with the compatibility flags; a single
	// zero byte means none, so no checksum negotiation follows. Then the
	// four byte checksum seed.
	seed := make([]byte, 5)
	rand.Read(seed[1:])
	if _, err := r.s.Write(seed); err != nil {
		return
	}
	data, _ := io.ReadAll(io.LimitReader(r.br, rsyncStreamMax))
	if len(data) > 0 {
		r.s.AddFile("rsync-www-upload.bin", data)
	}
}

// arg reads one argument: protocol 30 and later end each with a NUL, older
// clients with a newline. An empty one ends the list.
func (r *rsyncConn) arg() (string, bool) {
	r.lines++
	if r.lines > rsyncMaxLines {
		return "", false
	}
	var b []byte
	for len(b) < rsyncMaxLine {
		c, err := r.br.ReadByte()
		if err != nil {
			return "", false
		}
		if c == 0 || c == '\n' {
			return string(b), true
		}
		b = append(b, c)
	}
	return string(b), true
}
