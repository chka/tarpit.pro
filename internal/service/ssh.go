package service

// SSH emulator.
//
// SSH is specified in RFC 4251 (architecture), RFC 4253 (transport: version
// exchange, key exchange, host key and encryption), RFC 4252 (user
// authentication) and RFC 4254 (connection protocol: channels, exec, shell,
// subsystems and port forwarding). The transport and authentication layers
// here are the real ones from golang.org/x/crypto/ssh; this file decides what
// sits on top of them.
//
// Who connects: overwhelmingly password-guessing bots working through
// credential lists, followed, once a password is accepted, by a scripted
// session that fingerprints the host (uname, /proc/cpuinfo, nproc), removes
// competing miners and fetches or uploads a payload. A smaller group checks
// whether the server will relay TCP for them.
//
// Why it answers the way it does:
//
//   - The version string is a current Ubuntu OpenSSH build. Scanners index
//     banners, and an unusual or ancient one is the first honeypot tell.
//   - The ed25519 host key is generated once and kept on disk. Scanners that
//     revisit compare host keys, and a key that changes on every restart
//     marks the host as a decoy.
//   - Password and keyboard-interactive logins are refused until the source
//     has tried DefaultLoginAfter credentials, then accepted. Accepting the
//     first guess is a well known tell; refusing forever captures only the
//     credential list and never the payload.
//   - Public keys are always refused, but their SHA-256 fingerprints are
//     recorded: a botnet reuses one key across its fleet, so the fingerprint
//     links sessions to an operator.
//
// What it captures: every username and password tried; the commands run
// through "exec" or an interactive "shell" (both handled by the emulated
// shell in package shell, which never executes anything); files pushed with
// "scp -t" or the SFTP subsystem; requested remote forwards (tcpip-forward)
// and the destinations of direct-tcpip channels, which reveal what the
// client meant to reach through us.
//
// Where it stops: no channel is ever connected to a real network
// destination, forwarding requests are recorded and refused, x11 is refused,
// and SFTP implements only the write path (open, write, close) with
// plausible answers for the stat and realpath calls clients make before
// uploading. Reads and directory listings are refused, so nothing on the host
// is ever served.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/service/shell"
)

func init() {
	Register("ssh", []int{22, 2222}, serveSSH)
}

// sshVersion is what Ubuntu 22.04's sshd announces, matched byte for byte
// because banner indexes and fingerprinting tools key on the full string,
// including the distribution suffix.
const sshVersion = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"

const (
	// One connection can open many channels; past this they are refused so a
	// single client cannot fan out goroutines inside its own session slot.
	maxSSHChannels = 16
	// maxSFTPPacket is the largest SFTP packet accepted. OpenSSH clients
	// write in 32 KiB chunks and its server caps packets at 256 KiB, so this
	// refuses nothing a real client sends while bounding one read.
	maxSFTPPacket = 256 << 10
	// maxSFTPHandles bounds files open at once in one SFTP session, since
	// each open handle holds its data in memory until closed.
	maxSFTPHandles = 16
	// maxSCPName truncates scp file names to a typical filesystem limit so a
	// hostile name cannot inflate the session record.
	maxSCPName = 255
)

var errDenied = errors.New("permission denied")

var hostKeyPath = func() string {
	return filepath.Join(config.ConfigDir(), "data", "ssh_host_ed25519")
}

var (
	hostKeyMu sync.Mutex
	hostKey   ssh.Signer
)

// sshHostKey loads the emulator's host key, generating it on first use. A key
// that changed between connections would give the box away to any scanner
// that remembers it, so it is kept on disk.
func sshHostKey() (ssh.Signer, error) {
	hostKeyMu.Lock()
	defer hostKeyMu.Unlock()
	if hostKey != nil {
		return hostKey, nil
	}
	p := hostKeyPath()
	raw, err := os.ReadFile(p)
	switch {
	case err == nil:
		k, perr := ssh.ParsePrivateKey(raw)
		if perr == nil {
			hostKey = k
			return k, nil
		}
		log.Printf("SSH collector: host key %s unreadable, replacing it: %v", p, perr)
	case !errors.Is(err, fs.ErrNotExist):
		// Refusing every connection until someone fixes the file would
		// silence the persona; a key that changes on restart is the lesser loss.
		log.Printf("SSH collector: host key %s unreadable, using one that will change on restart: %v", p, err)
		p = ""
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	if p != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			log.Printf("SSH collector: host key not saved, it will change on restart: %v", err)
		} else if err := os.WriteFile(p, pem.EncodeToMemory(block), 0o600); err != nil {
			log.Printf("SSH collector: host key not saved, it will change on restart: %v", err)
		} else {
			// WriteFile keeps the mode of a file it replaces.
			os.Chmod(p, 0o600)
		}
	}
	hostKey = signer
	return signer, nil
}

// sshDevice puts a network device behind the SSH transport in place of the
// Ubuntu shell: its own version string, CLI and subsystems. Its attack types
// are <name>_probe, and <name>_exploit when a channel reports one.
//
// This is an extension point. The open-source edition registers no device
// and always passes nil, which selects the Ubuntu server; the commercial
// TarPit.pro build uses it for device personas (routers, appliances) that
// share the authentication and capture logic below.
type sshDevice struct {
	name    string
	version string
	// shell and exec are nil when the device refuses them.
	shell      func(s *Session, rw io.ReadWriter, user string, pty bool) bool
	exec       func(s *Session, rw io.ReadWriter, user, cmd string) bool
	subsystems map[string]func(s *Session, rw io.ReadWriter) bool
}

// attackType names the session's classification. It is safe on a nil
// receiver, which is the plain Ubuntu server.
func (d *sshDevice) attackType(kind string) string {
	if d == nil {
		return "ssh_" + kind
	}
	if kind == "dropper" {
		return d.name + "_exploit"
	}
	return d.name + "_probe"
}

func serveSSH(ctx context.Context, s *Session) { serveSSHDevice(ctx, s, s, nil) }

// serveSSHDevice runs the SSH server over conn, which is s itself or s with
// bytes a caller already peeked put back in front.
func serveSSHDevice(ctx context.Context, s *Session, nconn net.Conn, dev *sshDevice) {
	signer, err := sshHostKey()
	if err != nil {
		log.Printf("SSH collector: host key: %v", err)
		return
	}
	// login records every attempt and lets the source in once it has made
	// DefaultLoginAfter attempts across this and recent sessions, so a bot
	// that reconnects between guesses is still admitted at the same point.
	login := func(user, pass string) (*ssh.Permissions, error) {
		s.AddCredential(user, pass)
		if s.LoginAttempts() >= DefaultLoginAfter {
			return nil, nil
		}
		return nil, errDenied
	}
	version := sshVersion
	if dev != nil {
		version = dev.version
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: version,
		// OpenSSH's default MaxAuthTries; a bot cycling a list sees the
		// disconnect it expects after six failures.
		MaxAuthTries: 6,
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			return login(c.User(), string(pw))
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, chal ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			ans, err := chal("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(ans) != 1 {
				return nil, errDenied
			}
			return login(c.User(), ans[0])
		},
		// Keys are never accepted: only a password gets a bot to show us what
		// it does next. The fingerprint still identifies the botnet.
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.AddCommand("publickey " + c.User() + " " + ssh.FingerprintSHA256(key))
			return nil, errDenied
		},
	}
	cfg.AddHostKey(signer)

	conn, chans, reqs, err := ssh.NewServerConn(nconn, cfg)
	if err != nil {
		// Handshake or authentication ended without a login. With guesses
		// recorded it was a brute-force attempt; without, a banner grab or
		// a key exchange probe, left to the caller's default type.
		if s.LoginAttempts() > 0 {
			s.SetAttackType(dev.attackType("bruteforce"))
		}
		return
	}
	defer conn.Close()
	s.SetAttackType(dev.attackType("session"))

	var wg sync.WaitGroup
	var dropped atomic.Bool
	wg.Add(1)
	// Global requests must be drained or the connection stalls. Remote
	// forwarding (tcpip-forward) is recorded, since the requested bind
	// address shows what the client meant to expose, then refused.
	goSafe("ssh", func() {
		defer wg.Done()
		for r := range reqs {
			if r.Type == "tcpip-forward" {
				var p struct {
					Addr string
					Port uint32
				}
				if ssh.Unmarshal(r.Payload, &p) == nil {
					s.AddCommand("tcpip-forward " + net.JoinHostPort(p.Addr, strconv.Itoa(int(p.Port))))
				}
			}
			if r.WantReply {
				r.Reply(false, nil)
			}
		}
	})

	opened := 0
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			if opened >= maxSSHChannels {
				nc.Reject(ssh.ResourceShortage, "too many sessions")
				continue
			}
			opened++
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			wg.Add(1)
			goSafe("ssh", func() {
				defer wg.Done()
				if sshChannel(s, conn.User(), ch, creqs, dev) {
					dropped.Store(true)
				}
			})
		case "direct-tcpip":
			// A local forward: the client wants us to open a TCP connection
			// for it, typically to send spam or reach a third party from our
			// address. The destination is evidence; the connection is never
			// made, and the refusal text is OpenSSH's own.
			var p struct {
				Host     string
				Port     uint32
				OrigHost string
				OrigPort uint32
			}
			if ssh.Unmarshal(nc.ExtraData(), &p) == nil {
				s.AddDestination(net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
			}
			nc.Reject(ssh.Prohibited, "administratively prohibited: open failed")
		default:
			nc.Reject(ssh.UnknownChannelType, "unknown channel type")
		}
	}
	wg.Wait()
	if dropped.Load() {
		s.SetAttackType(dev.attackType("dropper"))
	}
}

// sshChannel serves one session channel and reports whether it dropped
// anything. Requests keep being drained after the shell starts: an unread
// request queue would stall the whole connection.
func sshChannel(s *Session, user string, ch ssh.Channel, reqs <-chan *ssh.Request, dev *sshDevice) bool {
	defer ch.Close()
	pty, started := false, false
	result := make(chan bool, 1)
	start := func(run func() (bool, int)) {
		started = true
		goSafe("ssh", func() {
			d := false
			// result must be sent even after a panic, or the request loop
			// waits on it for good.
			defer func() { result <- d }()
			defer ch.Close()
			var status int
			d, status = run()
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
		})
	}
	for req := range reqs {
		ok := false
		switch req.Type {
		case "pty-req":
			pty, ok = true, true
		case "env", "window-change", "auth-agent-req@openssh.com", "x11-req":
			// Accepted as no-ops so clients proceed as on a stock server;
			// x11 is refused as on a headless host with X11Forwarding off.
			ok = req.Type != "x11-req"
		case "shell":
			if dev != nil {
				if ok = !started && dev.shell != nil; ok {
					tty := pty
					start(func() (bool, int) { return dev.shell(s, ch, user, tty), 0 })
				}
			} else if ok = !started; ok {
				prompt := user + "@" + hostnameShort() + ":~$ "
				if user == "root" {
					prompt = user + "@" + hostnameShort() + ":~# "
				}
				// The request loop keeps running and may see a late pty-req.
				tty := pty
				start(func() (bool, int) { return sshShell(s, ch, tty, prompt), 0 })
			}
		case "exec":
			var p struct{ Command string }
			if dev != nil {
				if ok = !started && dev.exec != nil && ssh.Unmarshal(req.Payload, &p) == nil; ok {
					start(func() (bool, int) { return dev.exec(s, ch, user, p.Command), 0 })
				}
			} else if ok = !started && ssh.Unmarshal(req.Payload, &p) == nil; ok {
				start(func() (bool, int) { return sshExec(s, ch, p.Command) })
			}
		case "subsystem":
			var p struct{ Name string }
			if dev != nil {
				var sub func(*Session, io.ReadWriter) bool
				if ssh.Unmarshal(req.Payload, &p) == nil {
					sub = dev.subsystems[p.Name]
				}
				if ok = !started && sub != nil; ok {
					start(func() (bool, int) { return sub(s, ch), 0 })
				}
			} else if ok = !started && ssh.Unmarshal(req.Payload, &p) == nil && p.Name == "sftp"; ok {
				start(func() (bool, int) { return sftpServe(s, ch) > 0, 0 })
			}
		}
		if req.WantReply {
			req.Reply(ok, nil)
		}
	}
	if !started {
		return false
	}
	ch.Close()
	return <-result
}

// sshShell serves the "shell" request. Without a pty the client is a script
// piping commands, so it gets neither banner nor prompt, as from a real sshd;
// with one it gets Ubuntu's login banner and an interactive prompt. The
// result reports whether the shell saw a dropper (a payload fetch or upload).
func sshShell(s *Session, ch ssh.Channel, pty bool, prompt string) bool {
	if !pty {
		sh := shell.New(s, ch)
		sh.Serve(ch, "", false)
		return sh.Finish()
	}
	io.WriteString(ch, "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"+
		" * Documentation:  https://help.ubuntu.com\r\n * Management:     https://landscape.canonical.com\r\n"+
		" * Support:        https://ubuntu.com/pro\r\n\r\n")
	return shell.Run(s, ch, prompt)
}

// sshExec serves the "exec" request. "scp -t" is the remote half of an scp
// upload and is answered with the sink protocol so the file arrives; any
// other command goes to the emulated shell, whose exit status is returned to
// the client in the exit-status request.
func sshExec(s *Session, ch ssh.Channel, command string) (bool, int) {
	if f := strings.Fields(command); len(f) > 1 && f[0] == "scp" && hasFlag(f[1:], 't') {
		s.AddCommand(command)
		return scpSink(s, ch) > 0, 0
	}
	sh := shell.New(s, ch)
	sh.Exec(command)
	return sh.Finish(), sh.Status()
}

// hasFlag reports whether short flag c appears in args, alone or clustered.
func hasFlag(args []string, c byte) bool {
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a[1:], c) >= 0 {
			return true
		}
	}
	return false
}

// scpSink is the receiving end of `scp -t`: every C record becomes a file.
// The declared size is never trusted for allocation; the buffer grows only as
// bytes arrive, so the session's byte cap bounds it.
//
// The scp protocol is undocumented outside OpenSSH's source. Each control
// line is answered with a single zero byte (ok) or 0x01 and a message
// (error). "C<mode> <size> <name>" announces a file whose bytes follow,
// terminated by one zero byte; "D" and "E" enter and leave a directory and
// "T" carries timestamps. Those three are acknowledged and otherwise ignored,
// so a recursive upload still delivers every file.
func scpSink(s *Session, ch io.ReadWriter) int {
	r := bufio.NewReader(ch)
	ack := func() { ch.Write([]byte{0}) }
	files := 0
	ack()
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "" {
			return files
		}
		line = strings.TrimSuffix(line, "\n")
		if line == "" {
			return files
		}
		switch line[0] {
		case 'C':
			parts := strings.SplitN(line[1:], " ", 3)
			size, perr := int64(0), error(nil)
			if len(parts) == 3 {
				size, perr = strconv.ParseInt(parts[1], 10, 64)
			}
			if len(parts) != 3 || perr != nil || size < 0 {
				ch.Write([]byte("\x01scp: protocol error: bad mode\n"))
				return files
			}
			name := parts[2]
			if len(name) > maxSCPName {
				name = name[:maxSCPName]
			}
			ack()
			var buf bytes.Buffer
			_, err := io.CopyN(&buf, r, size)
			s.AddFile(name, buf.Bytes())
			files++
			if err != nil {
				return files
			}
			r.ReadByte()
			ack()
		case 'D', 'E', 'T':
			ack()
		default:
			return files
		}
	}
}

// SFTP v3, just enough for a client to put files: open, write and close are
// real, the rest answers plausibly or refuses. Version 3 is the one OpenSSH
// speaks, described in draft-ietf-secsh-filexfer-02; the packet type and
// status numbers below are from that draft.
const (
	fxpInit     = 1
	fxpVersion  = 2
	fxpOpen     = 3
	fxpClose    = 4
	fxpRead     = 5
	fxpWrite    = 6
	fxpLstat    = 7
	fxpFstat    = 8
	fxpSetstat  = 9
	fxpFsetstat = 10
	fxpOpendir  = 11
	fxpRemove   = 13
	fxpMkdir    = 14
	fxpRealpath = 16
	fxpStat     = 17
	fxpRename   = 18
	fxpStatus   = 101
	fxpHandle   = 102
	fxpName     = 104
	fxpAttrs    = 105

	fxOK            = 0
	fxEOF           = 1
	fxNoSuchFile    = 2
	fxPermission    = 3
	fxFailure       = 4
	fxOpUnsupported = 8

	fxfWrite = 0x02
)

type sftpFile struct {
	name string
	data []byte
}

// sftpReader decodes SFTP's big-endian fields. A short field sets bad rather
// than panicking, so one check after a run of reads covers them all.
type sftpReader struct {
	b   []byte
	bad bool
}

func (r *sftpReader) u32() uint32 {
	if len(r.b) < 4 {
		r.bad = true
		return 0
	}
	v := uint32(r.b[0])<<24 | uint32(r.b[1])<<16 | uint32(r.b[2])<<8 | uint32(r.b[3])
	r.b = r.b[4:]
	return v
}

func (r *sftpReader) u64() uint64 { return uint64(r.u32())<<32 | uint64(r.u32()) }

func (r *sftpReader) str() []byte {
	n := r.u32()
	if r.bad || uint64(n) > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

type sftpWriter []byte

func (w sftpWriter) u32(v uint32) sftpWriter {
	return append(w, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
func (w sftpWriter) u64(v uint64) sftpWriter { return w.u32(uint32(v >> 32)).u32(uint32(v)) }
func (w sftpWriter) str(s string) sftpWriter { return append(w.u32(uint32(len(s))), s...) }

// sftpServe runs the SFTP subsystem and returns the number of files kept.
// Open succeeds only for writing, so a client probing for files to download
// finds none; stat answers for directories the emulated shell knows, so
// clients that check the target directory before uploading carry on; and
// mutating calls (setstat, remove, mkdir, rename) report success without
// doing anything, because a refusal would make the uploader give up.
func sftpServe(s *Session, ch io.ReadWriter) int {
	r := bufio.NewReader(ch)
	handles := map[string]*sftpFile{}
	next, files := 0, 0
	defer func() {
		// A client that drops before CLOSE still handed over its bytes.
		for _, f := range handles {
			s.AddFile(f.name, f.data)
			files++
		}
	}()
	send := func(typ byte, w sftpWriter) {
		p := sftpWriter(nil).u32(uint32(len(w) + 1))
		p = append(p, typ)
		ch.Write(append(p, w...))
	}
	status := func(id, code uint32, msg string) {
		send(fxpStatus, sftpWriter(nil).u32(id).u32(code).str(msg).str(""))
	}
	// Attribute flag 0x04 is SSH_FILEXFER_ATTR_PERMISSIONS: a directory,
	// mode 0755, with no size or owner claimed.
	dirAttrs := sftpWriter(nil).u32(0x04).u32(0o40755)
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return files
		}
		n := uint32(hdr[0])<<24 | uint32(hdr[1])<<16 | uint32(hdr[2])<<8 | uint32(hdr[3])
		if n < 1 || n > maxSFTPPacket {
			return files
		}
		// The length is the client's claim; only bytes that arrive are held.
		var buf bytes.Buffer
		if got, err := io.CopyN(&buf, r, int64(n)); err != nil || got != int64(n) {
			return files
		}
		pkt := buf.Bytes()
		typ := pkt[0]
		in := &sftpReader{b: pkt[1:]}
		if typ == fxpInit {
			send(fxpVersion, sftpWriter(nil).u32(3))
			continue
		}
		id := in.u32()
		if in.bad {
			return files
		}
		switch typ {
		case fxpOpen:
			name := string(in.str())
			flags := in.u32()
			switch {
			case in.bad:
				status(id, fxFailure, "Failure")
			case flags&fxfWrite == 0:
				status(id, fxNoSuchFile, "No such file")
			case len(handles) >= maxSFTPHandles:
				status(id, fxFailure, "Failure")
			default:
				next++
				h := strconv.Itoa(next)
				handles[h] = &sftpFile{name: name}
				send(fxpHandle, sftpWriter(nil).u32(id).str(h))
			}
		case fxpWrite:
			f := handles[string(in.str())]
			off := in.u64()
			data := in.str()
			end := off + uint64(len(data))
			// Only bytes that arrived may grow a file: an offset past the
			// end would make the client's number, not its data, decide how
			// much we allocate. Clients write sequentially, so nothing real
			// is refused.
			if in.bad || f == nil || off > uint64(len(f.data)) || end > uint64(DefaultLimits.MaxBytes) {
				status(id, fxFailure, "Failure")
				continue
			}
			if grow := int(end) - len(f.data); grow > 0 {
				f.data = append(f.data, make([]byte, grow)...)
			}
			copy(f.data[off:], data)
			status(id, fxOK, "Success")
		case fxpClose:
			h := string(in.str())
			if f := handles[h]; f != nil {
				s.AddFile(f.name, f.data)
				files++
				delete(handles, h)
			}
			status(id, fxOK, "Success")
		case fxpRealpath:
			p := string(in.str())
			if !strings.HasPrefix(p, "/") {
				p = "/root/" + p
			}
			p = filepath.ToSlash(filepath.Clean(p))
			send(fxpName, sftpWriter(nil).u32(id).u32(1).str(p).str(p).u32(0))
		case fxpStat, fxpLstat:
			if shell.IsDir(string(in.str())) {
				send(fxpAttrs, append(sftpWriter(nil).u32(id), dirAttrs...))
			} else {
				status(id, fxNoSuchFile, "No such file")
			}
		case fxpFstat:
			f := handles[string(in.str())]
			if f == nil {
				status(id, fxFailure, "Failure")
				continue
			}
			// Flags 0x05 are SIZE and PERMISSIONS: the bytes received so
			// far as a regular file, mode 0644.
			send(fxpAttrs, sftpWriter(nil).u32(id).u32(0x05).u64(uint64(len(f.data))).u32(0o100644))
		case fxpSetstat, fxpFsetstat, fxpRemove, fxpMkdir, fxpRename:
			status(id, fxOK, "Success")
		case fxpRead:
			status(id, fxEOF, "End of file")
		case fxpOpendir:
			status(id, fxPermission, "Permission denied")
		default:
			status(id, fxOpUnsupported, "Operation unsupported")
		}
	}
}
