package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "service-test")
	if err != nil {
		panic(err)
	}
	// Never touch the real config directory from tests.
	hostKeyPath = func() string { return filepath.Join(dir, "data", "ssh_host_ed25519") }
	tlsCertPath = func() string { return filepath.Join(dir, "data", "https_selfsigned.pem") }
	hostnamePath = func() string { return filepath.Join(dir, "data", "hostname") }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// startSSH serves one connection with the ssh persona and returns its address
// and a func that waits for the session to end.
func startSSH(t *testing.T) (string, func() *Session) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *Session, 1)
	go func() {
		defer l.Close()
		c, err := l.Accept()
		if err != nil {
			done <- nil
			return
		}
		done <- Serve(context.Background(), "ssh", c, 22)
	}()
	return l.Addr().String(), func() *Session {
		t.Helper()
		select {
		case s := <-done:
			if s == nil {
				t.Fatal("no session")
			}
			return s
		case <-time.After(5 * time.Second):
			t.Fatal("ssh session still running")
		}
		return nil
	}
}

func passwords(user string, pw ...string) *ssh.ClientConfig {
	i := 0
	return &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) {
			p := pw[min(i, len(pw)-1)]
			i++
			return p, nil
		}), len(pw))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
}

func login(t *testing.T, addr string) *ssh.Client {
	t.Helper()
	c, err := ssh.Dial("tcp4", addr, passwords("root", "a", "b", "c"))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return c
}

func TestSSHCapturesPasswordsAndLetsInOnThird(t *testing.T) {
	t.Run("two attempts stay out", func(t *testing.T) {
		addr, wait := startSSH(t)
		start := time.Now()
		if c, err := ssh.Dial("tcp4", addr, passwords("root", "1", "2")); err == nil {
			c.Close()
			t.Fatal("login succeeded on the second attempt")
		}
		a := wait().Attack(testRemote, start, "pro", "")
		if a.AttackType != "ssh_bruteforce" || len(a.Commands) != 2 {
			t.Fatalf("type %q commands %q", a.AttackType, a.Commands)
		}
	})

	addr, wait := startSSH(t)
	start := time.Now()
	c, err := ssh.Dial("tcp4", addr, passwords("root", "1", "2", "3"))
	if err != nil {
		t.Fatalf("third attempt refused: %v", err)
	}
	if v := string(c.ServerVersion()); v != "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4" {
		t.Fatalf("server version %q", v)
	}
	c.Close()
	a := wait().Attack(testRemote, start, "pro", "")

	var logins []string
	for _, cmd := range a.Commands {
		if strings.HasPrefix(cmd, "login ") {
			logins = append(logins, cmd)
		}
	}
	if strings.Join(logins, "|") != "login root:1|login root:2|login root:3" {
		t.Fatalf("logins %q", logins)
	}
	if a.Credentials == nil || a.Credentials.Password != "3" || a.AttackType != "ssh_session" {
		t.Fatalf("credentials %+v type %q", a.Credentials, a.AttackType)
	}

	info, err := os.Stat(hostKeyPath())
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("host key %v %v", info, err)
	}
}

func TestSSHPublicKeyNeverAccepted(t *testing.T) {
	addr, wait := startSSH(t)
	signer, err := ssh.NewSignerFromKey(mustEd25519(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey()}
	if c, err := ssh.Dial("tcp4", addr, cfg); err == nil {
		c.Close()
		t.Fatal("public key accepted")
	}
	a := wait().Attack(testRemote, time.Now(), "pro", "")
	want := "publickey root " + ssh.FingerprintSHA256(signer.PublicKey())
	if len(a.Commands) == 0 || a.Commands[0] != want {
		t.Fatalf("commands %q want %q", a.Commands, want)
	}
}

func TestSSHScpUploadCaptured(t *testing.T) {
	addr, wait := startSSH(t)
	c := login(t, addr)
	sess, _ := c.NewSession()
	in, _ := sess.StdinPipe()
	outPipe, _ := sess.StdoutPipe()
	out := bufio.NewReader(outPipe)
	if err := sess.Start("scp -t /tmp/"); err != nil {
		t.Fatal(err)
	}
	ack := func() {
		t.Helper()
		if b, err := out.ReadByte(); err != nil || b != 0 {
			t.Fatalf("scp ack %v %v", b, err)
		}
	}
	data := make([]byte, 3<<20)
	rand.Read(data)
	ack()
	fmt.Fprintf(in, "C0755 %d payload.bin\n", len(data))
	ack()
	in.Write(data)
	in.Write([]byte{0})
	ack()
	in.Close()
	sess.Wait()
	c.Close()

	dir := t.TempDir()
	a := wait().Attack(testRemote, time.Now(), "pro", dir)
	if len(a.Files) != 2 || a.Files[1].Name != "payload.bin" || a.Files[1].Path == "" {
		t.Fatalf("files %+v", a.Files)
	}
	sum := sha256.Sum256(data)
	onDisk, err := os.ReadFile(a.Files[1].Path)
	if err != nil || sha256.Sum256(onDisk) != sum || a.Files[1].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("spilled file differs (err %v)", err)
	}
	if a.AttackType != "ssh_dropper" {
		t.Fatalf("type %q", a.AttackType)
	}
}

type sftpConn struct {
	t    *testing.T
	sess *ssh.Session
	in   io.WriteCloser
	out  io.Reader
}

func openSFTP(t *testing.T, c *ssh.Client) *sftpConn {
	t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := sess.StdinPipe()
	out, _ := sess.StdoutPipe()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	return &sftpConn{t, sess, in, out}
}

func (s *sftpConn) send(typ byte, body ...[]byte) {
	p := []byte{typ}
	for _, b := range body {
		p = append(p, b...)
	}
	binary.Write(s.in, binary.BigEndian, uint32(len(p)))
	s.in.Write(p)
}

func (s *sftpConn) recv() (byte, []byte) {
	s.t.Helper()
	var n uint32
	if err := binary.Read(s.out, binary.BigEndian, &n); err != nil {
		s.t.Fatalf("sftp read: %v", err)
	}
	p := make([]byte, n)
	io.ReadFull(s.out, p)
	return p[0], p[1:]
}

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func str(s string) []byte { return append(u32(uint32(len(s))), s...) }
func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// openFile runs INIT and OPEN for writing and returns the handle.
func (s *sftpConn) openFile(name string) string {
	s.t.Helper()
	s.send(1, u32(3))
	if typ, _ := s.recv(); typ != 2 {
		s.t.Fatalf("version reply %d", typ)
	}
	s.send(3, u32(1), str(name), u32(0x02|0x08|0x10), u32(0))
	typ, body := s.recv()
	if typ != 102 {
		s.t.Fatalf("open reply %d", typ)
	}
	return string(body[8:])
}

func TestSSHSftpUploadCaptured(t *testing.T) {
	addr, wait := startSSH(t)
	c := login(t, addr)
	sf := openSFTP(t, c)
	send, recv, in, sess := sf.send, sf.recv, sf.in, sf.sess
	handle := sf.openFile("/tmp/kit.sh")
	send(6, u32(2), str(handle), u64(0), str("#!/bin/sh\n"))
	if typ, body := recv(); typ != 101 || binary.BigEndian.Uint32(body[4:]) != 0 {
		t.Fatalf("write reply %d % x", typ, body)
	}
	send(6, u32(3), str(handle), u64(1<<40), str("x"))
	if typ, body := recv(); typ != 101 || binary.BigEndian.Uint32(body[4:]) == 0 {
		t.Fatalf("a write far past the cap must fail, got %d % x", typ, body)
	}
	send(4, u32(4), str(handle))
	recv()
	in.Close()
	sess.Close()
	c.Close()

	a := wait().Attack(testRemote, time.Now(), "pro", "")
	if len(a.Files) != 2 || a.Files[1].Name != "/tmp/kit.sh" || string(a.FileData[1]) != "#!/bin/sh\n" {
		t.Fatalf("files %+v data %q", a.Files, a.FileData[1])
	}
}

func TestSSHForwardingRefused(t *testing.T) {
	addr, wait := startSSH(t)
	c := login(t, addr)
	if conn, err := c.Dial("tcp", "10.0.0.1:3306"); err == nil {
		conn.Close()
		t.Fatal("direct-tcpip was accepted")
	}
	c.Close()
	s := wait()
	if d := s.Destinations(); len(d) != 1 || d[0] != "10.0.0.1:3306" {
		t.Fatalf("destinations %v", d)
	}
}

// countConn tracks how many connections a handler is reading at once,
// independently of the registry's own counter.
type countConn struct {
	net.Conn
	live, peak *atomic.Int32
	started    atomic.Bool
	closed     atomic.Bool
}

func (c *countConn) Read(p []byte) (int, error) {
	if c.started.CompareAndSwap(false, true) {
		n := c.live.Add(1)
		for {
			pk := c.peak.Load()
			if n <= pk || c.peak.CompareAndSwap(pk, n) {
				break
			}
		}
	}
	return c.Conn.Read(p)
}

func (c *countConn) Close() error {
	if c.closed.CompareAndSwap(false, true) && c.started.Load() {
		c.live.Add(-1)
	}
	return c.Conn.Close()
}

func TestSSHHandshakeFloodBounded(t *testing.T) {
	if _, err := sshHostKey(); err != nil {
		t.Fatal(err)
	}
	base := runtime.NumGoroutine()

	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	var live, peak, regPeak atomic.Int32
	var served sync.WaitGroup
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			served.Add(1)
			go func() {
				defer served.Done()
				Serve(context.Background(), "ssh", &countConn{Conn: c, live: &live, peak: &peak}, 22)
			}()
		}
	}()
	sample := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-sample:
				return
			default:
			}
			if n := activeSessions("ssh"); n > regPeak.Load() {
				regPeak.Store(n)
			}
			runtime.Gosched()
		}
	}()

	// Deterministic part: 250 silent holders, exactly 200 get a banner and
	// the rest are closed without one.
	holders := make([]net.Conn, 250)
	for i := range holders {
		if holders[i], err = net.Dial("tcp4", addr); err != nil {
			t.Fatal(err)
		}
	}
	banners, refused := 0, 0
	for _, h := range holders {
		h.SetReadDeadline(time.Now().Add(3 * time.Second))
		line, err := bufio.NewReader(h).ReadString('\n')
		switch {
		case strings.HasPrefix(line, "SSH-2.0-"):
			banners++
		case err == io.EOF && line == "":
			refused++
		default:
			t.Fatalf("holder got %q %v", line, err)
		}
	}
	if banners != maxSessionsPerService || refused != len(holders)-maxSessionsPerService {
		t.Fatalf("banners %d refused %d", banners, refused)
	}
	for _, h := range holders {
		h.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for activeSessions("ssh") != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// The flood: 1000 concurrent handshakes that each give up after 50ms.
	peak.Store(0)
	regPeak.Store(0)
	var clients sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < 1000; i++ {
		clients.Add(1)
		go func() {
			defer clients.Done()
			<-gate
			c, err := net.DialTimeout("tcp4", addr, 50*time.Millisecond)
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(50 * time.Millisecond))
			if sc, _, _, err := ssh.NewClientConn(c, addr, passwords("root", "x")); err == nil {
				sc.Close()
			}
			c.Close()
		}()
	}
	close(gate)
	clients.Wait()
	l.Close()

	finished := make(chan struct{})
	go func() { served.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatalf("sessions still running 5s after the flood (%d active)", activeSessions("ssh"))
	}
	close(sample)
	<-sampled

	if p := peak.Load(); p > maxSessionsPerService || p == 0 {
		t.Fatalf("handlers reading at once peaked at %d", p)
	}
	if p := regPeak.Load(); p > maxSessionsPerService {
		t.Fatalf("active sessions peaked at %d", p)
	}
	deadline = time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base+2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > base+2 {
		buf := make([]byte, 1<<20)
		t.Fatalf("goroutines %d, baseline %d\n%s", n, base, buf[:runtime.Stack(buf, true)])
	}
	t.Logf("flood: peak handlers %d, peak active %d, goroutines %d (baseline %d)", peak.Load(), regPeak.Load(), runtime.NumGoroutine(), base)
}

func TestServeUnknownPersonaLeavesConnAlone(t *testing.T) {
	client, srv := net.Pipe()
	defer client.Close()
	if s := Serve(context.Background(), "no_such_persona", srv, 1); s != nil {
		t.Fatal("unknown persona served")
	}
	go client.Write([]byte("x"))
	srv.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := srv.Read(make([]byte, 1)); err != nil {
		t.Fatalf("conn was touched: %v", err)
	}
}

func mustEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSSHSftpSparseWritesBounded(t *testing.T) {
	addr, wait := startSSH(t)
	c := login(t, addr)
	for i := 0; i < maxSSHChannels; i++ {
		sf := openSFTP(t, c)
		h := sf.openFile(fmt.Sprintf("/tmp/s%d", i))
		sf.send(6, u32(2), str(h), u64(uint64(DefaultLimits.MaxBytes-1)), str("x"))
		sf.recv()
		sf.send(4, u32(3), str(h))
		sf.recv()
		sf.in.Close()
		sf.sess.Close()
	}
	c.Close()
	a := wait().Attack(testRemote, time.Now(), "pro", t.TempDir())
	var total int64
	for _, f := range a.Files[1:] {
		total += f.Size
	}
	if total > DefaultLimits.MaxBytes {
		t.Fatalf("recorded %d file bytes from %d one-byte writes, budget %d", total, maxSSHChannels, DefaultLimits.MaxBytes)
	}
}

func TestSSHExecExitStatus(t *testing.T) {
	addr, wait := startSSH(t)
	c := login(t, addr)
	sess, _ := c.NewSession()
	err := sess.Run("nosuchtool")
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 127 {
		t.Fatalf("exit %v", err)
	}
	c.Close()
	wait()
}

func TestSSHKeyboardInteractive(t *testing.T) {
	addr, wait := startSSH(t)
	i := 0
	cfg := &ssh.ClientConfig{
		User: "admin",
		Auth: []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.KeyboardInteractive(
			func(user, instr string, q []string, echos []bool) ([]string, error) {
				i++
				return []string{fmt.Sprintf("pw%d", i)}, nil
			}), 5)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	c, err := ssh.Dial("tcp4", addr, cfg)
	if err != nil {
		t.Fatalf("keyboard-interactive refused: %v", err)
	}
	c.Close()
	a := wait().Attack(testRemote, time.Now(), "pro", "")
	if strings.Join(a.Commands, "|") != "login admin:pw1|login admin:pw2|login admin:pw3" {
		t.Fatalf("commands %q", a.Commands)
	}
}

func TestSSHPtyAfterShell(t *testing.T) {
	addr, wait := startSSH(t)
	c := login(t, addr)
	sess, _ := c.NewSession()
	in, _ := sess.StdinPipe()
	sess.Stdout = io.Discard
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{})
	in.Write([]byte("exit\n"))
	sess.Wait()
	c.Close()
	wait()
}

func TestSSHHostKeyReusedAndReplaced(t *testing.T) {
	reset := func() {
		hostKeyMu.Lock()
		hostKey = nil
		hostKeyMu.Unlock()
	}
	first, err := sshHostKey()
	if err != nil {
		t.Fatal(err)
	}
	reset()
	again, err := sshHostKey()
	if err != nil || !bytes.Equal(first.PublicKey().Marshal(), again.PublicKey().Marshal()) {
		t.Fatalf("host key changed across a reload (err %v)", err)
	}

	if err := os.WriteFile(hostKeyPath(), []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(hostKeyPath(), 0o644)
	reset()
	t.Cleanup(reset)
	if _, err := sshHostKey(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(hostKeyPath()); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("replaced host key mode %v %v", info.Mode(), err)
	}
}
