package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func startSMTP(t *testing.T, persona string) (string, func() *Session) {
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
		done <- Serve(context.Background(), persona, c, 25)
	}()
	return l.Addr().String(), func() *Session {
		select {
		case s := <-done:
			if s == nil {
				t.Fatal("no session")
			}
			return s
		case <-time.After(10 * time.Second):
			t.Fatal("smtp session still running")
		}
		return nil
	}
}

func fileNamed(s *Session, name string) []byte {
	for _, f := range s.files {
		if f.name == name {
			return f.data
		}
	}
	return nil
}

func TestSMTPEHLOThenAuthThenData(t *testing.T) {
	addr, wait := startSMTP(t, "smtp")
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Hello("scanner.example"); err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{"PIPELINING", "SIZE", "STARTTLS", "AUTH", "8BITMIME"} {
		if ok, _ := c.Extension(ext); !ok {
			t.Errorf("EHLO lacks %s", ext)
		}
	}
	// Two failures then success on the 3rd attempt, over raw commands so the
	// client's TLS-only PLAIN refusal does not apply.
	for i, want := range []int{535, 535, 235} {
		code, msg, err := authCmd(c, "AUTH PLAIN", "\x00admin\x00pw"+fmt.Sprint(i))
		if err != nil || code != want {
			t.Fatalf("attempt %d: %d %q %v, want %d", i+1, code, msg, err, want)
		}
	}
	if err := c.Mail("a@evil.example"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("victim@other.example"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, "Subject: hi\r\n\r\n.dot line\r\nbody\r\n")
	if err := w.Close(); err != nil {
		t.Fatalf("data close: %v", err)
	}
	c.Quit()
	s := wait()
	eml := fileNamed(s, "message-1.eml")
	if !strings.Contains(string(eml), "Subject: hi") || !strings.Contains(string(eml), "\r\n.dot line\r\n") {
		t.Errorf("message not stored unstuffed: %q", eml)
	}
	a := s.Attack(&net.TCPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 1}, time.Now(), "pro", t.TempDir())
	if a.Credentials == nil || a.Credentials.Username != "admin" || a.Credentials.Password != "pw2" {
		t.Errorf("credentials: %+v", a.Credentials)
	}
	if a.AttackType != "smtp_spam" {
		t.Errorf("attack type %q", a.AttackType)
	}
	if strings.Contains(strings.ToLower(a.BannerSent), "tarpit") || !strings.HasPrefix(a.BannerSent, "220 "+smtpHost()+" ") || !strings.Contains(a.BannerSent, "ESMTP Postfix (Ubuntu)") {
		t.Errorf("banner %q", a.BannerSent)
	}
}

func authCmd(c *smtp.Client, cmd, payload string) (int, string, error) {
	enc := base64Enc(payload)
	id, err := c.Text.Cmd("%s %s", cmd, enc)
	if err != nil {
		return 0, "", err
	}
	c.Text.StartResponse(id)
	defer c.Text.EndResponse(id)
	code, msg, err := c.Text.ReadResponse(-1)
	if err != nil && code == 0 {
		return 0, "", err
	}
	return code, msg, nil
}

func TestSMTPLoginMechanism(t *testing.T) {
	addr, wait := startSMTP(t, "smtp")
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	br.ReadString('\n')
	fmt.Fprintf(c, "EHLO x\r\nAUTH LOGIN\r\n")
	for i := 0; i < 20; i++ {
		l, _ := br.ReadString('\n')
		if strings.HasPrefix(l, "334 VXNlcm5hbWU6") {
			break
		}
	}
	fmt.Fprintf(c, "%s\r\n", base64Enc("bob"))
	if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "334 UGFzc3dvcmQ6") {
		t.Fatalf("got %q", l)
	}
	fmt.Fprintf(c, "%s\r\nQUIT\r\n", base64Enc("hunter2"))
	if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "535 5.7.8") {
		t.Fatalf("got %q", l)
	}
	s := wait()
	a := s.Attack(&net.TCPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 1}, time.Now(), "pro", t.TempDir())
	if a.Credentials == nil || a.Credentials.Username != "bob" || a.Credentials.Password != "hunter2" {
		t.Errorf("credentials %+v", a.Credentials)
	}
	if a.AttackType != "smtp_auth_bruteforce" {
		t.Errorf("type %q", a.AttackType)
	}
}

func TestSMTPStartTLS(t *testing.T) {
	addr, wait := startSMTP(t, "smtp")
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		t.Error("STARTTLS offered again inside TLS")
	}
	if err := c.Mail("a@x.example"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("b@relay.example"); err != nil {
		t.Fatal(err)
	}
	w, _ := c.Data()
	io.WriteString(w, "Subject: secret-in-tls\r\n\r\nbody\r\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Quit(); err != nil {
		t.Errorf("QUIT after STARTTLS: %v", err)
	}
	s := wait()
	if !strings.Contains(string(fileNamed(s, "message-1.eml")), "secret-in-tls") {
		t.Error("message over STARTTLS not stored")
	}
	if !strings.Contains(string(fileNamed(s, "decrypted-smtp.txt")), "RCPT TO:<b@relay.example>") {
		t.Error("decrypted commands not kept")
	}
	for _, e := range s.Transcript() {
		if e.Inbound && strings.Contains(string(e.Data), "secret-in-tls") {
			t.Error("plaintext in the wire transcript after TLS")
		}
	}
}

func TestSMTPSImplicitTLS(t *testing.T) {
	addr, wait := startSMTP(t, "smtps")
	tc, err := tls.Dial("tcp4", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := smtp.NewClient(tc, "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Hello("x"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		t.Error("STARTTLS offered on implicit TLS")
	}
	c.Quit()
	wait()
}

func TestSMTPPipelinedCommands(t *testing.T) {
	addr, wait := startSMTP(t, "smtp")
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "EHLO bot\r\nMAIL FROM:<a@b.example>\r\nRCPT TO:<c@d.example>\r\nDATA\r\nSubject: x\r\n\r\nbody\r\n.\r\nQUIT\r\n")
	c.(*net.TCPConn).CloseWrite()
	out, _ := io.ReadAll(c)
	lines := strings.Split(strings.TrimSpace(string(out)), "\r\n")
	var codes []string
	for _, l := range lines {
		if len(l) >= 4 && l[3] == ' ' {
			codes = append(codes, l[:3])
		}
	}
	want := "220 250 250 250 354 250 221"
	if strings.Join(codes, " ") != want {
		t.Fatalf("codes %v, want %s\n%s", codes, want, out)
	}
	if !strings.Contains(string(out), "250 2.0.0 Ok: queued as ") {
		t.Errorf("no queue id: %s", out)
	}
	s := wait()
	if len(fileNamed(s, "message-1.eml")) == 0 {
		t.Error("message not stored")
	}
}

func TestSMTPRelayAttemptAndMidDataDisconnect(t *testing.T) {
	addr, wait := startSMTP(t, "smtp")
	c, _ := net.Dial("tcp4", addr)
	io.WriteString(c, "EHLO a\r\nMAIL FROM:<a@b.example>\r\nRCPT TO:<c@elsewhere.example>\r\n")
	time.Sleep(200 * time.Millisecond)
	c.Close()
	s := wait()
	a := s.Attack(&net.TCPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 1}, time.Now(), "pro", t.TempDir())
	if a.AttackType != "smtp_relay_attempt" {
		t.Errorf("type %q", a.AttackType)
	}

	addr, wait = startSMTP(t, "smtp")
	c, _ = net.Dial("tcp4", addr)
	io.WriteString(c, "EHLO a\r\nMAIL FROM:<a@b.example>\r\nRCPT TO:<c@d.example>\r\nDATA\r\nSubject: partial\r\n")
	time.Sleep(200 * time.Millisecond)
	c.Close()
	s = wait()
	if !strings.Contains(string(fileNamed(s, "message-1.eml")), "partial") {
		t.Error("partial message lost")
	}
}

func TestSMTPOversizeDataIs552(t *testing.T) {
	addr, wait := startSMTP(t, "smtp")
	c, _ := net.Dial("tcp4", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	br.ReadString('\n')
	io.WriteString(c, "MAIL FROM:<a@b.example>\r\nRCPT TO:<c@d.example>\r\nDATA\r\n")
	for i := 0; i < 3; i++ {
		br.ReadString('\n')
	}
	go func() {
		line := strings.Repeat("A", 1000) + "\r\n"
		for i := 0; i < 8340; i++ {
			if _, err := io.WriteString(c, line); err != nil {
				return
			}
		}
		io.WriteString(c, ".\r\n")
	}()
	l, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(l, "552 ") {
		t.Fatalf("got %q %v", l, err)
	}
	c.Close()
	s := wait()
	var total int
	for _, f := range s.files {
		total += len(f.data)
	}
	if int64(total) > s.lim.MaxBytes {
		t.Errorf("stored %d", total)
	}
}

func TestSMTPFloodIsBounded(t *testing.T) {
	addr, wait := startSMTP(t, "smtp")
	c, _ := net.Dial("tcp4", addr)
	c.SetDeadline(time.Now().Add(20 * time.Second))
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	go func() {
		defer c.(*net.TCPConn).CloseWrite()
		junk := []byte(strings.Repeat("X", 65536))
		for i := 0; i < 160; i++ {
			if _, err := c.Write(junk); err != nil {
				return
			}
		}
	}()
	out, _ := io.ReadAll(c)
	if len(out) > 1<<20 {
		t.Errorf("amplified %d bytes of output", len(out))
	}
	wait()
	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&after)
	if after.HeapAlloc > before.HeapAlloc+40<<20 {
		t.Errorf("heap grew %d", after.HeapAlloc-before.HeapAlloc)
	}
}

func base64Enc(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestSMTPJunkLinesAreCappedAndBareAuthSurvives(t *testing.T) {
	addr, wait := startSMTP(t, "smtp")
	c, _ := net.Dial("tcp4", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() {
		io.WriteString(c, "AUTH\r\nAUTH \r\nETRN x\r\nAUTH PLAIN "+base64Enc("z\x00u\x00pa\x00ss")+"\r\n")
		junk := strings.Repeat("x\r\n", 4096)
		for i := 0; i < 200; i++ {
			if _, err := io.WriteString(c, junk); err != nil {
				return
			}
		}
	}()
	out, _ := io.ReadAll(c)
	if len(out) > 4096 {
		t.Errorf("%d bytes out for ~2.4 MB of junk", len(out))
	}
	if !strings.Contains(string(out), "501 5.5.4 Syntax: AUTH mechanism") || !strings.Contains(string(out), "421 4.7.0 Error: too many errors") || !strings.Contains(string(out), "554 5.7.1") {
		t.Errorf("replies: %q", out)
	}
	s := wait()
	if s.creds[0].Password != "pa\x00ss" {
		t.Errorf("password with NUL: %q", s.creds[0].Password)
	}
}

func smtpFlood(t *testing.T, cmd string, want string) {
	addr, wait := startSMTP(t, "smtp")
	c, _ := net.Dial("tcp4", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() {
		chunk := strings.Repeat(cmd, 4096)
		for i := 0; i < 100; i++ {
			if _, err := io.WriteString(c, chunk); err != nil {
				return
			}
		}
	}()
	out, _ := io.ReadAll(c)
	if len(out) > 64<<10 {
		t.Errorf("%q flood: %d bytes out", cmd, len(out))
	}
	if !strings.Contains(string(out), want) {
		t.Errorf("%q flood: no %q at the end", cmd, want)
	}
	wait()
}

func TestSMTPNoopFloodIsCapped(t *testing.T) {
	smtpFlood(t, "NOOP\r\n", "421 4.7.0 Error: too many commands")
}

func TestSMTPEtrnFloodIsCapped(t *testing.T) {
	smtpFlood(t, "ETRN x\r\n", "421 4.7.0 Error: too many errors")
}
