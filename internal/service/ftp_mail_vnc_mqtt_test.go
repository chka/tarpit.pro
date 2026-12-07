package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func colStart(t *testing.T, persona string, port int) (string, func() *Session) {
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
		done <- Serve(context.Background(), persona, c, port)
	}()
	return l.Addr().String(), func() *Session {
		select {
		case s := <-done:
			if s == nil {
				t.Fatal("no session")
			}
			return s
		case <-time.After(10 * time.Second):
			t.Fatal("session still running")
		}
		return nil
	}
}

func colDial(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return c, bufio.NewReader(c)
}

func colHas(s *Session, want string) bool {
	for _, c := range s.commands {
		if strings.Contains(c, want) {
			return true
		}
	}
	return false
}

func colLine(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	l, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(l, "\r\n")
}

func TestFTPStorCaptured(t *testing.T) {
	addr, wait := colStart(t, "ftp", 21)
	c, br := colDial(t, addr)
	if l := colLine(t, br); l != "220 (vsFTPd 3.0.5)" {
		t.Fatalf("banner %q", l)
	}
	cmd := func(s string) string { fmt.Fprintf(c, "%s\r\n", s); return colLine(t, br) }
	for i, want := range []string{"530", "530", "230"} {
		cmd("USER root")
		if got := cmd(fmt.Sprintf("PASS pw%d", i)); !strings.HasPrefix(got, want) {
			t.Fatalf("attempt %d: %q", i, got)
		}
	}
	if got := cmd("PASV"); !strings.HasPrefix(got, "227") {
		t.Fatal(got)
	}
	pasv := func() string {
		r := cmd("PASV")
		i, j := strings.Index(r, "("), strings.Index(r, ")")
		var a, b, c2, d, p1, p2 int
		fmt.Sscanf(r[i+1:j], "%d,%d,%d,%d,%d,%d", &a, &b, &c2, &d, &p1, &p2)
		return fmt.Sprintf("%d.%d.%d.%d:%d", a, b, c2, d, p1<<8|p2)
	}
	d, err := net.Dial("tcp", pasv())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "LIST\r\n")
	if l := colLine(t, br); !strings.HasPrefix(l, "150") {
		t.Fatal(l)
	}
	out, _ := io.ReadAll(d)
	if !bytes.Contains(out, []byte("db_dump_2025.sql")) {
		t.Fatalf("listing %q", out)
	}
	if l := colLine(t, br); !strings.HasPrefix(l, "226") {
		t.Fatal(l)
	}
	d, err = net.Dial("tcp", pasv())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "STOR shell.sh\r\n")
	if l := colLine(t, br); !strings.HasPrefix(l, "150") {
		t.Fatal(l)
	}
	d.Write([]byte("#!/bin/sh\nid\n"))
	d.Close()
	if l := colLine(t, br); !strings.HasPrefix(l, "226") {
		t.Fatal(l)
	}
	if l := cmd("RETR db_dump_2025.sql"); !strings.HasPrefix(l, "550") {
		t.Fatal(l)
	}
	if l := cmd("PORT 10,0,0,1,0,80"); !strings.HasPrefix(l, "200") {
		t.Fatal(l)
	}
	if l := cmd("LIST"); !strings.HasPrefix(l, "425") {
		t.Fatal(l)
	}
	cmd("QUIT")
	s := wait()
	if string(fileNamed(s, "shell.sh")) != "#!/bin/sh\nid\n" {
		t.Fatalf("files %+v", s.files)
	}
	if s.attackType != "ftp_upload" || len(s.dests) != 1 || s.dests[0] != "10.0.0.1:80" {
		t.Fatalf("type %q dests %v", s.attackType, s.dests)
	}
}

func TestFTPPasvRejectsOtherAddr(t *testing.T) {
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer l.Close()
	st := &ftpState{}
	st.client = netip.MustParseAddr("10.9.9.9")
	st.pasv = l
	go func() {
		c, err := net.Dial("tcp", l.Addr().String())
		if err == nil {
			defer c.Close()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	l.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	if c := st.accept(); c != nil {
		t.Fatal("accepted a foreign client")
	}
}

func TestIMAPLoginRecorded(t *testing.T) {
	addr, wait := colStart(t, "imap", 143)
	c, br := colDial(t, addr)
	if l := colLine(t, br); !strings.Contains(l, "Dovecot") || !strings.Contains(l, "STARTTLS") {
		t.Fatal(l)
	}
	fmt.Fprint(c, "a1 LOGIN admin \"p w\"\r\na2 AUTHENTICATE PLAIN AGJvYgBzZWNyZXQ=\r\na3 LOGIN {4}\r\n")
	if l := colLine(t, br); !strings.Contains(l, "NO") {
		t.Fatal(l)
	}
	if l := colLine(t, br); !strings.Contains(l, "NO") {
		t.Fatal(l)
	}
	if l := colLine(t, br); !strings.HasPrefix(l, "+") {
		t.Fatal(l)
	}
	fmt.Fprint(c, "root pass\r\na4 LOGOUT\r\n")
	io.Copy(io.Discard, br)
	s := wait()
	if len(s.creds) != 3 || s.creds[0].Password != "p w" || s.creds[1].Username != "bob" || s.creds[2].Username != "root" {
		t.Fatalf("creds %+v", s.creds)
	}
	if s.attackType != "mail_bruteforce" {
		t.Fatal(s.attackType)
	}
}

func TestPOP3StlsThenUser(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	old := tlsCertPath
	tlsCertPath = func() string { return t.TempDir() + "/c.pem" }
	tlsCert = nil
	// The cached certificate points at a temp dir that is about to go;
	// leaving it would make later tests skip writing the real path.
	defer func() { tlsCertPath, tlsCert = old, nil }()
	addr, wait := colStart(t, "pop3", 110)
	c, br := colDial(t, addr)
	colLine(t, br)
	fmt.Fprint(c, "CAPA\r\n")
	sawSTLS := false
	for {
		l := colLine(t, br)
		if l == "STLS" {
			sawSTLS = true
		}
		if l == "." {
			break
		}
	}
	if !sawSTLS {
		t.Fatal("no STLS")
	}
	fmt.Fprint(c, "STLS\r\n")
	if l := colLine(t, br); !strings.HasPrefix(l, "+OK") {
		t.Fatal(l)
	}
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	tb := bufio.NewReader(tc)
	fmt.Fprint(tc, "USER mail\r\nPASS hunter2\r\nQUIT\r\n")
	var got []string
	for i := 0; i < 3; i++ {
		l, _ := tb.ReadString('\n')
		got = append(got, strings.TrimSpace(l))
	}
	if got[0] != "+OK" || !strings.HasPrefix(got[1], "-ERR") {
		t.Fatalf("%v", got)
	}
	s := wait()
	if len(s.creds) != 1 || s.creds[0].Password != "hunter2" || s.attackType != "mail_bruteforce" {
		t.Fatalf("%+v %q", s.creds, s.attackType)
	}
	if !bytes.Contains(fileNamed(s, "decrypted-pop3.txt"), []byte("hunter2")) {
		t.Fatal("no decrypted capture")
	}
}

func TestVNCChallengeRecorded(t *testing.T) {
	addr, wait := colStart(t, "vnc", 5900)
	c, _ := colDial(t, addr)
	b := make([]byte, 12)
	io.ReadFull(c, b)
	if string(b) != "RFB 003.008\n" {
		t.Fatalf("%q", b)
	}
	c.Write([]byte("RFB 003.008\n"))
	sec := make([]byte, 2)
	io.ReadFull(c, sec)
	if sec[0] != 1 || sec[1] != 2 {
		t.Fatalf("%v", sec)
	}
	c.Write([]byte{2})
	chal := make([]byte, 16)
	io.ReadFull(c, chal)
	resp := bytes.Repeat([]byte{0xab}, 16)
	c.Write(resp)
	res := make([]byte, 4)
	io.ReadFull(c, res)
	if res[3] != 1 {
		t.Fatalf("%v", res)
	}
	s := wait()
	want := "vnc_des " + hex.EncodeToString(chal) + ":" + hex.EncodeToString(resp)
	if !colHas(s, want) || s.attackType != "vnc_auth" {
		t.Fatalf("%v %q", s.commands, s.attackType)
	}
}

func TestMQTTConnectPublish(t *testing.T) {
	addr, wait := colStart(t, "mqtt", 1883)
	c, br := colDial(t, addr)
	str := func(s string) []byte { return append([]byte{byte(len(s) >> 8), byte(len(s))}, s...) }
	pkt := func(h byte, body []byte) []byte { return append([]byte{h, byte(len(body))}, body...) }
	conn := append(str("MQTT"), 4, 0xc2, 0, 60)
	conn = append(conn, str("cid1")...)
	conn = append(conn, str("iot")...)
	conn = append(conn, str("pw")...)
	c.Write(pkt(0x10, conn))
	ack := make([]byte, 4)
	io.ReadFull(br, ack)
	if !bytes.Equal(ack, []byte{0x20, 2, 0, 0}) {
		t.Fatalf("%v", ack)
	}
	c.Write(pkt(0x82, append(append([]byte{0, 7}, str("home/#")...), 1)))
	sa := make([]byte, 5)
	io.ReadFull(br, sa)
	if !bytes.Equal(sa, []byte{0x90, 3, 0, 7, 1}) {
		t.Fatalf("%v", sa)
	}
	c.Write(pkt(0x30, append(str("cmd/x"), "reboot"...)))
	c.Write([]byte{0xe0, 0})
	s := wait()
	if len(s.creds) != 1 || s.creds[0].Username != "iot" || s.creds[0].Password != "pw" {
		t.Fatalf("%+v", s.creds)
	}
	if !colHas(s, "client_id=cid1") || !colHas(s, "subscribe home/#") || !colHas(s, "topic=cmd/x") || !colHas(s, "payload=reboot") || s.attackType != "mqtt_access" {
		t.Fatalf("%v", s.commands)
	}
}
