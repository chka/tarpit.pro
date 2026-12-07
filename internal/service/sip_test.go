package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// sipUDPServer runs the sip datagram persona for the first source that sends
// to a fresh socket, the way the honeypot's listener does.
func sipUDPServer(t *testing.T) (*net.UDPAddr, <-chan *Session) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	done := make(chan *Session, 1)
	go func() {
		in := make(chan []byte, 16)
		buf := make([]byte, 65535)
		started := false
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			in <- append([]byte(nil), buf[:n]...)
			if !started {
				started = true
				go func() { done <- ServePacket(context.Background(), "sip", NewPacketSession(pc, src, in), 5060) }()
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr), done
}

func sipRegister(cseq int, auth string) string {
	m := "REGISTER sip:192.0.2.10 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 198.51.100.7:5070;branch=z9hG4bK-" + fmt.Sprint(cseq) + ";rport\r\n" +
		"Max-Forwards: 70\r\n" +
		"From: \"1001\" <sip:1001@192.0.2.10>;tag=8f2a91c0\r\n" +
		"To: \"1001\" <sip:1001@192.0.2.10>\r\n" +
		"Call-ID: 6a1c0e7d3b2f4a59@198.51.100.7\r\n" +
		fmt.Sprintf("CSeq: %d REGISTER\r\n", cseq) +
		"Contact: <sip:1001@198.51.100.7:5070>\r\n" +
		"User-Agent: friendly-scanner\r\n" +
		"Expires: 3600\r\n" +
		"Accept: application/sdp\r\n"
	if auth != "" {
		m += "Authorization: " + auth + "\r\n"
	}
	return m + "Content-Length: 0\r\n\r\n"
}

func TestSIPRegisterDigestOverUDP(t *testing.T) {
	saved := udpLimits
	udpLimits.Idle = time.Second
	t.Cleanup(func() { udpLimits = saved })
	addr, done := sipUDPServer(t)
	c, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 65535)
	read := func() string {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("no reply: %v", err)
		}
		return string(buf[:n])
	}

	req := sipRegister(1, "")
	c.Write([]byte(req))
	reply := read()
	if !strings.HasPrefix(reply, "SIP/2.0 401 Unauthorized\r\n") || !strings.Contains(reply, `WWW-Authenticate: Digest realm="asterisk",nonce="`) {
		t.Fatalf("reply = %q", reply)
	}
	if len(reply) > len(req) {
		t.Errorf("first reply %d bytes for a %d byte request", len(reply), len(req))
	}
	if !strings.Contains(reply, "Call-ID: 6a1c0e7d3b2f4a59@198.51.100.7\r\n") || !strings.Contains(reply, "CSeq: 1 REGISTER\r\n") {
		t.Errorf("dialog headers not echoed: %q", reply)
	}

	auth := `Digest username="1001", realm="asterisk", nonce="x", uri="sip:192.0.2.10", response="0a4f113eb6c4ae6cdd8fdd7e5e1ad3a1", algorithm=MD5`
	c.Write([]byte(sipRegister(2, auth)))
	if r := read(); !strings.HasPrefix(r, "SIP/2.0 401") {
		t.Fatalf("second reply = %q", r)
	}

	opts := "OPTIONS sip:100@192.0.2.10 SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.7:5070;branch=z9hG4bK-o\r\nFrom: <sip:100@198.51.100.7>;tag=1\r\nTo: <sip:100@192.0.2.10>\r\nCall-ID: o1@198.51.100.7\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
	c.Write([]byte(opts))
	if r := read(); !strings.HasPrefix(r, "SIP/2.0 200 OK") || !strings.Contains(r, "Server: Asterisk PBX 18.20.0\r\n") {
		t.Fatalf("options reply = %q", r)
	}

	invite := strings.Replace(sipRegister(3, ""), "REGISTER sip:192.0.2.10", "INVITE sip:0046812345678@192.0.2.10", 1)
	c.Write([]byte(invite))
	if r := read(); !strings.HasPrefix(r, "SIP/2.0 401") {
		t.Fatalf("invite reply = %q", r)
	}

	s := <-done
	if s == nil {
		t.Fatal("no session")
	}
	if !hasCommand(s, `sip auth Digest username="1001" realm="asterisk" uri="sip:192.0.2.10" nonce="x" response="0a4f113eb6c4ae6cdd8fdd7e5e1ad3a1"`) {
		t.Errorf("auth not recorded: %q", s.commands)
	}
	if !hasCommand(s, "dial 0046812345678") {
		t.Errorf("dialled number not recorded: %q", s.commands)
	}
	if len(s.creds) != 1 || s.creds[0].Username != "1001" {
		t.Errorf("creds = %+v", s.creds)
	}
	if s.attackType != "sip_tollfraud" {
		t.Errorf("attack type = %q", s.attackType)
	}
}

// A lone small datagram from a spoofed source must not draw a bigger reply.
func TestSIPNoAmplificationOnFirstDatagram(t *testing.T) {
	addr, _ := sipUDPServer(t)
	c, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Long dialog headers the reply must echo, plus a 401 challenge, make the
	// reply larger than this terse request.
	req := "REGISTER sip:x SIP/2.0\r\nv: SIP/2.0/UDP " + strings.Repeat("a", 200) + "\r\nf: <sip:a@b>\r\nt: <sip:a@b>\r\ni: 1\r\nCSeq: 1 REGISTER\r\n\r\n"
	c.Write([]byte(req))
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 65535)
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("got %d byte reply to a %d byte first datagram", n, len(req))
	}
}

func TestSIPOverTLS(t *testing.T) {
	addr, done := startHTTP(t, "sip", 5061)
	c, err := tls.Dial("tcp4", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte(strings.Replace(sipRegister(1, ""), "SIP/2.0/UDP", "SIP/2.0/TLS", 1)))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "SIP/2.0 401 Unauthorized\r\n" {
		t.Fatalf("reply %q: %v", line, err)
	}
	c.Close()
	if s := waitSession(t, done); s.attackType != "sip_tollfraud" {
		t.Errorf("attack type = %q", s.attackType)
	}
}
