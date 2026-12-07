package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Fixtures were captured from xfreerdp3 /u:admin /p:x +auth-only against this
// persona (CredSSP version 6, raw NTLMSSP tokens).

func rdpStart(t *testing.T) (net.Conn, func() *Session) {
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
		done <- Serve(context.Background(), "rdp", c, 3389)
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c, func() *Session {
		t.Helper()
		c.Close()
		select {
		case s := <-done:
			if s == nil {
				t.Fatal("no session")
			}
			return s
		case <-time.After(10 * time.Second):
			t.Fatal("rdp session still running")
		}
		return nil
	}
}

func rdpFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/rdp/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rdpCR(protos uint32) []byte {
	b := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[15:], protos)
	return b
}

func rdpHasCommand(s *Session, prefix string) bool {
	for _, c := range s.commands {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func rdpExpectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	// A reset is a close too: the server leaves unread flood bytes behind.
	if b, err := io.ReadAll(c); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("expected close, still open after %x", b)
		}
	}
}

func TestRDPCookieRecorded(t *testing.T) {
	c, finish := rdpStart(t)
	c.Write(rdpFixture(t, "connection_request.bin"))
	cc := make([]byte, 19)
	if _, err := io.ReadFull(c, cc); err != nil {
		t.Fatal(err)
	}
	if cc[5] != 0xd0 || cc[11] != rdpNegRsp || binary.LittleEndian.Uint32(cc[15:]) != rdpProtoHybrid {
		t.Fatalf("connection confirm %x", cc)
	}
	s := finish()
	if !rdpHasCommand(s, "rdp cookie mstshash=admin") || !rdpHasCommand(s, "rdp negotiate protocols=0x3") {
		t.Fatalf("commands %q", s.commands)
	}
	if s.attackType != "rdp_probe" {
		t.Fatalf("attack type %q", s.attackType)
	}
}

// pipelinedConn swallows the Connection Confirm on the first read, so the
// test can send the TLS ClientHello before the server has answered the
// Connection Request, as a scanner that does not wait would.
type pipelinedConn struct {
	net.Conn
	cc []byte
}

func (p *pipelinedConn) Read(b []byte) (int, error) {
	if p.cc == nil {
		p.cc = make([]byte, 19)
		if _, err := io.ReadFull(p.Conn, p.cc); err != nil {
			return 0, err
		}
	}
	return p.Conn.Read(b)
}

func TestRDPNLACapturesNTLM(t *testing.T) {
	c, finish := rdpStart(t)
	c.Write(rdpFixture(t, "connection_request.bin"))
	pc := &pipelinedConn{Conn: c}
	tc := tls.Client(pc, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tc)

	tc.Write(rdpFixture(t, "credssp_negotiate.bin"))
	req, err := rdpReadTSRequest(br)
	if err != nil {
		t.Fatal(err)
	}
	v, tok, ok := rdpParseTSRequest(req)
	if !ok || v != 6 || !bytes.HasPrefix(tok, []byte("NTLMSSP\x00\x02\x00\x00\x00")) {
		t.Fatalf("challenge TSRequest v=%d ok=%v %x", v, ok, tok)
	}

	tc.Write(rdpFixture(t, "credssp_authenticate.bin"))
	req, err = rdpReadTSRequest(br)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(req, []byte{0xa4, 0x06, 0x02, 0x04, 0xc0, 0x00, 0x00, 0x6d}) {
		t.Fatalf("no logon failure errorCode in %x", req)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("connection still open after the CredSSP error")
	}

	s := finish()
	if pc.cc[11] != rdpNegRsp {
		t.Fatalf("connection confirm %x", pc.cc)
	}
	if !rdpHasCommand(s, `ntlm \admin workstation=`) {
		t.Fatalf("identity not recorded: %q", s.commands)
	}
	var line string
	for _, cmd := range s.commands {
		if strings.HasPrefix(cmd, "netntlmv2 ") {
			line = strings.TrimPrefix(cmd, "netntlmv2 ")
		}
	}
	if f := strings.Split(line, ":"); len(f) != 6 || f[0] != "admin" || len(f[3]) != 16 || len(f[4]) != 32 || len(f[5]) < 32 {
		t.Fatalf("hashcat line %q", line)
	}
	if s.attackType != "rdp_auth" {
		t.Fatalf("attack type %q", s.attackType)
	}
}

func TestRDPStandardSecurityRefused(t *testing.T) {
	c, finish := rdpStart(t)
	c.Write(rdpCR(0))
	cc := make([]byte, 19)
	if _, err := io.ReadFull(c, cc); err != nil {
		t.Fatal(err)
	}
	if cc[11] != rdpNegFailure || binary.LittleEndian.Uint32(cc[15:]) != rdpFailHybridRequired {
		t.Fatalf("negotiation failure %x", cc)
	}
	rdpExpectClosed(t, c)
	s := finish()
	if !rdpHasCommand(s, "rdp standard security refused protocols=0x0") || s.attackType != "rdp_probe" {
		t.Fatalf("commands %q type %q", s.commands, s.attackType)
	}
}

// A declared 64 KiB Connection Request followed by an 8 MiB flood is refused
// at the header; nothing is allocated for the declared or the sent length.
func TestRDPFloodClosesWithoutAllocating(t *testing.T) {
	junk := make([]byte, 8<<20)
	copy(junk, []byte{3, 0, 0xff, 0xff})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	c, finish := rdpStart(t)
	go c.Write(junk)
	rdpExpectClosed(t, c)
	s := finish()
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 2<<20 {
		t.Fatalf("allocated %d bytes for an 8 MiB flood", d)
	}
	if !rdpHasCommand(s, "rdp connection request of 65535 bytes") {
		t.Fatalf("commands %q", s.commands)
	}
}

func TestRDPOversizedTSRequestRefused(t *testing.T) {
	c, finish := rdpStart(t)
	c.Write(rdpCR(3))
	tc := tls.Client(&pipelinedConn{Conn: c}, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	tc.Write([]byte{0x30, 0x83, 0x80, 0x00, 0x00, 0xa0, 0x03, 0x02, 0x01, 0x06})
	if _, err := tc.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection still open")
	}
	s := finish()
	if !rdpHasCommand(s, "credssp malformed request") {
		t.Fatalf("commands %q", s.commands)
	}
}

func TestRDPParseTSRequestBounds(t *testing.T) {
	good := rdpTSRequest(6, []byte("NTLMSSP\x00\x01\x00\x00\x00"), 0)
	if v, tok, ok := rdpParseTSRequest(good[2:]); !ok || v != 6 || len(tok) != 12 {
		t.Fatalf("round trip v=%d ok=%v %x", v, ok, tok)
	}
	for _, b := range [][]byte{
		{},
		{0xa0},
		{0xa0, 0x84, 0xff, 0xff, 0xff, 0xff},
		{0xa0, 0x80, 0x02, 0x01, 0x06},
		{0xa0, 0x83, 0xff, 0xff, 0xff},
		{0xa0, 0x03, 0x02, 0x05, 0x06},
		{0xa0, 0x07, 0x02, 0x05, 1, 2, 3, 4, 5},
		{0xa1, 0x04, 0x30, 0x02, 0x30, 0x7f},
		{0xa1, 0x02, 0x04, 0x00},
		good[2 : len(good)-1],
	} {
		if _, _, ok := rdpParseTSRequest(b); ok {
			t.Fatalf("accepted %x", b)
		}
	}
}
