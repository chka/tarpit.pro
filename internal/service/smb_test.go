package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

type smbTestClient struct {
	t    *testing.T
	c    net.Conn
	done chan *Session
	mid  uint64
	sess uint64
	tree uint32
}

func smbStart(t *testing.T) *smbTestClient {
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
		done <- Serve(context.Background(), "smb", c, 445)
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return &smbTestClient{t: t, c: c, done: done}
}

func (c *smbTestClient) finish() *Session {
	c.t.Helper()
	c.c.Close()
	select {
	case s := <-c.done:
		if s == nil {
			c.t.Fatal("no session (persona missing?)")
		}
		return s
	case <-time.After(10 * time.Second):
		c.t.Fatal("smb session still running")
	}
	return nil
}

func smbFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/smb/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (c *smbTestClient) sendRaw(frame []byte) {
	c.t.Helper()
	if _, err := c.c.Write(frame); err != nil {
		c.t.Fatal(err)
	}
}

// sendFixture replays a captured client frame under the session ID this
// server handed out, as the client would have.
func (c *smbTestClient) sendFixture(name string) {
	c.t.Helper()
	f := append([]byte(nil), smbFixture(c.t, name)...)
	if bytes.HasPrefix(f[4:], []byte{0xfe, 'S', 'M', 'B'}) {
		binary.LittleEndian.PutUint64(f[4+40:], c.sess)
	}
	c.sendRaw(f)
}

// recv reads one NetBIOS frame; ok is false when the server closed.
func (c *smbTestClient) recv() ([]byte, bool) {
	c.t.Helper()
	var h [4]byte
	if _, err := io.ReadFull(c.c, h[:]); err != nil {
		return nil, false
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	b := make([]byte, n)
	if _, err := io.ReadFull(c.c, b); err != nil {
		c.t.Fatalf("short frame: %v", err)
	}
	return b, true
}

type smbResp struct {
	cmd    uint16
	status uint32
	sess   uint64
	tree   uint32
	body   []byte
}

func (c *smbTestClient) expect(cmd uint16, status uint32) smbResp {
	c.t.Helper()
	b, ok := c.recv()
	if !ok {
		c.t.Fatalf("closed waiting for command %#x", cmd)
	}
	if len(b) < 64 || !bytes.HasPrefix(b, []byte{0xfe, 'S', 'M', 'B'}) {
		c.t.Fatalf("not an SMB2 response: %x", b)
	}
	r := smbResp{
		status: binary.LittleEndian.Uint32(b[8:]),
		cmd:    binary.LittleEndian.Uint16(b[12:]),
		tree:   binary.LittleEndian.Uint32(b[36:]),
		sess:   binary.LittleEndian.Uint64(b[40:]),
		body:   b[64:],
	}
	if binary.LittleEndian.Uint32(b[16:])&1 == 0 {
		c.t.Fatalf("response flag not set")
	}
	if r.cmd != cmd || r.status != status {
		c.t.Fatalf("got command %#x status %#x, want %#x %#x", r.cmd, r.status, cmd, status)
	}
	return r
}

func (c *smbTestClient) expectClosed() {
	c.t.Helper()
	c.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, ok := c.recv(); ok {
		c.t.Fatalf("expected close, got %x", b)
	}
}

func smbFrame(msg []byte) []byte {
	n := len(msg)
	return append([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)}, msg...)
}

func (c *smbTestClient) req(cmd uint16, body []byte) []byte {
	h := make([]byte, 64)
	copy(h, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], 32)
	binary.LittleEndian.PutUint64(h[24:], c.mid)
	binary.LittleEndian.PutUint32(h[36:], c.tree)
	binary.LittleEndian.PutUint64(h[40:], c.sess)
	c.mid++
	return smbFrame(append(h, body...))
}

func smbUTF16(s string) []byte {
	var b []byte
	for _, r := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, r)
	}
	return b
}

func treeConnectBody(path string) []byte {
	p := smbUTF16(path)
	b := make([]byte, 8)
	binary.LittleEndian.PutUint16(b[0:], 9)
	binary.LittleEndian.PutUint16(b[4:], 64+8)
	binary.LittleEndian.PutUint16(b[6:], uint16(len(p)))
	return append(b, p...)
}

func createBody(name string) []byte {
	n := smbUTF16(name)
	b := make([]byte, 56)
	binary.LittleEndian.PutUint16(b[0:], 57)
	binary.LittleEndian.PutUint32(b[24:], 0x0012019f)
	binary.LittleEndian.PutUint32(b[36:], 5) // FILE_OVERWRITE_IF
	binary.LittleEndian.PutUint32(b[40:], 0x40)
	binary.LittleEndian.PutUint16(b[44:], 64+56)
	binary.LittleEndian.PutUint16(b[46:], uint16(len(n)))
	return append(b, n...)
}

func writeBody(fid []byte, off uint64, data []byte) []byte {
	b := make([]byte, 48)
	binary.LittleEndian.PutUint16(b[0:], 49)
	binary.LittleEndian.PutUint16(b[2:], 64+48)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(data)))
	binary.LittleEndian.PutUint64(b[8:], off)
	copy(b[16:32], fid)
	return append(b, data...)
}

func closeBody(fid []byte) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:], 24)
	copy(b[8:24], fid)
	return b
}

const (
	smbTestNegotiate    = 0x00
	smbTestSessionSetup = 0x01
	smbTestTreeConnect  = 0x03
	smbTestCreate       = 0x05
	smbTestClose        = 0x06
	smbTestRead         = 0x08
	smbTestWrite        = 0x09
	smbTestEcho         = 0x0d
	smbTestQueryDir     = 0x0e

	stOK         = 0x00000000
	stMore       = 0xc0000016
	stLogonFail  = 0xc000006d
	stDenied     = 0xc0000022
	stNotSupport = 0xc00000bb
)

// login replays smbclient's captured NEGOTIATE and SESSION_SETUP pair until
// the persona lets it in, asserting each status on the way.
func (c *smbTestClient) login() {
	c.t.Helper()
	c.sendFixture("smb2_negotiate.bin")
	r := c.expect(smbTestNegotiate, stOK)
	if d := binary.LittleEndian.Uint16(r.body[4:]); d != 0x0311 {
		c.t.Fatalf("dialect %#x", d)
	}
	for i := 1; i <= DefaultLoginAfter; i++ {
		c.sess = 0
		c.sendFixture("session_setup_negotiate.bin")
		r = c.expect(smbTestSessionSetup, stMore)
		if r.sess == 0 {
			c.t.Fatal("no session id")
		}
		if !bytes.Contains(r.body, []byte("NTLMSSP\x00\x02\x00\x00\x00")) {
			c.t.Fatal("no NTLM CHALLENGE in session setup response")
		}
		c.sess = r.sess
		c.sendFixture("session_setup_authenticate.bin")
		if i < DefaultLoginAfter {
			c.expect(smbTestSessionSetup, stLogonFail)
		} else {
			c.expect(smbTestSessionSetup, stOK)
		}
	}
	c.mid = 10
}

func TestSMBNegotiateSessionSetupFlow(t *testing.T) {
	c := smbStart(t)
	c.login()
	s := c.finish()
	var lines []string
	for _, cmd := range s.commands {
		if strings.HasPrefix(cmd, "netntlmv2 ") {
			lines = append(lines, cmd)
		}
	}
	if len(lines) != DefaultLoginAfter || !strings.HasPrefix(lines[0], "netntlmv2 administrator::WORKGROUP:") {
		t.Fatalf("hashcat lines %q", lines)
	}
	if f := strings.Split(strings.TrimPrefix(lines[0], "netntlmv2 "), ":"); len(f) != 6 || len(f[3]) != 16 || len(f[4]) != 32 {
		t.Fatalf("hashcat line shape %q", lines[0])
	}
	if !strings.Contains(strings.Join(s.commands, "\n"), `ntlm WORKGROUP\administrator`) {
		t.Fatalf("user and domain not recorded: %q", s.commands)
	}
	if s.attackType != "smb_auth" {
		t.Fatalf("attack type %q", s.attackType)
	}
}

func TestSMB1NegotiateUpgradesToSMB2(t *testing.T) {
	c := smbStart(t)
	c.sendFixture("smb1_negotiate.bin")
	r := c.expect(smbTestNegotiate, stOK)
	if d := binary.LittleEndian.Uint16(r.body[4:]); d != 0x02ff {
		t.Fatalf("dialect %#x, want wildcard", d)
	}
	c.sendFixture("smb2_negotiate.bin")
	c.expect(smbTestNegotiate, stOK)
	s := c.finish()
	if s.attackType == "smb_exploit_probe" {
		t.Fatal("ordinary SMB1 upgrade flagged as exploit probe")
	}
}

func smb1Packet(cmd byte, words, data []byte) []byte {
	h := make([]byte, 32)
	copy(h, []byte{0xff, 'S', 'M', 'B'})
	h[4] = cmd
	h[9] = 0x18
	binary.LittleEndian.PutUint16(h[10:], 0xc807)
	b := append(h, byte(len(words)/2))
	b = append(b, words...)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(data)))
	return smbFrame(append(b, data...))
}

// An MS17-010 checker negotiates NT LM 0.12 only and then sends a
// transaction; neither is answered beyond the close.
func TestSMBExploitProbeRecordedAndClosed(t *testing.T) {
	c := smbStart(t)
	c.sendRaw(smb1Packet(0x72, nil, []byte("\x02NT LM 0.12\x00")))
	c.sendRaw(smb1Packet(0x25, make([]byte, 32), []byte("\\PIPE\\\x00")))
	c.expectClosed()
	s := c.finish()
	if s.attackType != "smb_exploit_probe" {
		t.Fatalf("attack type %q", s.attackType)
	}
	if !strings.Contains(strings.Join(s.commands, "\n"), "NT LM 0.12") {
		t.Fatalf("dialects not recorded: %q", s.commands)
	}

	c = smbStart(t)
	c.sendRaw(smb1Packet(0x32, make([]byte, 30), nil))
	c.expectClosed()
	s = c.finish()
	if s.attackType != "smb_exploit_probe" || !strings.Contains(strings.Join(s.commands, "\n"), "smb1 TRANS2") {
		t.Fatalf("trans2 probe: %q %q", s.attackType, s.commands)
	}
}

func TestSMBWriteCaptured(t *testing.T) {
	c := smbStart(t)
	c.login()
	c.sendRaw(c.req(smbTestTreeConnect, treeConnectBody(`\\10.0.0.5\share`)))
	r := c.expect(smbTestTreeConnect, stOK)
	c.tree = r.tree
	if c.tree == 0 {
		t.Fatal("no tree id")
	}
	c.sendRaw(c.req(smbTestCreate, createBody(`drop\payload.exe`)))
	r = c.expect(smbTestCreate, stOK)
	fid := append([]byte(nil), r.body[64:80]...)
	payload := bytes.Repeat([]byte("MZ\x90\x00evil"), 5000)
	c.sendRaw(c.req(smbTestWrite, writeBody(fid, 0, payload[:20000])))
	if n := binary.LittleEndian.Uint32(c.expect(smbTestWrite, stOK).body[4:]); n != 20000 {
		t.Fatalf("write count %d", n)
	}
	c.sendRaw(c.req(smbTestWrite, writeBody(fid, 20000, payload[20000:])))
	c.expect(smbTestWrite, stOK)
	c.sendRaw(c.req(smbTestRead, make([]byte, 49)))
	c.expect(smbTestRead, stDenied)
	c.sendRaw(c.req(smbTestClose, closeBody(fid)))
	c.expect(smbTestClose, stOK)
	s := c.finish()
	if len(s.files) != 1 || s.files[0].name != `\\10.0.0.5\share\drop\payload.exe` || !bytes.Equal(s.files[0].data, payload) {
		t.Fatalf("files %d %+v", len(s.files), s.files)
	}
	if s.attackType != "smb_upload" {
		t.Fatalf("attack type %q", s.attackType)
	}
	if !strings.Contains(strings.Join(s.commands, "\n"), `tree connect \\10.0.0.5\share`) {
		t.Fatalf("tree connect not recorded: %q", s.commands)
	}
}

// A file left open when the client drops is still captured, and a write at
// a huge offset costs only the bytes that arrived.
func TestSMBWriteUnclosedAndSparse(t *testing.T) {
	c := smbStart(t)
	c.login()
	c.sendRaw(c.req(smbTestTreeConnect, treeConnectBody(`\\h\ADMIN$`)))
	c.tree = c.expect(smbTestTreeConnect, stOK).tree
	c.sendRaw(c.req(smbTestCreate, createBody(`svc.exe`)))
	fid := append([]byte(nil), c.expect(smbTestCreate, stOK).body[64:80]...)
	c.sendRaw(c.req(smbTestWrite, writeBody(fid, 0, []byte("head"))))
	c.expect(smbTestWrite, stOK)
	c.sendRaw(c.req(smbTestWrite, writeBody(fid, 1<<40, []byte("tail"))))
	c.expect(smbTestWrite, stOK)
	s := c.finish()
	if len(s.files) != 1 || !bytes.HasPrefix(s.files[0].data, []byte("head")) || !bytes.Contains(s.files[0].data, []byte("tail")) || len(s.files[0].data) > 64 {
		t.Fatalf("files %+v", s.files)
	}
}

// Writes on IPC$ are RPC binds, recorded as commands, never as uploads.
func TestSMBPipeWriteNotUpload(t *testing.T) {
	c := smbStart(t)
	c.login()
	c.sendRaw(c.req(smbTestTreeConnect, treeConnectBody(`\\h\IPC$`)))
	c.tree = c.expect(smbTestTreeConnect, stOK).tree
	c.sendRaw(c.req(smbTestCreate, createBody(`svcctl`)))
	fid := append([]byte(nil), c.expect(smbTestCreate, stOK).body[64:80]...)
	c.sendRaw(c.req(smbTestWrite, writeBody(fid, 0, []byte("\x05\x00\x0b\x03bind"))))
	c.expect(smbTestWrite, stOK)
	s := c.finish()
	if len(s.files) != 0 || s.attackType != "smb_auth" {
		t.Fatalf("files %d attack type %q", len(s.files), s.attackType)
	}
	if !strings.Contains(strings.Join(s.commands, "\n"), `pipe write \\h\IPC$\svcctl 8 bytes`) {
		t.Fatalf("pipe write not recorded: %q", s.commands)
	}
}

func TestSMBUnauthenticatedTreeConnectRefused(t *testing.T) {
	c := smbStart(t)
	c.sendFixture("smb2_negotiate.bin")
	c.expect(smbTestNegotiate, stOK)
	c.sess = 0x1234
	c.sendRaw(c.req(smbTestTreeConnect, treeConnectBody(`\\h\C$`)))
	c.expect(smbTestTreeConnect, 0xc0000203)
	c.sendRaw(c.req(smbTestQueryDir, make([]byte, 33)))
	c.expect(smbTestQueryDir, 0xc0000203)
	c.finish()
}

func TestSMBOversizedFrameClosesWithoutAllocating(t *testing.T) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	c := smbStart(t)
	c.sendRaw([]byte{0, 0xff, 0xff, 0xff, 0xfe, 'S', 'M', 'B'})
	c.expectClosed()
	c.finish()
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 4<<20 {
		t.Fatalf("allocated %d bytes for a declared 16 MiB frame", d)
	}
}

// A frame declaring 1 MiB that delivers a few bytes and stalls costs only
// what arrived.
func TestSMBTruncatedFrameBounded(t *testing.T) {
	c := smbStart(t)
	c.sendRaw([]byte{0, 0x10, 0x00, 0x00, 0xfe, 'S', 'M', 'B'})
	s := c.finish()
	if len(s.inbound) != 8 {
		t.Fatalf("inbound %d", len(s.inbound))
	}
}

// Every reply counts against a per-session cap, so a flood of tiny ECHOs or
// junk requests cannot turn into an equal flood of replies.
func TestSMBRequestFloodCapped(t *testing.T) {
	c := smbStart(t)
	c.sendFixture("smb2_negotiate.bin")
	c.expect(smbTestNegotiate, stOK)
	var flood bytes.Buffer
	for i := 0; i < 5000; i++ {
		flood.Write(c.req(smbTestEcho, []byte{4, 0, 0, 0}))
	}
	go c.c.Write(flood.Bytes())
	replies := 0
	for {
		if _, ok := c.recv(); !ok {
			break
		}
		replies++
	}
	if replies == 0 || replies > smbMaxRequests {
		t.Fatalf("%d replies to 5000 echoes", replies)
	}
	c.finish()

	c = smbStart(t)
	c.sendFixture("smb2_negotiate.bin")
	c.expect(smbTestNegotiate, stOK)
	flood.Reset()
	for i := 0; i < 500; i++ {
		flood.Write(c.req(0x0b, []byte{57, 0}))
	}
	go c.c.Write(flood.Bytes())
	replies = 0
	for {
		if _, ok := c.recv(); !ok {
			break
		}
		replies++
	}
	if replies > smbMaxErrors {
		t.Fatalf("%d error replies", replies)
	}
	c.finish()
}

// An 8 MiB flood of oversized ECHOs after a negotiate is read to the session's
// inbound cap without costing much more than the bytes that arrived.
func TestSMBJunkFloodBounded(t *testing.T) {
	junk := make([]byte, 60<<10)
	copy(junk, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(junk[12:], smbTestEcho)
	var flood bytes.Buffer
	flood.Write(smbFixture(t, "smb2_negotiate.bin"))
	for flood.Len() < 9<<20 {
		flood.Write(smbFrame(junk))
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	c := smbStart(t)
	go c.c.Write(flood.Bytes())
	for {
		if _, ok := c.recv(); !ok {
			break
		}
	}
	s := c.finish()
	runtime.ReadMemStats(&after)
	if len(s.inbound) < 8<<20 {
		t.Fatalf("flood stopped early at %d bytes", len(s.inbound))
	}
	// The session's own record of the 8 MiB, grown by append, is ~43 MiB of
	// this; the emulator adds one reused frame buffer.
	if d := after.TotalAlloc - before.TotalAlloc; d > 64<<20 {
		t.Fatalf("allocated %d bytes for an 8 MiB flood", d)
	}
}

// Replays smbclient's own `put payload.bin payload.exe` after the login:
// IPC$ connect, DFS referral IOCTL, disconnect, share connect, create, write
// and close, each answered as smbclient accepted it live.
func TestSMBSmbclientPutReplay(t *testing.T) {
	c := smbStart(t)
	c.login()
	c.sendFixture("put_1_tree_connect_ipc.bin")
	if r := c.expect(smbTestTreeConnect, stOK); r.body[2] != 2 {
		t.Fatalf("IPC$ share type %d", r.body[2])
	}
	c.sendFixture("put_2_ioctl.bin")
	c.expect(0x0b, stDenied)
	c.sendFixture("put_3_tree_disconnect.bin")
	c.expect(0x04, stOK)
	c.sendFixture("put_4_tree_connect_share.bin")
	c.expect(smbTestTreeConnect, stOK)
	c.sendFixture("put_5_create.bin")
	fid := c.expect(smbTestCreate, stOK).body[64:80]
	for _, step := range []struct {
		name string
		at   int
		cmd  uint16
	}{{"put_6_write.bin", 4 + 64 + 16, smbTestWrite}, {"put_7_close.bin", 4 + 64 + 8, smbTestClose}} {
		f := append([]byte(nil), smbFixture(t, step.name)...)
		binary.LittleEndian.PutUint64(f[4+40:], c.sess)
		copy(f[step.at:], fid)
		c.sendRaw(f)
		c.expect(step.cmd, stOK)
	}
	s := c.finish()
	want := append([]byte("MZ\x90\x00"), bytes.Repeat([]byte("This program cannot be run in DOS mode.\r\n"), 100)...)
	if len(s.files) != 1 || s.files[0].name != `\\127.0.0.1\share\payload.exe` || !bytes.Equal(s.files[0].data, want) {
		t.Fatalf("files %d %q", len(s.files), s.files)
	}
	if s.attackType != "smb_upload" {
		t.Fatalf("attack type %q", s.attackType)
	}
}

func TestSMBNoProductNameOnWire(t *testing.T) {
	c := smbStart(t)
	c.sendFixture("smb2_negotiate.bin")
	r := c.expect(smbTestNegotiate, stOK)
	c.sendFixture("session_setup_negotiate.bin")
	r2 := c.expect(smbTestSessionSetup, stMore)
	c.finish()
	for _, b := range [][]byte{r.body, r2.body} {
		low := bytes.ToLower(b)
		if bytes.Contains(low, []byte("tarpit")) || bytes.Contains(low, smbUTF16("tarpit")) {
			t.Fatalf("product name on the wire: %x", b)
		}
	}
}
