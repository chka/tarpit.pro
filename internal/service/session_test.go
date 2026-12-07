package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testRemote = &net.TCPAddr{IP: net.ParseIP("203.0.113.5"), Port: 40000}

// runSession serves srv with h on a goroutine and returns a channel closed when
// the handler has returned.
func runSession(s *Session, h Handler) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		h(context.Background(), s)
	}()
	return done
}

func waitDone(t *testing.T, done <-chan struct{}, within time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatalf("handler still running after %s", within)
	}
}

func TestSessionRecordsBothDirections(t *testing.T) {
	client, srv := net.Pipe()
	s := NewSession(srv, "smtp", 25, DefaultLimits)
	start := time.Now()
	done := runSession(s, func(ctx context.Context, s *Session) {
		r := bufio.NewReader(s)
		if line, err := r.ReadString('\n'); err == nil && line == "EHLO x\r\n" {
			s.Write([]byte("250 ok\r\n"))
		}
	})

	if _, err := client.Write([]byte("EHLO x\r\n")); err != nil {
		t.Fatal(err)
	}
	reply, err := bufio.NewReader(client).ReadString('\n')
	if err != nil || reply != "250 ok\r\n" {
		t.Fatalf("reply %q err %v", reply, err)
	}
	client.Close()
	waitDone(t, done, time.Second)

	a := s.Attack(testRemote, start, "pro", t.TempDir())
	got, err := hex.DecodeString(a.PayloadHex)
	if err != nil || string(got) != "EHLO x\r\n" {
		t.Fatalf("payload %q err %v", got, err)
	}
	if a.BannerSent != "250 ok\r\n" {
		t.Fatalf("BannerSent %q", a.BannerSent)
	}
	tr := s.Transcript()
	if len(tr) != 2 || !tr[0].Inbound || tr[1].Inbound || string(tr[1].Data) != "250 ok\r\n" {
		t.Fatalf("transcript %+v", tr)
	}
	if tr[0].At.IsZero() || tr[1].At.Before(tr[0].At) {
		t.Fatalf("timestamps %v %v", tr[0].At, tr[1].At)
	}
	if a.Service != "smtp" || a.TargetPort != 25 || a.SourceIP != "203.0.113.5" {
		t.Fatalf("attack identity %+v", a)
	}
}

func TestSessionPipelinedInput(t *testing.T) {
	client, srv := net.Pipe()
	s := NewSession(srv, "line", 2525, DefaultLimits)
	done := runSession(s, func(ctx context.Context, s *Session) {
		r := bufio.NewReader(s)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			s.Write([]byte("ok " + line))
		}
	})

	go client.Write([]byte("A\r\nB\r\nC\r\n"))
	cr := bufio.NewReader(client)
	for _, want := range []string{"ok A\r\n", "ok B\r\n", "ok C\r\n"} {
		client.SetReadDeadline(time.Now().Add(time.Second))
		got, err := cr.ReadString('\n')
		if err != nil || got != want {
			t.Fatalf("got %q err %v, want %q", got, err, want)
		}
	}
	client.Close()
	waitDone(t, done, time.Second)
}

func TestSessionClientDropsMidway(t *testing.T) {
	client, srv := net.Pipe()
	s := NewSession(srv, "ftp", 21, DefaultLimits)
	done := runSession(s, func(ctx context.Context, s *Session) {
		r := bufio.NewReader(s)
		for {
			line, err := r.ReadString('\n')
			if strings.HasPrefix(line, "USER ") {
				s.SetAttackType("ftp_login")
			}
			if err != nil {
				return
			}
		}
	})

	client.Write([]byte("USER root\r\n"))
	client.Close()
	waitDone(t, done, time.Second)

	a := s.Attack(testRemote, time.Now(), "pro", t.TempDir())
	got, _ := hex.DecodeString(a.PayloadHex)
	if string(got) != "USER root\r\n" {
		t.Fatalf("payload %q", got)
	}
	if a.AttackType != "ftp_login" {
		t.Fatalf("attack type %q", a.AttackType)
	}
}

func TestSessionIdleAndTotalLimits(t *testing.T) {
	readAll := func(ctx context.Context, s *Session) {
		buf := make([]byte, 64)
		for {
			if _, err := s.Read(buf); err != nil {
				return
			}
		}
	}

	t.Run("idle", func(t *testing.T) {
		client, srv := net.Pipe()
		defer client.Close()
		s := NewSession(srv, "x", 1, Limits{Idle: 50 * time.Millisecond})
		waitDone(t, runSession(s, readAll), 200*time.Millisecond)
	})

	t.Run("total", func(t *testing.T) {
		client, srv := net.Pipe()
		defer client.Close()
		s := NewSession(srv, "x", 1, Limits{Idle: time.Second, Total: 50 * time.Millisecond})
		done := runSession(s, readAll)
		go func() {
			for i := 0; i < 50; i++ {
				if _, err := client.Write([]byte("z")); err != nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		waitDone(t, done, 200*time.Millisecond)
	})

	t.Run("max bytes", func(t *testing.T) {
		client, srv := net.Pipe()
		defer client.Close()
		s := NewSession(srv, "x", 1, Limits{MaxBytes: 100})
		done := runSession(s, readAll)
		go client.Write(bytes.Repeat([]byte("q"), 1000))
		waitDone(t, done, time.Second)
		a := s.Attack(testRemote, time.Now(), "pro", "")
		if a.PayloadSize != 100 {
			t.Fatalf("recorded %d bytes, want the 100 byte cap", a.PayloadSize)
		}
	})
}

func newIdleSession(t *testing.T) *Session {
	client, srv := net.Pipe()
	t.Cleanup(func() { client.Close(); srv.Close() })
	return NewSession(srv, "x", 1, DefaultLimits)
}

func TestSessionLargeFileSpills(t *testing.T) {
	s := newIdleSession(t)
	data := make([]byte, 2<<20)
	rand.Read(data)
	s.AddFile("x", data)
	dir := t.TempDir()

	a := s.Attack(testRemote, time.Now(), "pro", dir)
	if len(a.Files) != 2 {
		t.Fatalf("files %+v", a.Files)
	}
	f := a.Files[1]
	sum := sha256.Sum256(data)
	if f.Index != 1 || f.Name != "x" || f.Size != int64(len(data)) || f.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("ref %+v", f)
	}
	if f.Path != filepath.Join(dir, a.ID+"-1.bin") {
		t.Fatalf("path %q", f.Path)
	}
	onDisk, err := os.ReadFile(f.Path)
	if err != nil || !bytes.Equal(onDisk, data) {
		t.Fatalf("spilled file differs (err %v)", err)
	}
	if _, ok := a.FileData[1]; ok {
		t.Fatal("a spilled file must not also ride the attack message")
	}
}

func TestSessionSmallFileInline(t *testing.T) {
	s := newIdleSession(t)
	data := bytes.Repeat([]byte{0x7f, 'E', 'L', 'F'}, 10<<10/4)
	s.AddFile("y", data)
	dir := t.TempDir()

	a := s.Attack(testRemote, time.Now(), "pro", dir)
	if len(a.Files) != 2 || a.Files[1].Index != 1 || a.Files[1].Path != "" {
		t.Fatalf("files %+v", a.Files)
	}
	if !bytes.Equal(a.FileData[1], data) {
		t.Fatal("inline file bytes missing")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("small file written to disk: %v", entries)
	}
	js, _ := json.Marshal(a)
	if strings.Contains(string(js), dir) {
		t.Fatal("local path leaked into the wire format")
	}
}

func TestSessionLargeTranscriptSpillsAsIndexZero(t *testing.T) {
	client, srv := net.Pipe()
	s := NewSession(srv, "x", 1, DefaultLimits)
	done := runSession(s, func(ctx context.Context, s *Session) {
		buf := make([]byte, 32<<10)
		for {
			if _, err := s.Read(buf); err != nil {
				return
			}
		}
	})
	data := make([]byte, 3<<20)
	rand.Read(data)
	client.Write(data)
	client.Close()
	waitDone(t, done, 2*time.Second)

	dir := t.TempDir()
	a := s.Attack(testRemote, time.Now(), "pro", dir)
	if a.PayloadSize != transcriptInline || a.PayloadTotal != int64(len(data)) {
		t.Fatalf("inline %d total %d", a.PayloadSize, a.PayloadTotal)
	}
	want := filepath.Join(dir, a.ID+"-0.bin")
	if a.PayloadFile != want || len(a.Files) != 1 || a.Files[0].Path != want || a.Files[0].Index != 0 {
		t.Fatalf("payload file %q files %+v", a.PayloadFile, a.Files)
	}
	onDisk, _ := os.ReadFile(want)
	if !bytes.Equal(onDisk, data) {
		t.Fatal("spilled transcript differs from what was received")
	}
}

func TestSessionCredentialsAndCommands(t *testing.T) {
	s := newIdleSession(t)
	s.AddCredential("root", "1")
	s.AddCredential("admin", "2")
	s.AddCommand("uname -a")
	s.AddDestination("203.0.113.7:80")
	if s.LoginAttempts() != 2 {
		t.Fatalf("attempts %d", s.LoginAttempts())
	}

	a := s.Attack(testRemote, time.Now(), "pro", "")
	if a.Credentials == nil || a.Credentials.Username != "admin" || a.Credentials.Password != "2" {
		t.Fatalf("credentials %+v", a.Credentials)
	}
	want := []string{"login root:1", "login admin:2", "uname -a", "connect 203.0.113.7:80"}
	if strings.Join(a.Commands, "|") != strings.Join(want, "|") {
		t.Fatalf("commands %q", a.Commands)
	}
	if d := s.Destinations(); len(d) != 1 || d[0] != "203.0.113.7:80" {
		t.Fatalf("destinations %v", d)
	}
}

func TestSessionFreeTierStripsPayloadFields(t *testing.T) {
	client, srv := net.Pipe()
	s := NewSession(srv, "ftp", 21, DefaultLimits)
	done := runSession(s, func(ctx context.Context, s *Session) {
		r := bufio.NewReader(s)
		r.ReadString('\n')
		s.SetAttackType("ftp_login")
		s.AddCredential("root", "x")
		s.AddFile("f", []byte("data"))
	})
	client.Write([]byte("USER root\r\n"))
	client.Close()
	waitDone(t, done, time.Second)

	dir := t.TempDir()
	a := s.Attack(testRemote, time.Now(), "free", dir)
	if a.PayloadHex != "" || a.PayloadSize != 0 || a.AttackType != "" || a.Credentials != nil ||
		a.Commands != nil || a.Files != nil || a.FileData != nil {
		t.Fatalf("free tier kept payload fields: %+v", a)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("free tier wrote files: %v", entries)
	}
}

func TestRegistry(t *testing.T) {
	// Unique names per run: the registry is process global and -count=N reruns
	// the test in the same process.
	n := fmt.Sprintf("test_persona_%d_", time.Now().UnixNano())
	port := 40000 + int(time.Now().UnixNano()%20000)
	h := func(ctx context.Context, s *Session) {}
	Register(n+"a", []int{port, port + 1}, h)
	if _, ok := Lookup(n + "a"); !ok {
		t.Fatal("registered persona not found")
	}
	if _, ok := Lookup(n + "missing"); ok {
		t.Fatal("unknown persona found")
	}
	if DefaultPersona(port+1) != n+"a" || DefaultPersona(port+2) != "" {
		t.Fatalf("defaults %q %q", DefaultPersona(port+1), DefaultPersona(port+2))
	}

	// Two personas on one port: the second must be selectable only, so the
	// default never depends on file init order.
	Register(n+"b", nil, h)
	if DefaultPersona(port) != n+"a" {
		t.Fatal("selectable-only persona took a default port")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("a second default claim on a port must panic")
		}
	}()
	Register(n+"c", []int{port}, h)
}

func TestSessionReadAfterTotalIsEOF(t *testing.T) {
	client, srv := net.Pipe()
	defer client.Close()
	s := NewSession(srv, "x", 1, Limits{Idle: time.Second, Total: 30 * time.Millisecond})
	go func() {
		for i := 0; i < 20; i++ {
			client.Write([]byte("z"))
			time.Sleep(5 * time.Millisecond)
		}
	}()
	buf := make([]byte, 8)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if _, err := s.Read(buf); err != nil {
			if err != io.EOF {
				t.Fatalf("read past the total limit returned %v, want io.EOF", err)
			}
			if _, err := s.Read(buf); err != io.EOF {
				t.Fatalf("second read returned %v", err)
			}
			return
		}
	}
	t.Fatal("session outlived its total limit")
}

func TestSessionIdleIsEOF(t *testing.T) {
	client, srv := net.Pipe()
	defer client.Close()
	s := NewSession(srv, "x", 1, Limits{Idle: 30 * time.Millisecond})
	if _, err := s.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle read returned %v, want io.EOF", err)
	}
}

func TestSessionOwnDeadlineStaysTimeout(t *testing.T) {
	client, srv := net.Pipe()
	defer client.Close()
	s := NewSession(srv, "x", 1, DefaultLimits)
	s.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, err := s.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("emulator's own deadline returned %v, want a timeout", err)
	}
}

func TestSessionFileBudget(t *testing.T) {
	s := newIdleSession(t)
	s.AddFile("a", make([]byte, 5<<20))
	s.AddFile("b", make([]byte, 5<<20))
	s.AddFile("c", []byte("x"))
	a := s.Attack(testRemote, time.Now(), "pro", t.TempDir())
	var total int64
	for _, f := range a.Files[1:] {
		total += f.Size
	}
	if total > DefaultLimits.MaxBytes || a.Files[1].Size != 5<<20 {
		t.Fatalf("recorded %d file bytes, budget %d: %+v", total, DefaultLimits.MaxBytes, a.Files)
	}
}

func TestMemoryBudgetRefusesNewSessions(t *testing.T) {
	saved := maxHeldBytes
	t.Cleanup(func() { maxHeldBytes = saved })
	maxHeldBytes = heldBytes.Load() + 1024

	served := make(chan struct{}, 1)
	release := make(chan struct{})
	p := &persona{h: func(ctx context.Context, s *Session) {
		io.ReadFull(s, make([]byte, 2048))
		served <- struct{}{}
		<-release
	}}
	a, b := net.Pipe()
	defer b.Close()
	done := make(chan *Session, 1)
	go func() { done <- serveWith(context.Background(), p, p.h, "budget_test", a, 1, DefaultLimits) }()
	b.Write(make([]byte, 2048))
	<-served

	c, d := net.Pipe()
	defer d.Close()
	ran := false
	q := &persona{h: func(ctx context.Context, s *Session) { ran = true }}
	s := serveWith(context.Background(), q, q.h, "budget_test2", c, 1, DefaultLimits)
	if ran || s == nil {
		t.Fatalf("session ran=%v with the budget spent", ran)
	}
	if _, err := d.Write([]byte("x")); err == nil {
		t.Fatal("refused connection still open")
	}

	close(release)
	<-done
	if heldBytes.Load() >= maxHeldBytes {
		t.Fatalf("budget not returned: held %d", heldBytes.Load())
	}
	e, f := net.Pipe()
	defer f.Close()
	ran = false
	go f.Close()
	serveWith(context.Background(), q, q.h, "budget_test2", e, 1, DefaultLimits)
	if !ran {
		t.Fatal("a new session was refused after the budget came back")
	}
}
