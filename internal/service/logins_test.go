package service

import (
	"fmt"
	"net"
	"testing"
	"time"
)

type remoteConn struct {
	net.Conn
	addr net.Addr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.addr }

func TestLoginAttemptsCarryAcrossSessions(t *testing.T) {
	t.Cleanup(func() { logins = &loginBook{m: make(map[string]loginEntry)} })
	logins = &loginBook{m: make(map[string]loginEntry)}
	src := &net.TCPAddr{IP: net.IPv4(203, 0, 113, 50), Port: 40000}
	session := func(persona string, addr net.Addr) *Session {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return NewSession(remoteConn{a, addr}, persona, 22, DefaultLimits)
	}
	// One guess per connection, as most bots do: the third connection's
	// guess is the DefaultLoginAfter attempt.
	for i := 1; i <= DefaultLoginAfter; i++ {
		s := session("ssh", src)
		s.AddCredential("root", fmt.Sprint(i))
		if got := s.LoginAttempts(); got != i {
			t.Fatalf("connection %d: attempt %d", i, got)
		}
	}
	// A returning source still has to type one password in a new session.
	s := session("ssh", src)
	if s.LoginAttempts() != 0 {
		t.Fatal("a session with no guesses yet must count none")
	}
	s.AddCredential("root", "x")
	if s.LoginAttempts() != DefaultLoginAfter {
		t.Fatalf("returning source: attempt %d", s.LoginAttempts())
	}
	// Other personas, other sources and loopback start from scratch.
	for _, c := range []struct {
		persona string
		addr    net.Addr
	}{
		{"ftp", src},
		{"ssh", &net.TCPAddr{IP: net.IPv4(203, 0, 113, 51), Port: 1}},
		{"ssh", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}},
	} {
		s := session(c.persona, c.addr)
		s.AddCredential("a", "b")
		if s.LoginAttempts() != 1 {
			t.Fatalf("%s from %v: attempt %d", c.persona, c.addr, s.LoginAttempts())
		}
	}
}

func TestLoginBookExpiresAndStaysBounded(t *testing.T) {
	b := &loginBook{m: make(map[string]loginEntry)}
	now := time.Now()
	b.attempt("k", now)
	if b.attempt("k", now.Add(loginTTL+time.Second)) != 0 {
		t.Fatal("an attempt older than loginTTL still counted")
	}
	for i := 0; i < loginCap+500; i++ {
		b.attempt(fmt.Sprint(i), now)
	}
	if len(b.m) > loginCap {
		t.Fatalf("book holds %d entries, cap %d", len(b.m), loginCap)
	}
}
