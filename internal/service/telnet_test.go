package service

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const elfHex = "7f454c46010101000000000000000000020028000100000054800000340000000000000000000005340020000100280000000000"

// telnetRun serves one connection with the telnet persona, writes everything
// up front like a bot, half-closes and returns what the server said and the
// finished session.
func telnetRun(t *testing.T, input []byte) ([]byte, *Session) {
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
		done <- Serve(context.Background(), "telnet", c, 23)
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(input); err != nil {
		t.Fatal(err)
	}
	c.(*net.TCPConn).CloseWrite()
	out, _ := io.ReadAll(c)
	select {
	case s := <-done:
		if s == nil {
			t.Fatal("no session (persona missing?)")
		}
		return out, s
	case <-time.After(5 * time.Second):
		t.Fatal("telnet session still running")
	}
	return nil, nil
}

func TestTelnetIACStripped(t *testing.T) {
	var in bytes.Buffer
	in.Write([]byte("ro"))
	in.Write([]byte{255, 251, 24, 255, 255})
	in.WriteString("ot\r\n")
	in.WriteString("pw1\r\n")
	in.WriteString("root\r\npw2\r\n")
	in.WriteString("root\r\npw3\r\n")
	in.Write([]byte("who"))
	in.Write([]byte{255, 253, 1, 255, 250, 24, 0, 'x', 't', 255, 240})
	in.WriteString("ami\r\n")
	_, s := telnetRun(t, in.Bytes())
	a := s.Attack(testRemote, time.Now(), "pro", "")
	if len(a.Commands) < 4 {
		t.Fatalf("commands %q", a.Commands)
	}
	for _, c := range a.Commands {
		if strings.IndexByte(c, 255) >= 0 || strings.ContainsRune(c, 0xfffd) {
			t.Fatalf("IAC in command %q", c)
		}
	}
	if a.Commands[0] != "login root:pw1" || a.Commands[len(a.Commands)-1] != "whoami" {
		t.Fatalf("commands %q", a.Commands)
	}
	if a.AttackType != "telnet_session" {
		t.Fatalf("type %q", a.AttackType)
	}
}

func TestTelnetBruteforceNeverLoggedIn(t *testing.T) {
	out, s := telnetRun(t, []byte("root\r\nx\r\nadmin\r\ny\r\n"))
	if !strings.Contains(string(out), "Login incorrect") {
		t.Fatalf("out %q", out)
	}
	if a := s.Attack(testRemote, time.Now(), "pro", ""); a.AttackType != "telnet_bruteforce" || len(a.Commands) != 2 {
		t.Fatalf("type %q commands %q", a.AttackType, a.Commands)
	}
}
