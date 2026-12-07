package agent

import (
	"bufio"
	"context"
	"net"
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/service"
)

func init() {
	service.Register("agent_test_echo", []int{65101}, func(ctx context.Context, s *service.Session) {
		line, _ := bufio.NewReader(s).ReadString('\n')
		s.AddCommand(line)
		s.SetAttackType("echo_probe")
		s.Write([]byte("hi\n"))
	})
	service.Register("agent_test_panic", nil, func(ctx context.Context, s *service.Session) {
		bufio.NewReader(s).ReadString('\n')
		s.SetAttackType("before_panic")
		var m map[string]int
		m["boom"]++
	})
}

func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if client, err = net.Dial("tcp4", l.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if server, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func TestCollectorUsesDefaultPersona(t *testing.T) {
	client, server := tcpPair(t)
	go func() {
		client.Write([]byte("ping\n"))
		bufio.NewReader(client).ReadString('\n')
		client.Close()
	}()
	a := newCollector("pro", t.TempDir())(context.Background(), server, 65101, "")
	if a == nil || a.Service != "agent_test_echo" || a.AttackType != "echo_probe" || a.BannerSent != "hi\n" {
		t.Fatalf("attack %+v", a)
	}
}

func TestCollectorWithoutHandlerDeclines(t *testing.T) {
	_, server := tcpPair(t)
	if a := newCollector("pro", "")(context.Background(), server, 65102, "no_such_persona"); a != nil {
		t.Fatalf("got %+v, want nil so the tarpit path serves the port", a)
	}
}

func TestCollectorSurvivesHandlerPanic(t *testing.T) {
	client, server := tcpPair(t)
	go client.Write([]byte("USER root\n"))
	a := newCollector("pro", t.TempDir())(context.Background(), server, 65103, "agent_test_panic")
	if a == nil || a.AttackType != "before_panic" || a.PayloadSize != len("USER root\n") {
		t.Fatalf("attack after panic %+v", a)
	}
}
