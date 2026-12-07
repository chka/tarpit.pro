package honeypot

import (
	"bufio"
	"context"
	"net"
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

func TestPerSourceConnectionCap(t *testing.T) {
	h := New(Config{})
	for i := 0; i < maxConnsPerIP; i++ {
		if ok, _ := h.acquireIP("203.0.113.9"); !ok {
			t.Fatalf("connection %d rejected below the cap", i+1)
		}
	}
	ok, first := h.acquireIP("203.0.113.9")
	if ok || !first {
		t.Fatalf("first excess: admitted=%v firstExcess=%v", ok, first)
	}
	if ok, first := h.acquireIP("203.0.113.9"); ok || first {
		t.Fatalf("second excess must be dropped silently: admitted=%v firstExcess=%v", ok, first)
	}
	if ok, _ := h.acquireIP("203.0.113.10"); !ok {
		t.Fatal("other sources must be unaffected")
	}
	for i := 0; i < maxConnsPerIP; i++ {
		h.releaseIP("203.0.113.9")
	}
	if ok, _ := h.acquireIP("203.0.113.9"); !ok {
		t.Fatal("source should be admitted again after its connections close")
	}
}

func TestSourceKeyGroupsIPv6By64(t *testing.T) {
	a := sourceKey(net.ParseIP("2001:db8:1:2::1"))
	b := sourceKey(net.ParseIP("2001:db8:1:2:ffff::9"))
	c := sourceKey(net.ParseIP("2001:db8:1:3::1"))
	if a != b || a == c {
		t.Fatalf("got %q %q %q", a, b, c)
	}
	if sourceKey(net.ParseIP("198.51.100.4")) != "198.51.100.4" {
		t.Fatal("IPv4 keys must be the address itself")
	}
}

func acceptOne(t *testing.T) (client, server net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err = net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err = l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func TestCollectorModeDispatch(t *testing.T) {
	var gotPort int
	var gotPersona string
	h := New(Config{
		Tier:      "pro",
		PortModes: map[int]config.PortMode{2525: {Mode: "collector", Persona: "smtp"}},
		Collector: func(ctx context.Context, conn net.Conn, port int, persona string) *Attack {
			gotPort, gotPersona = port, persona
			return &Attack{ID: "from-collector", TargetPort: port}
		},
	})
	client, server := acceptOne(t)
	defer client.Close()
	h.handleConnection(context.Background(), server, 2525)

	a := <-h.attacks
	if a.ID != "from-collector" || gotPort != 2525 || gotPersona != "smtp" {
		t.Fatalf("attack %+v port %d persona %q", a, gotPort, gotPersona)
	}
}

func TestCollectorDeclinedFallsBackToTarpit(t *testing.T) {
	h := New(Config{
		Tier:      "pro",
		PortModes: map[int]config.PortMode{22: {Mode: "collector"}},
		Collector: func(ctx context.Context, conn net.Conn, port int, persona string) *Attack {
			return nil
		},
	})
	client, server := acceptOne(t)
	go func() {
		bufio.NewReader(client).ReadString('\n')
		client.Close()
	}()
	h.handleConnection(context.Background(), server, 22)

	a := <-h.attacks
	if a.BannerSent != GetBanner(22) {
		t.Fatalf("fallback did not take the tarpit path: banner %q", a.BannerSent)
	}
}

func TestTarpitPortIgnoresCollector(t *testing.T) {
	called := false
	h := New(Config{
		Tier: "pro",
		Collector: func(ctx context.Context, conn net.Conn, port int, persona string) *Attack {
			called = true
			return &Attack{}
		},
	})
	client, server := acceptOne(t)
	go func() {
		bufio.NewReader(client).ReadString('\n')
		client.Close()
	}()
	h.handleConnection(context.Background(), server, 22)
	<-h.attacks
	if called {
		t.Fatal("collector used on a tarpit port")
	}
}
