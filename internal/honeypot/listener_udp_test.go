package honeypot

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

// udpEchoCollector answers each datagram to its source and ends the session
// once the source has gone quiet, reporting how many datagrams it saw.
func udpEchoCollector(sessions *atomic.Int32) PacketCollector {
	return PacketCollector{
		Persona: func(port int, persona string) string {
			if persona == "" {
				return "echo"
			}
			return persona
		},
		Serve: func(ctx context.Context, pc net.PacketConn, src *net.UDPAddr, in <-chan []byte, port int, persona string) *Attack {
			sessions.Add(1)
			n := 0
			for {
				select {
				case b := <-in:
					n++
					pc.WriteTo(b, src)
				case <-time.After(200 * time.Millisecond):
					return &Attack{ID: persona, SourceIP: src.IP.String(), SourcePort: src.Port, TargetPort: port, PayloadSize: n}
				}
			}
		},
	}
}

func TestUDPDatagramsBecomeOneAttackPerSource(t *testing.T) {
	var sessions atomic.Int32
	h := New(Config{Tier: "pro", PortModes: map[int]config.PortMode{5060: {Mode: "collector", Persona: "sip"}}})
	h.SetPacketCollector(udpEchoCollector(&sessions))
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.servePackets(ctx, pc, 5060)
	defer pc.Close()

	var clients []*net.UDPConn
	for i := 0; i < 2; i++ {
		c, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		clients = append(clients, c)
	}
	buf := make([]byte, 64)
	for _, c := range clients {
		for j := 0; j < 3; j++ {
			c.Write([]byte("ping"))
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if n, err := c.Read(buf); err != nil || string(buf[:n]) != "ping" {
				t.Fatalf("echo: %q %v", buf[:n], err)
			}
		}
	}
	got := map[int]int{}
	for i := 0; i < 2; i++ {
		select {
		case a := <-h.attacks:
			if a.ID != "sip" || a.TargetPort != 5060 {
				t.Fatalf("attack %+v", a)
			}
			got[a.SourcePort] = a.PayloadSize
		case <-time.After(3 * time.Second):
			t.Fatal("no attack emitted")
		}
	}
	for _, c := range clients {
		if got[c.LocalAddr().(*net.UDPAddr).Port] != 3 {
			t.Errorf("per-source datagrams = %v", got)
		}
	}
	if sessions.Load() != 2 {
		t.Errorf("sessions = %d, want one per source", sessions.Load())
	}
}

func TestUDPOnlyOnCollectorPortsWithUDPPersona(t *testing.T) {
	var sessions atomic.Int32
	h := New(Config{PortModes: map[int]config.PortMode{
		5060: {Mode: "collector"},
		22:   {Mode: "collector", Persona: "ssh"},
		23:   {Mode: "tarpit"},
	}})
	pk := udpEchoCollector(&sessions)
	inner := pk.Persona
	pk.Persona = func(port int, persona string) string {
		if persona == "ssh" {
			return ""
		}
		return inner(port, persona)
	}
	h.SetPacketCollector(pk)
	if h.udpPersona(5060) != "echo" || h.udpPersona(22) != "" || h.udpPersona(23) != "" || h.udpPersona(80) != "" {
		t.Fatalf("udpPersona: 5060=%q 22=%q 23=%q", h.udpPersona(5060), h.udpPersona(22), h.udpPersona(23))
	}
	if New(Config{PortModes: map[int]config.PortMode{5060: {Mode: "collector"}}}).udpPersona(5060) != "" {
		t.Fatal("UDP without a packet collector")
	}
}

// Sources past the cap are dropped, so a spoofed-source flood holds at most
// maxUDPSources sessions.
func TestUDPSourceCap(t *testing.T) {
	h := New(Config{PortModes: map[int]config.PortMode{5060: {Mode: "collector"}}})
	var sessions atomic.Int32
	h.SetPacketCollector(udpEchoCollector(&sessions))
	if u := h.startUDPSource(context.Background(), nil, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, 5060, maxUDPSources, func() {}); u != nil {
		t.Fatal("source admitted over the cap")
	}
}

func TestUDPPerIPExcessIsNeverBanned(t *testing.T) {
	h := New(Config{PortModes: map[int]config.PortMode{5060: {Mode: "collector"}}})
	var sessions atomic.Int32
	h.SetPacketCollector(udpEchoCollector(&sessions))
	src := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 1}
	for i := 0; i < maxConnsPerIP; i++ {
		h.acquireIP(sourceKey(src.IP))
	}
	if u := h.startUDPSource(context.Background(), nil, src, 5060, 0, func() {}); u != nil {
		t.Fatal("source admitted over the per-IP cap")
	}
	select {
	case a := <-h.attacks:
		if a.WasBanned || !a.SourceUnverified {
			t.Fatalf("a spoofable datagram source was marked for a ban: banned=%v unverified=%v", a.WasBanned, a.SourceUnverified)
		}
	default:
		t.Fatal("no attack recorded for the first excess datagram")
	}
}

// The platform keeps unverified sources out of fleet and AI bans by this flag;
// a verified datagram session must not carry it.
func TestUDPSessionMarksUnverifiedSource(t *testing.T) {
	for _, verified := range []bool{false, true} {
		h := New(Config{PortModes: map[int]config.PortMode{5060: {Mode: "collector"}}})
		h.SetPacketCollector(PacketCollector{
			Persona: func(int, string) string { return "sip" },
			Serve: func(ctx context.Context, pc net.PacketConn, src *net.UDPAddr, in <-chan []byte, port int, persona string) *Attack {
				return &Attack{ID: "x", SourceIP: src.IP.String(), WasBanned: verified}
			},
		})
		src := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 5}
		if u := h.startUDPSource(context.Background(), nil, src, 5060, 0, func() {}); u == nil {
			t.Fatal("source not admitted")
		}
		select {
		case a := <-h.attacks:
			if a.SourceUnverified == verified {
				t.Fatalf("verified=%v gave SourceUnverified=%v", verified, a.SourceUnverified)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no attack")
		}
	}
}
