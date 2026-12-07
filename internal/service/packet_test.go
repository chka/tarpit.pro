package service

import (
	"net"
	"testing"
	"time"
)

func TestPacketReflectionBound(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	in := make(chan []byte, 4)
	c := NewPacketSession(pc, peer.LocalAddr(), in)
	defer c.Close()
	got := func() int {
		peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 4096)
		n, _, err := peer.ReadFrom(buf)
		if err != nil {
			return -1
		}
		return n
	}
	buf := make([]byte, 65535)

	in <- make([]byte, 100)
	c.Read(buf)
	c.Write(make([]byte, 101))
	if n := got(); n != -1 {
		t.Fatalf("first exchange reflected %d bytes for 100", n)
	}
	c.Write(make([]byte, 100))
	if n := got(); n != 100 {
		t.Fatalf("equal-size reply dropped: %d", n)
	}

	in <- make([]byte, 100)
	c.Read(buf)
	c.Write(make([]byte, 300))
	if n := got(); n != 300 {
		t.Fatalf("trusted source reply dropped: %d", n)
	}
	c.Write(make([]byte, 1))
	if n := got(); n != -1 {
		t.Fatalf("reply past %dx of input sent", packetMaxGain)
	}

	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := c.Read(buf); err == nil || !err.(net.Error).Timeout() {
		t.Fatalf("idle read = %v, want timeout", err)
	}
}

func TestPacketAttackBannedOnlyWhenVerified(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	remote := &net.TCPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 5060}
	for _, verified := range []bool{false, true} {
		s := NewSession(NewPacketSession(pc, pc.LocalAddr(), make(chan []byte)), "sip", 5060, udpLimits)
		if verified {
			s.SetVerifiedSource()
		}
		for _, tier := range []string{"free", "pro"} {
			if got := s.Attack(remote, time.Now(), tier, t.TempDir()).WasBanned; got != verified {
				t.Fatalf("verified=%v tier=%s: WasBanned=%v", verified, tier, got)
			}
		}
		s.Close()
	}
	a, b := net.Pipe()
	defer b.Close()
	s := NewSession(a, "ssh", 22, DefaultLimits)
	defer s.Close()
	if !s.Attack(remote, time.Now(), "free", t.TempDir()).WasBanned {
		t.Fatal("a stream source is proven by its handshake and must stay bannable")
	}
}
