package service

import (
	"net"
	"testing"
)

func TestSetMaxBytesKeepsLargeUploads(t *testing.T) {
	saved := DefaultLimits.MaxBytes
	defer func() { DefaultLimits.MaxBytes = saved }()
	if n := SetMaxBytes(1 << 20); n != minSessionBytes {
		t.Fatalf("floor: %d", n)
	}
	savedHeld := maxHeldBytes
	defer func() { maxHeldBytes = savedHeld }()
	if n := SetMaxBytes(1 << 40); n > maxSessionBytes || n > maxHeldBytes-headroom && n != minSessionBytes {
		t.Fatalf("ceiling: %d (held budget %d)", n, maxHeldBytes)
	}
	if ram := totalRAM(); ram > 0 && maxHeldBytes < ram*4/10 {
		t.Fatalf("held budget %d not sized to RAM %d", maxHeldBytes, ram)
	}
	SetMaxBytes(15 << 20)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	s := NewSession(a, "ssh", 22, Limits{})
	defer s.release()
	s.AddFile("WZGFHJNq", make([]byte, 12<<20))
	if len(s.files) != 1 || len(s.files[0].data) != 12<<20 {
		t.Fatalf("12 MiB upload cut to %d bytes", len(s.files[0].data))
	}
	s.AddFile("second", make([]byte, 8<<20))
	if s.fileBytes != 15<<20 {
		t.Fatalf("session budget not enforced: %d", s.fileBytes)
	}
}

func TestSessionsShareTheBudget(t *testing.T) {
	savedHeld, savedMax := maxHeldBytes, DefaultLimits.MaxBytes
	defer func() { maxHeldBytes, DefaultLimits.MaxBytes = savedHeld, savedMax }()
	maxHeldBytes = heldBytes.Load() + 10<<20
	DefaultLimits.MaxBytes = 64 << 20
	var sessions []*Session
	for i := 0; i < 4; i++ {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		s := NewSession(a, "ssh", 22, Limits{})
		defer s.release()
		s.AddFile("f", make([]byte, 8<<20))
		sessions = append(sessions, s)
	}
	total := 0
	for _, s := range sessions {
		for _, f := range s.files {
			total += len(f.data)
		}
	}
	if total > 10<<20 {
		t.Fatalf("four sessions held %d bytes past a 10 MiB shared budget", total)
	}
}
