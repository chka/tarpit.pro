package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

func TestBaitFromRoundTrip(t *testing.T) {
	s, err := NewSQLiteStore(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SaveAttack(&honeypot.Attack{ID: "b1", Timestamp: time.Now(), SourceIP: "203.0.113.5", TargetPort: 22, Service: "ssh", BaitFrom: "198.51.100.9"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetRecentAttacks(5)
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v %v", got, err)
	}
	if got[0].BaitFrom != "198.51.100.9" {
		t.Fatalf("BaitFrom = %q", got[0].BaitFrom)
	}
}
