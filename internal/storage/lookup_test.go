package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

func TestGetAttackByIDAndPrefix(t *testing.T) {
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	for _, id := range []string{"0f1e2d3c-aaaa-4bbb-8ccc-000000000001", "0f1e2d3c-aaaa-4bbb-8ccc-000000000002", "7a7a7a7a-0000-4000-8000-000000000003"} {
		if err := s.SaveAttack(&honeypot.Attack{ID: id, Timestamp: now, SourceIP: "192.0.2.1", TargetPort: 22, Service: "ssh"}); err != nil {
			t.Fatal(err)
		}
	}

	if a, err := s.GetAttack("0f1e2d3c-aaaa-4bbb-8ccc-000000000002"); err != nil || a.ID != "0f1e2d3c-aaaa-4bbb-8ccc-000000000002" {
		t.Fatalf("full ID: %v %v", a, err)
	}
	if a, err := s.GetAttack("7A7A"); err != nil || a.TargetPort != 22 {
		t.Fatalf("unique prefix: %v %v", a, err)
	}
	if _, err := s.GetAttack("0f1e2d3c"); err == nil {
		t.Fatal("ambiguous prefix accepted")
	}
	if _, err := s.GetAttack("ffff"); !errors.Is(err, ErrAttackNotFound) {
		t.Fatalf("missing ID: %v", err)
	}
	if _, err := s.GetAttack("%"); err == nil {
		t.Fatal("wildcard accepted")
	}
}

func TestGetAttacksSince(t *testing.T) {
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	for i, age := range []time.Duration{time.Minute, 2 * time.Hour, 48 * time.Hour} {
		s.SaveAttack(&honeypot.Attack{ID: string(rune('a' + i)), Timestamp: now.Add(-age), SourceIP: "192.0.2.1", TargetPort: 23})
	}
	all, err := s.GetAttacksSince(time.Time{}, 0)
	if err != nil || len(all) != 3 || all[0].ID != "a" {
		t.Fatalf("all: %d %v", len(all), err)
	}
	recent, err := s.GetAttacksSince(now.Add(-24*time.Hour), 0)
	if err != nil || len(recent) != 2 {
		t.Fatalf("last 24h: %d %v", len(recent), err)
	}
	if one, _ := s.GetAttacksSince(time.Time{}, 1); len(one) != 1 {
		t.Fatalf("limit ignored: %d", len(one))
	}
}
