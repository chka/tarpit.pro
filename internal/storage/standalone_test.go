package storage

import (
	"fmt"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

func saveAged(t *testing.T, s *SQLiteStore, n int, age time.Duration) {
	t.Helper()
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%08x-0000-4000-8000-%012d", int(age.Hours()), i)
		if err := s.SaveAttack(&honeypot.Attack{ID: id, Timestamp: time.Now().Add(-age), SourceIP: "192.0.2.1", TargetPort: 22}); err != nil {
			t.Fatal(err)
		}
	}
}

// A standalone agent never syncs, so its history must survive the linked
// rule that drops unsynced rows after a day.
func TestStandaloneCleanupKeepsHistory(t *testing.T) {
	m, err := NewSyncManager(SyncConfig{DataDir: t.TempDir()}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.store.Close()
	saveAged(t, m.store, 3, 2*time.Hour)
	saveAged(t, m.store, 2, 10*24*time.Hour)
	saveAged(t, m.store, 1, 100*24*time.Hour)

	m.cleanupStandalone()
	if n, _ := m.store.UnsyncedCount(); n != 5 {
		t.Fatalf("after standalone cleanup: %d rows, want 5 (only the 100 day old one goes)", n)
	}
	if _, err := m.store.EnforceTotalCap(4); err != nil {
		t.Fatal(err)
	}
	if n, _ := m.store.UnsyncedCount(); n != 4 {
		t.Fatalf("after cap: %d rows, want 4", n)
	}
}

// Linking a standalone server must not upload its old history in bulk.
func TestRetireStaleUnsynced(t *testing.T) {
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	saveAged(t, s, 2, time.Hour)
	saveAged(t, s, 3, 48*time.Hour)
	if n, err := s.RetireStaleUnsynced(24 * time.Hour); err != nil || n != 3 {
		t.Fatalf("retired %d (%v), want 3", n, err)
	}
	if n, _ := s.UnsyncedCount(); n != 2 {
		t.Fatalf("unsynced %d, want 2", n)
	}
}
