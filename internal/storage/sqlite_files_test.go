package storage

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	_ "modernc.org/sqlite"
)

// An attack resent from SQLite after the stream was down must carry the same
// files, file names and unverified-source mark the live send would have.
func TestResentAttackKeepsFilesAndSourceFlag(t *testing.T) {
	dir := t.TempDir()
	// A database from before the columns existed is upgraded in place.
	old, err := sql.Open("sqlite", filepath.Join(dir, "attacks.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE attacks (id TEXT PRIMARY KEY, timestamp DATETIME NOT NULL, source_ip TEXT NOT NULL,
		source_port INTEGER, target_port INTEGER NOT NULL, service TEXT, attack_type TEXT, payload_hex TEXT, payload_ascii TEXT,
		payload_size INTEGER, credentials TEXT, commands TEXT, exploits TEXT, banner_sent TEXT, duration REAL,
		was_banned INTEGER DEFAULT 1, synced INTEGER DEFAULT 0, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	old.Close()

	s, err := NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	in := &honeypot.Attack{
		ID: "a1", Timestamp: time.Now(), SourceIP: "192.0.2.1", TargetPort: 5060, Service: "sip",
		PayloadTotal: 3 << 20, SourceUnverified: true,
		Files: []honeypot.PayloadFileRef{
			{Index: 0, Name: "transcript", Size: 4, SHA256: "aa"},
			{Index: 1, Name: "dropper.sh", Size: 5, SHA256: "bb"},
			{Index: 2, Name: "big.bin", Size: 2 << 20, SHA256: "cc", Path: "/spill/a1-2.bin"},
		},
		FileData: map[int][]byte{0: []byte("ping"), 1: {0, 1, 2, 0xff, 'x'}},
	}
	if err := s.SaveAttack(in); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetUnsyncedAttacks(10)
	if err != nil || len(got) != 1 {
		t.Fatalf("unsynced %v %v", got, err)
	}
	a := got[0]
	if !a.SourceUnverified || a.PayloadTotal != 3<<20 || len(a.Files) != 3 || a.Files[1].Name != "dropper.sh" ||
		a.Files[2].SHA256 != "cc" || string(a.FileData[0]) != "ping" || string(a.FileData[1]) != "\x00\x01\x02\xffx" {
		t.Fatalf("resent attack lost data: %+v", a)
	}

	if err := s.MarkSynced([]string{"a1"}); err != nil {
		t.Fatal(err)
	}
	recent, err := s.GetRecentAttacks(1)
	if err != nil || len(recent) != 1 || recent[0].FileData != nil || len(recent[0].Files) != 3 {
		t.Fatalf("synced row should drop file data only: %+v %v", recent, err)
	}
}
