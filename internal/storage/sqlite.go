package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	_ "modernc.org/sqlite"
)

// defaultMaxAge is how long a synced attack stays in the local database. The
// platform keeps the long-term record; local rows serve the CLI and recent
// inspection.
const defaultMaxAge = 7 * 24 * time.Hour

// SQLiteStore is the local attack database and the outbox for delivery to
// the platform. mu orders operations within this process: writers take it
// exclusively so a multi-statement write is not interleaved, readers share
// it.
type SQLiteStore struct {
	db     *sql.DB
	mu     sync.RWMutex
	path   string
	maxAge time.Duration // How long to keep attacks before cleanup
}

// NewSQLiteStore opens (creating if needed) attacks.db in dataDir and brings
// its schema up to date. The directory is created owner-only because the
// database holds captured payloads and credentials.
func NewSQLiteStore(dataDir string) (*SQLiteStore, error) {
	// Ensure directory exists
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create data directory: %w", err)
	}

	dbPath := filepath.Join(dataDir, "attacks.db")

	// modernc.org/sqlite reads pragmas from "_pragma=name(value)" parameters
	// and ignores the "_journal_mode" and "_busy_timeout" spellings used by
	// other drivers, so as written these two settings do not take effect and
	// the database uses SQLite's defaults (rollback journal, no busy wait).
	db, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// SQLite allows one writer at a time. With a single pooled connection the
	// agent's goroutines queue for it in database/sql instead of meeting
	// SQLITE_BUSY from each other, and the connection is never recycled so
	// per-connection state lives as long as the store.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	store := &SQLiteStore{
		db:     db,
		path:   dbPath,
		maxAge: defaultMaxAge,
	}

	if err := store.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	return store, nil
}

// migrate creates any missing table or index and adds any missing column.
// Every statement is idempotent, so it runs on every start and upgrades an
// older database in place without a schema version number.
func (s *SQLiteStore) migrate() error {
	migrations := []string{
		`CREATE TABLE IF NOT EXISTS attacks (
			id TEXT PRIMARY KEY,
			timestamp DATETIME NOT NULL,
			source_ip TEXT NOT NULL,
			source_port INTEGER,
			target_port INTEGER NOT NULL,
			service TEXT,
			attack_type TEXT,
			payload_hex TEXT,
			payload_ascii TEXT,
			payload_size INTEGER,
			credentials TEXT,
			commands TEXT,
			exploits TEXT,
			banner_sent TEXT,
			duration REAL,
			was_banned INTEGER DEFAULT 1,
			synced INTEGER DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_attacks_synced ON attacks(synced)`,
		`CREATE INDEX IF NOT EXISTS idx_attacks_timestamp ON attacks(timestamp DESC)`,
		`CREATE TABLE IF NOT EXISTS sync_state (
			key TEXT PRIMARY KEY,
			value TEXT,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
	}

	for _, m := range migrations {
		if _, err := s.db.Exec(m); err != nil {
			return err
		}
	}
	return s.addColumns(map[string]string{
		// A collector attack resent from here instead of the live stream
		// must keep its files and its unverified-source mark.
		"files":             "TEXT",
		"file_data":         "BLOB",
		"payload_total":     "INTEGER",
		"source_unverified": "INTEGER DEFAULT 0",
		// links an address that reused maze bait to the one the bait was made for
		"bait_from": "TEXT",
	})
}

// addColumns adds the columns an older attacks table lacks; SQLite has no
// ADD COLUMN IF NOT EXISTS.
func (s *SQLiteStore) addColumns(cols map[string]string) error {
	rows, err := s.db.Query(`SELECT name FROM pragma_table_info('attacks')`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	names := make([]string, 0, len(cols))
	for name := range cols {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if have[name] {
			continue
		}
		if _, err := s.db.Exec(`ALTER TABLE attacks ADD COLUMN ` + name + ` ` + cols[name]); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the database.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// SaveAttack inserts attack as unsynced. Inserting an ID that already exists
// is a no-op (ON CONFLICT DO NOTHING), so saving the same attack twice can
// neither fail nor reset its synced flag.
func (s *SQLiteStore) SaveAttack(attack *honeypot.Attack) error {
	// Skip storage for test attacks - they are transient (dashboard display only)
	if attack.IsTest {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var credentialsJSON, commandsJSON, exploitsJSON []byte
	var err error

	if attack.Credentials != nil {
		credentialsJSON, err = json.Marshal(attack.Credentials)
		if err != nil {
			return fmt.Errorf("failed to marshal credentials: %w", err)
		}
	}
	if len(attack.Commands) > 0 {
		commandsJSON, err = json.Marshal(attack.Commands)
		if err != nil {
			return fmt.Errorf("failed to marshal commands: %w", err)
		}
	}
	if len(attack.Exploits) > 0 {
		exploitsJSON, err = json.Marshal(attack.Exploits)
		if err != nil {
			return fmt.Errorf("failed to marshal exploits: %w", err)
		}
	}

	var filesJSON, fileDataJSON []byte
	if len(attack.Files) > 0 {
		if filesJSON, err = json.Marshal(attack.Files); err != nil {
			return fmt.Errorf("failed to marshal files: %w", err)
		}
	}
	if len(attack.FileData) > 0 {
		if fileDataJSON, err = json.Marshal(attack.FileData); err != nil {
			return fmt.Errorf("failed to marshal file data: %w", err)
		}
	}

	_, err = s.db.Exec(`
		INSERT INTO attacks (
			id, timestamp, source_ip, source_port, target_port, service,
			attack_type, payload_hex, payload_ascii, payload_size,
			credentials, commands, exploits, banner_sent, duration, was_banned, synced,
			files, file_data, payload_total, source_unverified, bait_from
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING
	`,
		attack.ID, attack.Timestamp, attack.SourceIP, attack.SourcePort,
		attack.TargetPort, attack.Service, attack.AttackType,
		attack.PayloadHex, attack.PayloadASCII, attack.PayloadSize,
		credentialsJSON, commandsJSON, exploitsJSON,
		attack.BannerSent, attack.Duration, boolToInt(attack.WasBanned),
		filesJSON, fileDataJSON, attack.PayloadTotal, boolToInt(attack.SourceUnverified), attack.BaitFrom,
	)

	return err
}

// GetRecentAttacks returns up to limit attacks, newest first, synced or not.
func (s *SQLiteStore) GetRecentAttacks(limit int) ([]*honeypot.Attack, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`
		SELECT id, timestamp, source_ip, source_port, target_port, service,
		       attack_type, payload_hex, payload_ascii, payload_size,
		       credentials, commands, exploits, banner_sent, duration, was_banned,
		       files, file_data, payload_total, source_unverified, bait_from
		FROM attacks
		ORDER BY timestamp DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var attacks []*honeypot.Attack
	for rows.Next() {
		attack, err := scanAttack(rows)
		if err != nil {
			return nil, err
		}
		attacks = append(attacks, attack)
	}

	return attacks, rows.Err()
}

// ErrAttackNotFound is returned by GetAttack when no stored attack matches.
var ErrAttackNotFound = fmt.Errorf("attack not found in local storage")

// GetAttack returns the stored attack whose ID is id or starts with it, so
// the CLI accepts the short IDs it prints. A prefix that matches more than
// one attack is an error. The ID is restricted to UUID characters before it
// reaches the query, and the query fetches at most two rows, enough to tell
// "unique" from "ambiguous". An exact match sorts first and always wins.
func (s *SQLiteStore) GetAttack(id string) (*honeypot.Attack, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" || strings.Trim(id, "0123456789abcdef-") != "" {
		return nil, fmt.Errorf("invalid attack ID %q", id)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`
		SELECT id, timestamp, source_ip, source_port, target_port, service,
		       attack_type, payload_hex, payload_ascii, payload_size,
		       credentials, commands, exploits, banner_sent, duration, was_banned,
		       files, file_data, payload_total, source_unverified, bait_from
		FROM attacks
		WHERE id = ? OR substr(id, 1, ?) = ?
		ORDER BY (id = ?) DESC
		LIMIT 2
	`, id, len(id), id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var found []*honeypot.Attack
	for rows.Next() {
		a, err := scanAttack(rows)
		if err != nil {
			return nil, err
		}
		found = append(found, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	switch {
	case len(found) == 0:
		return nil, ErrAttackNotFound
	case found[0].ID == id || len(found) == 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("attack ID prefix %q matches more than one attack; give more characters", id)
}

// GetAttacksSince returns stored attacks at or after since, newest first.
// A limit of zero or less returns them all.
func (s *SQLiteStore) GetAttacksSince(since time.Time, limit int) ([]*honeypot.Attack, error) {
	if limit <= 0 {
		limit = -1 // SQLite: no limit
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`
		SELECT id, timestamp, source_ip, source_port, target_port, service,
		       attack_type, payload_hex, payload_ascii, payload_size,
		       credentials, commands, exploits, banner_sent, duration, was_banned,
		       files, file_data, payload_total, source_unverified, bait_from
		FROM attacks
		WHERE timestamp >= ?
		ORDER BY timestamp DESC
		LIMIT ?
	`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var attacks []*honeypot.Attack
	for rows.Next() {
		a, err := scanAttack(rows)
		if err != nil {
			return nil, err
		}
		attacks = append(attacks, a)
	}
	return attacks, rows.Err()
}

// GetUnsyncedAttacks returns up to limit unsynced attacks, oldest first, so
// a backlog drains in the order the attacks happened.
func (s *SQLiteStore) GetUnsyncedAttacks(limit int) ([]*honeypot.Attack, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`
		SELECT id, timestamp, source_ip, source_port, target_port, service,
		       attack_type, payload_hex, payload_ascii, payload_size,
		       credentials, commands, exploits, banner_sent, duration, was_banned,
		       files, file_data, payload_total, source_unverified, bait_from
		FROM attacks
		WHERE synced = 0
		ORDER BY timestamp ASC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var attacks []*honeypot.Attack
	for rows.Next() {
		attack, err := scanAttack(rows)
		if err != nil {
			return nil, err
		}
		attacks = append(attacks, attack)
	}

	return attacks, rows.Err()
}

// MarkSynced flags the given attacks as stored by the platform. All IDs are
// updated in one transaction, which is both atomic and far faster than one
// commit per row. Unknown IDs (already cleaned up) are ignored.
func (s *SQLiteStore) MarkSynced(ids []string) error {
	if len(ids) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// The platform holds the files now; keeping them would grow the local
	// database by up to the inline cap per collector session.
	stmt, err := tx.Prepare("UPDATE attacks SET synced = 1, file_data = NULL WHERE id = ?")
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, id := range ids {
		if _, err := stmt.Exec(id); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// CleanupOld deletes synced attacks older than the store's maximum age.
// Unsynced rows are never touched here; see CleanupStaleUnsynced.
func (s *SQLiteStore) CleanupOld() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cutoff := time.Now().Add(-s.maxAge)
	result, err := s.db.Exec(`
		DELETE FROM attacks
		WHERE synced = 1 AND timestamp < ?
	`, cutoff)
	if err != nil {
		return 0, err
	}

	return result.RowsAffected()
}

// CleanupStaleUnsynced deletes unsynced attacks older than maxAge.
// Prevents unbounded SQLite growth when acks are lost or platform is unreachable.
func (s *SQLiteStore) CleanupStaleUnsynced(maxAge time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cutoff := time.Now().Add(-maxAge)
	result, err := s.db.Exec(`
		DELETE FROM attacks
		WHERE synced = 0 AND timestamp < ?
	`, cutoff)
	if err != nil {
		return 0, err
	}

	return result.RowsAffected()
}

// EnforceUnsyncedCap deletes the oldest unsynced attacks if count exceeds cap.
// Protects against disk exhaustion under sustained high attack load. Oldest
// first because recent attacks are the ones most worth delivering.
func (s *SQLiteStore) EnforceUnsyncedCap(cap int) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM attacks WHERE synced = 0").Scan(&count); err != nil {
		return 0, err
	}

	if count <= cap {
		return 0, nil
	}

	excess := count - cap
	result, err := s.db.Exec(`
		DELETE FROM attacks WHERE id IN (
			SELECT id FROM attacks WHERE synced = 0 ORDER BY timestamp ASC LIMIT ?
		)
	`, excess)
	if err != nil {
		return 0, err
	}

	return result.RowsAffected()
}

// CleanupOlderThan deletes every attack older than maxAge, synced or not.
// A standalone agent has no platform to deliver to, so every row is local
// history and the sync flag carries no meaning for retention.
func (s *SQLiteStore) CleanupOlderThan(maxAge time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := s.db.Exec(`DELETE FROM attacks WHERE timestamp < ?`, time.Now().Add(-maxAge))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// EnforceTotalCap deletes the oldest attacks once the table holds more than
// cap rows, whatever their sync state.
func (s *SQLiteStore) EnforceTotalCap(cap int) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM attacks").Scan(&count); err != nil {
		return 0, err
	}
	if count <= cap {
		return 0, nil
	}
	result, err := s.db.Exec(`
		DELETE FROM attacks WHERE id IN (
			SELECT id FROM attacks ORDER BY timestamp ASC LIMIT ?
		)
	`, count-cap)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// RetireStaleUnsynced marks unsynced attacks older than maxAge as synced
// without sending them. It runs when a linked agent starts, so that history
// recorded while the server was standalone stays readable locally but is not
// uploaded in bulk the moment the server is linked to an account; a linked
// agent would have given up on rows that old anyway.
func (s *SQLiteStore) RetireStaleUnsynced(maxAge time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := s.db.Exec(`UPDATE attacks SET synced = 1 WHERE synced = 0 AND timestamp < ?`, time.Now().Add(-maxAge))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// UnsyncedCount returns the number of attacks waiting for acknowledgement.
func (s *SQLiteStore) UnsyncedCount() (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM attacks WHERE synced = 0").Scan(&count)
	return count, err
}

// TotalCount returns the number of stored attacks.
func (s *SQLiteStore) TotalCount() (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM attacks").Scan(&count)
	return count, err
}

// GetSyncState returns the value stored under key, or "" if there is none.
func (s *SQLiteStore) GetSyncState(key string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var value string
	err := s.db.QueryRow("SELECT value FROM sync_state WHERE key = ?", key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}

// SetSyncState stores value under key, replacing any previous value.
func (s *SQLiteStore) SetSyncState(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.Exec(`
		INSERT INTO sync_state (key, value, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value = ?, updated_at = CURRENT_TIMESTAMP
	`, key, value, value)
	return err
}

// scanAttack reads one row in the column order shared by every SELECT in this
// file. Nullable columns go through sql.Null* types so rows written before a
// column existed still scan. A JSON column that fails to decode leaves its
// field empty rather than failing the whole row: one damaged value should not
// hide an attack.
func scanAttack(rows *sql.Rows) (*honeypot.Attack, error) {
	var (
		attack          honeypot.Attack
		sourcePort      sql.NullInt64
		payloadSize     sql.NullInt64
		credentialsJSON sql.NullString
		commandsJSON    sql.NullString
		exploitsJSON    sql.NullString
		bannerSent      sql.NullString
		duration        sql.NullFloat64
		wasBanned       int
		filesJSON       sql.NullString
		fileDataJSON    []byte
		payloadTotal    sql.NullInt64
		unverified      sql.NullInt64
		baitFrom        sql.NullString
	)

	err := rows.Scan(
		&attack.ID, &attack.Timestamp, &attack.SourceIP, &sourcePort,
		&attack.TargetPort, &attack.Service, &attack.AttackType,
		&attack.PayloadHex, &attack.PayloadASCII, &payloadSize,
		&credentialsJSON, &commandsJSON, &exploitsJSON,
		&bannerSent, &duration, &wasBanned,
		&filesJSON, &fileDataJSON, &payloadTotal, &unverified, &baitFrom,
	)
	if err != nil {
		return nil, err
	}

	if sourcePort.Valid {
		attack.SourcePort = int(sourcePort.Int64)
	}
	if payloadSize.Valid {
		attack.PayloadSize = int(payloadSize.Int64)
	}
	if bannerSent.Valid {
		attack.BannerSent = bannerSent.String
	}
	if duration.Valid {
		attack.Duration = duration.Float64
	}
	attack.WasBanned = wasBanned == 1
	attack.PayloadTotal = payloadTotal.Int64
	attack.SourceUnverified = unverified.Int64 == 1
	attack.BaitFrom = baitFrom.String
	if filesJSON.Valid && filesJSON.String != "" {
		json.Unmarshal([]byte(filesJSON.String), &attack.Files)
	}
	if len(fileDataJSON) > 0 {
		json.Unmarshal(fileDataJSON, &attack.FileData)
	}

	if credentialsJSON.Valid && credentialsJSON.String != "" {
		var creds honeypot.Credentials
		if err := json.Unmarshal([]byte(credentialsJSON.String), &creds); err == nil {
			attack.Credentials = &creds
		}
	}
	if commandsJSON.Valid && commandsJSON.String != "" {
		json.Unmarshal([]byte(commandsJSON.String), &attack.Commands)
	}
	if exploitsJSON.Valid && exploitsJSON.String != "" {
		json.Unmarshal([]byte(exploitsJSON.String), &attack.Exploits)
	}

	return &attack, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
