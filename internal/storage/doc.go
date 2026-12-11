// Package storage keeps a durable local record of every attack the honeypot
// observes and delivers it to the TarPit.pro platform.
//
// # Design
//
// The agent must never lose an attack because the network is down, a
// receiver restarts or the platform is slow. Every attack is therefore
// written to a local SQLite database first and sent second. The database is
// the outbox: a row stays marked unsynced until the platform has confirmed
// receipt, and anything unconfirmed is sent again.
//
// SQLite is accessed through modernc.org/sqlite, a translation of SQLite to
// pure Go. It needs no C compiler and no system libsqlite3, so the agent
// cross-compiles to every supported OS and architecture from one machine and
// ships as a single static binary.
//
// # Schema
//
// The database is attacks.db in the agent's data directory. It has two
// tables.
//
// attacks holds one row per observed connection. The columns are the attack
// ID (a UUID chosen by the agent, the primary key), the time, the source
// address and port, the honeypot port and the service it emulated, the
// classification, the payload as hex and as printable text with its size,
// any captured credentials, shell commands and exploit indicators (each as a
// JSON document), the banner sent, the session duration, whether the source
// was banned and the synced flag. Later versions added files (the list of
// files a collector session captured, its transcript first), file_data (the
// content of the small ones, carried inline), payload_total (the full
// payload size when the operator's capture limit kept more than the row
// carries) and source_unverified (set for a datagram session whose source
// never proved it owns its address, so the platform keeps that forgeable
// address out of fleet bans) and bait_from (the address the web maze handed
// the credentials in this attack to, which ties a second address to the
// same actor). Indexes on synced and on timestamp
// serve the two hot queries: "what is still unsent" and "what happened
// recently".
//
// sync_state is a small key and value table for persistent synchronisation
// markers, read and written through GetSyncState and SetSyncState. Nothing in
// this edition of the agent uses it yet.
//
// # Migration
//
// The schema only ever grows. Tables and indexes are created with IF NOT
// EXISTS, and columns added after the first release are added by comparing
// the live table with the list of expected columns, since SQLite has no ADD
// COLUMN IF NOT EXISTS. An old database is upgraded in place on the next
// start and a new one is created complete; no version number is needed.
//
// # Delivery and acknowledgement
//
// SyncManager sends each new attack at once over the agent's live
// connection when there is one, and otherwise queues it for an HTTP batch.
// In both cases the row stays unsynced. The platform acknowledges delivery
// with an attack_ack message naming the attack IDs it stored, and only then
// does MarkSynced set the flag. Separating "sent" from "stored" is what
// makes delivery at least once: a message lost in flight, or a platform that
// crashes before writing, leaves the row unsynced and it is sent again on
// the next pass of the sync loop (every 30 seconds by default). Because a
// resend carries the same attack ID, the receiving side can recognise a
// duplicate.
//
// When a row is marked synced its file_data is cleared at the same time. The
// platform holds the files from then on, and keeping them would let the
// local database grow by the full capture size of every session.
//
// # Retention
//
// On a linked agent three limits keep the database bounded on a host under
// sustained attack.
//
//   - Synced rows are deleted seven days after the attack. Local history
//     serves the CLI's "attacks list" and short-term inspection; the platform
//     keeps the long-term record.
//   - Unsynced rows older than 24 hours are deleted. An attack that has not
//     been acknowledged in a day was almost certainly stored and its
//     acknowledgement lost, or the platform has been unreachable long enough
//     that the backlog is stale. Retrying it forever would only grow the
//     outbox.
//   - At most 50,000 unsynced rows are kept; above that the oldest are
//     dropped first. This bounds disk use during a long outage combined with
//     a heavy attack.
//
// A standalone agent never syncs, so those rules would delete its whole
// history after a day. It is cleaned by age and size instead: rows older
// than 90 days go, and at most 100,000 are kept, oldest first. When a
// standalone server is later linked, rows older than 24 hours are marked
// synced at start without being sent, so they stay readable locally and
// the platform does not receive months of history in one burst.
//
// The cleanup runs hourly. Test attacks are never stored at all; they exist
// only to show up on the dashboard.
//
// # Concurrency
//
// SQLite allows one writer at a time. The pool is limited to a single
// connection so the agent's goroutines queue for it in Go rather than
// receiving SQLITE_BUSY from the database, and SQLiteStore adds a
// read/write mutex so a multi-statement operation (such as marking a batch
// synced inside one transaction) is not interleaved with other writes. The
// CLI may open the same file from another process to list attacks; SQLite's
// file locking arbitrates between the two processes (see the note on the
// connection string in NewSQLiteStore).
package storage
