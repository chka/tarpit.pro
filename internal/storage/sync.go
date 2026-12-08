package storage

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

// SyncManager stores attacks locally and delivers them to the platform with
// at-least-once semantics (see the package documentation). mu guards the
// online flag and the statistics; the store has its own lock.
type SyncManager struct {
	store        *SQLiteStore
	cloudClient  *cloud.Client
	streamClient *cloud.StreamClient

	mu              sync.RWMutex
	online          bool
	useWebSocket    bool
	batchSize       int
	syncInterval    time.Duration
	cleanupInterval time.Duration

	// Stats
	totalSynced  int64
	syncErrors   int64
	lastSyncTime time.Time
}

// SyncConfig configures the sync manager.
type SyncConfig struct {
	DataDir         string
	BatchSize       int
	SyncInterval    time.Duration
	CleanupInterval time.Duration
	UseWebSocket    bool
}

// DefaultSyncConfig returns the agent's defaults: resend unacknowledged
// attacks in batches of 100 every 30 seconds and run retention cleanup
// hourly.
func DefaultSyncConfig(dataDir string) SyncConfig {
	return SyncConfig{
		DataDir:         dataDir,
		BatchSize:       100,
		SyncInterval:    30 * time.Second,
		CleanupInterval: 1 * time.Hour,
		UseWebSocket:    true,
	}
}

// NewSyncManager opens the local database in cfg.DataDir. Either client may
// be nil (for example when the agent runs without the platform); the
// attacks are then only stored.
func NewSyncManager(cfg SyncConfig, cloudClient *cloud.Client, streamClient *cloud.StreamClient) (*SyncManager, error) {
	store, err := NewSQLiteStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	return &SyncManager{
		store:           store,
		cloudClient:     cloudClient,
		streamClient:    streamClient,
		online:          false,
		useWebSocket:    cfg.UseWebSocket,
		batchSize:       cfg.BatchSize,
		syncInterval:    cfg.SyncInterval,
		cleanupInterval: cfg.CleanupInterval,
	}, nil
}

// Local history limits for a standalone agent. With no platform, the local
// database is the only record, so it is kept as long as a Pro account keeps
// attacks on the platform, within the same row limit.
const (
	standaloneRetention = 90 * 24 * time.Hour
	standaloneMaxRows   = 100000
)

// standalone is true when the agent has no platform to deliver to.
func (m *SyncManager) standalone() bool {
	return m.cloudClient == nil && m.streamClient == nil
}

// Start launches the sync and cleanup loops, which stop when ctx is done.
func (m *SyncManager) Start(ctx context.Context) {
	if !m.standalone() {
		if n, err := m.store.RetireStaleUnsynced(24 * time.Hour); err != nil {
			log.Printf("Retiring old unsynced attacks: %v", err)
		} else if n > 0 {
			log.Printf("Kept %d attacks older than 24h as local history only", n)
		}
	}

	// Start sync loop
	go m.syncLoop(ctx)

	// Start cleanup loop
	go m.cleanupLoop(ctx)

	// Initial connectivity check
	m.checkOnline()
}

// Close makes one last delivery attempt and closes the database. The attempt
// only sends; rows stay unsynced until acknowledged, so anything the
// platform does not confirm before shutdown is sent again after the restart.
func (m *SyncManager) Close() error {
	// Flush any remaining attacks
	if err := m.flushToCloud(context.Background()); err != nil {
		log.Printf("Warning: failed to flush attacks on shutdown: %v", err)
	}

	return m.store.Close()
}

// SaveAttack stores attack and then tries to send it. The local write comes
// first and is the only step that can fail the call: once it succeeds the
// attack is safe, and delivery problems are left to the retry loop.
func (m *SyncManager) SaveAttack(attack *honeypot.Attack) error {
	// Always save locally first for resilience
	if err := m.store.SaveAttack(attack); err != nil {
		return err
	}

	// If using WebSocket and connected, send immediately.
	// Attack stays "unsynced" until the platform confirms delivery via attack_ack.
	// The syncLoop retries unsynced attacks every 30s, so nothing is lost.
	if m.useWebSocket && m.streamClient != nil && m.streamClient.IsConnected() {
		if err := m.streamClient.SendAttack(attack); err == nil {
			return nil
		}
		// WebSocket send failed, will retry via batch sync
	}

	// No live connection: queue for the next HTTP batch if the platform is
	// reachable.
	if m.IsOnline() && m.cloudClient != nil {
		m.cloudClient.QueueAttack(attack)
	}

	return nil
}

// IsOnline reports the result of the last connectivity check.
func (m *SyncManager) IsOnline() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.online
}

// SetOnline records the platform's reachability.
func (m *SyncManager) SetOnline(online bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.online = online
}

// Stats returns delivery statistics and the current row counts.
func (m *SyncManager) Stats() SyncStats {
	m.mu.RLock()
	defer m.mu.RUnlock()

	unsynced, _ := m.store.UnsyncedCount()
	total, _ := m.store.TotalCount()

	return SyncStats{
		TotalSynced:  m.totalSynced,
		SyncErrors:   m.syncErrors,
		LastSyncTime: m.lastSyncTime,
		Unsynced:     unsynced,
		TotalStored:  total,
		Online:       m.online,
	}
}

// SyncStats is a snapshot of delivery statistics.
type SyncStats struct {
	TotalSynced  int64
	SyncErrors   int64
	LastSyncTime time.Time
	Unsynced     int
	TotalStored  int
	Online       bool
}

// syncLoop resends unacknowledged attacks every syncInterval. It is the
// safety net behind the immediate send in SaveAttack: anything sent but not
// acknowledged, or never sent, is picked up here.
func (m *SyncManager) syncLoop(ctx context.Context) {
	ticker := time.NewTicker(m.syncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.checkOnline()
			if m.IsOnline() {
				if err := m.flushToCloud(ctx); err != nil {
					log.Printf("Sync error: %v", err)
					m.mu.Lock()
					m.syncErrors++
					m.mu.Unlock()
				}
			}
		}
	}
}

// flushToCloud sends one batch of the oldest unacknowledged attacks, over the
// live connection if possible and by HTTP otherwise. A large backlog drains
// one batch per tick, which spreads the load after an outage instead of
// sending everything at once.
func (m *SyncManager) flushToCloud(ctx context.Context) error {
	attacks, err := m.store.GetUnsyncedAttacks(m.batchSize)
	if err != nil {
		return err
	}

	if len(attacks) == 0 {
		return nil
	}

	// Try WebSocket first if connected.
	// Attacks are NOT marked as synced here. The platform confirms delivery
	// via attack_ack messages, which trigger MarkSynced through the callback.
	if m.useWebSocket && m.streamClient != nil && m.streamClient.IsConnected() {
		sentCount := 0
		for _, attack := range attacks {
			if err := m.streamClient.SendAttack(attack); err != nil {
				break // Stop on first error, will retry next cycle
			}
			sentCount++
		}

		// If we sent all, we're done (ack will mark them synced)
		if sentCount == len(attacks) {
			return nil
		}
	}

	// Fall back to HTTP batch.
	// As with the live connection, attacks are NOT marked as synced here: the
	// platform confirms delivery via attack_ack. HTTP is only another
	// transport.
	if m.cloudClient != nil {
		for _, attack := range attacks {
			m.cloudClient.QueueAttack(attack)
		}

		if err := m.cloudClient.FlushBatch(ctx); err != nil {
			return err
		}
		// Ack will arrive via WebSocket and call MarkSynced
	}

	return nil
}

// cleanupLoop periodically cleans up old synced attacks and stale unsynced attacks
func (m *SyncManager) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(m.cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if m.standalone() {
				m.cleanupStandalone()
				continue
			}
			if deleted, err := m.store.CleanupOld(); err != nil {
				log.Printf("Cleanup error: %v", err)
			} else if deleted > 0 {
				log.Printf("Cleaned up %d old synced attacks", deleted)
			}

			// Unsynced attacks older than 24 hours are dropped. An attack not
			// acknowledged in a day was either stored by the platform and its
			// acknowledgement lost, or the platform has been unreachable all
			// that time. Either way retrying forever would only let the
			// database grow under sustained attack.
			if deleted, err := m.store.CleanupStaleUnsynced(24 * time.Hour); err != nil {
				log.Printf("Stale unsynced cleanup error: %v", err)
			} else if deleted > 0 {
				log.Printf("Dropped %d unsynced attacks older than 24h", deleted)
			}

			// Hard cap: if unsynced count exceeds 50,000, drop the oldest
			if deleted, err := m.store.EnforceUnsyncedCap(50000); err != nil {
				log.Printf("Unsynced cap enforcement error: %v", err)
			} else if deleted > 0 {
				log.Printf("Dropped %d oldest unsynced attacks (cap exceeded)", deleted)
			}
		}
	}
}

// cleanupStandalone applies the local history limits. The linked rules
// above would delete a standalone agent's history after a day, because none
// of it is ever acknowledged.
func (m *SyncManager) cleanupStandalone() {
	if deleted, err := m.store.CleanupOlderThan(standaloneRetention); err != nil {
		log.Printf("Cleanup error: %v", err)
	} else if deleted > 0 {
		log.Printf("Cleaned up %d attacks older than %d days", deleted, int(standaloneRetention.Hours()/24))
	}
	if deleted, err := m.store.EnforceTotalCap(standaloneMaxRows); err != nil {
		log.Printf("Attack cap enforcement error: %v", err)
	} else if deleted > 0 {
		log.Printf("Dropped %d oldest attacks (local cap of %d)", deleted, standaloneMaxRows)
	}
}

// checkOnline decides whether the platform is reachable: a live connection
// counts as proof, otherwise a heartbeat over HTTP is tried with a short
// timeout.
func (m *SyncManager) checkOnline() {
	// Simple check - if we have a stream client and it's connected, we're online
	if m.streamClient != nil && m.streamClient.IsConnected() {
		m.SetOnline(true)
		return
	}

	// Otherwise, try a heartbeat via HTTP
	if m.cloudClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		_, err := m.cloudClient.Heartbeat(ctx, cloud.HeartbeatRequest{})
		m.SetOnline(err == nil)
	}
}

// MarkSynced marks attacks as synced by their IDs.
// Called when the platform confirms delivery via attack_ack. If the update
// fails the rows stay unsynced and are simply sent again, which the attack ID
// makes recognisable as a duplicate.
func (m *SyncManager) MarkSynced(ids []string) {
	if len(ids) == 0 {
		return
	}
	if err := m.store.MarkSynced(ids); err != nil {
		log.Printf("Warning: failed to mark %d attacks as synced: %v (will retry)", len(ids), err)
		return
	}
	m.mu.Lock()
	m.totalSynced += int64(len(ids))
	m.lastSyncTime = time.Now()
	m.mu.Unlock()
}

// ReportBan sends a ban decision to the platform, which relays it to the
// other servers in the fleet. It is fire and forget: with no live connection
// the report is dropped (there is no HTTP fallback) and nil is returned. The
// local ban is unaffected either way.
func (m *SyncManager) ReportBan(ip, reason, duration string, port int, service string) error {
	if m.streamClient != nil && m.streamClient.IsConnected() {
		return m.streamClient.SendBan(ip, reason, duration, port, service)
	}
	return nil
}
