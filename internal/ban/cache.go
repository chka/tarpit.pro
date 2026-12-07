// This file holds the ban cache: the agent's own record of every ban it
// made, with reason and expiry, persisted to bans.json so bans survive a
// restart or reboot that wipes the firewall.

package ban

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// BanEntry is one cached ban. It is also the on-disk record: bans.json is a
// JSON array of BanEntry values.
type BanEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	BannedAt  time.Time `json:"banned_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Cache maintains a local cache of banned IPs.
//
// count mirrors len(entries) in an atomic so Count never contends with the
// map lock.
type Cache struct {
	entries  map[string]BanEntry
	mu       sync.RWMutex
	count    int64
	filePath string
	// dirty tracks unsaved modifications. Add, Remove and removeExpired set
	// it; cleanupLoop and Flush check it to decide whether to save; save
	// clears it before taking its snapshot and sets it again if writing fails.
	dirty bool
	// saveMu serialises writers of the shared .tmp file: the minute loop and
	// Flush.
	saveMu sync.Mutex

	// onExpire is called with the addresses each sweep removed, so the
	// Manager can delete their firewall rules.
	onExpire func(ips []string)
	// expiredOnLoad holds addresses whose persisted ban had already run out
	// when bans.json was read; see TakeExpiredOnLoad.
	expiredOnLoad []string
}

// NewCache creates a new ban cache (in-memory only, no persistence)
func NewCache() *Cache {
	return NewCacheWithPath("")
}

// NewCacheWithPath creates a ban cache persisted to bans.json in dataDir, or
// kept in memory only when dataDir is empty. It starts the background sweep
// that expires entries and saves the file; the goroutine runs for the life
// of the process, which matches the agent's single long-lived Manager.
func NewCacheWithPath(dataDir string) *Cache {
	c := &Cache{
		entries: make(map[string]BanEntry),
	}

	// Set persistence path if dataDir provided
	if dataDir != "" {
		c.filePath = filepath.Join(dataDir, "bans.json")
		c.load()
	}

	// Start cleanup goroutine
	go c.cleanupLoop()

	return c
}

// load reads bans.json. A missing or unreadable file is not an error: the
// agent starts with an empty cache and loadExistingBans adopts whatever is
// still in the firewall. Entries already expired are set aside rather than
// dropped, because their firewall rule may still exist and must be removed.
func (c *Cache) load() {
	if c.filePath == "" {
		return
	}

	data, err := os.ReadFile(c.filePath)
	if err != nil {
		return // File doesn't exist or can't be read, start fresh
	}

	var entries []BanEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return
	}

	now := time.Now()
	for _, entry := range entries {
		if now.After(entry.ExpiresAt) {
			c.expiredOnLoad = append(c.expiredOnLoad, entry.IP)
			continue
		}
		c.entries[entry.IP] = entry
		atomic.AddInt64(&c.count, 1)
	}
}

// save writes the unexpired entries to bans.json by atomic replace: the
// data goes to bans.json.tmp, which is then renamed over the real file. The
// rename replaces the file in one step (atomically on Unix, by a single
// replacing move on Windows), so a crash leaves either the previous file or
// the new one, never a truncated document that would lose every ban on the
// next start.
//
// The snapshot is taken under mu, and the marshal and file I/O happen
// outside it, so bans keep being recorded while the disk is slow. saveMu
// serialises whole saves because they share the one temporary path. On any
// failure the cache is marked dirty again so the next tick retries.
func (c *Cache) save() error {
	if c.filePath == "" {
		return nil
	}

	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	c.mu.Lock()
	// Cleared before the snapshot, so a change made while writing marks the
	// cache dirty again instead of being lost.
	c.dirty = false
	entries := make([]BanEntry, 0, len(c.entries))
	now := time.Now()
	for _, entry := range c.entries {
		if now.Before(entry.ExpiresAt) {
			entries = append(entries, entry)
		}
	}
	c.mu.Unlock()

	fail := func(err error) error {
		c.mu.Lock()
		c.dirty = true
		c.mu.Unlock()
		return err
	}

	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fail(fmt.Errorf("marshal bans: %w", err))
	}

	// Ensure directory exists
	dir := filepath.Dir(c.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fail(fmt.Errorf("create cache dir: %w", err))
	}

	// Write atomically
	tmpPath := c.filePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return fail(fmt.Errorf("write cache file: %w", err))
	}
	if err := os.Rename(tmpPath, c.filePath); err != nil {
		return fail(fmt.Errorf("rename cache file: %w", err))
	}
	return nil
}

// Flush writes pending changes now instead of at the next minute tick, so a
// stop or an operator's unban is not undone by a restart. It does nothing
// when there is nothing unsaved.
func (c *Cache) Flush() error {
	c.mu.RLock()
	dirty := c.dirty
	c.mu.RUnlock()
	if !dirty {
		return nil
	}
	return c.save()
}

// Add records a ban with no reason.
func (c *Cache) Add(ip string, duration time.Duration) {
	c.AddWithReason(ip, duration, "")
}

// AddWithReason records a ban on ip lasting duration from now. An existing
// entry for ip is replaced, which restarts its clock; the Manager avoids that
// for live bans by checking IsBanned first.
func (c *Cache) AddWithReason(ip string, duration time.Duration, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	_, existed := c.entries[ip]
	now := time.Now()
	c.entries[ip] = BanEntry{
		IP:        ip,
		Reason:    reason,
		BannedAt:  now,
		ExpiresAt: now.Add(duration),
	}

	if !existed {
		atomic.AddInt64(&c.count, 1)
	}
	c.dirty = true
}

// Remove forgets the ban on ip, if any.
func (c *Cache) Remove(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, existed := c.entries[ip]; existed {
		delete(c.entries, ip)
		atomic.AddInt64(&c.count, -1)
		c.dirty = true
	}
}

// IsBanned reports whether ip has an unexpired entry. Expiry is checked
// here as well as in the sweep, so an entry is treated as gone the moment
// its time passes, not up to a minute later.
func (c *Cache) IsBanned(ip string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, exists := c.entries[ip]
	if !exists {
		return false
	}

	return time.Now().Before(entry.ExpiresAt)
}

// GetEntry returns the ban entry for an IP if it exists and is not expired
func (c *Cache) GetEntry(ip string) (BanEntry, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, exists := c.entries[ip]
	if !exists || time.Now().After(entry.ExpiresAt) {
		return BanEntry{}, false
	}
	return entry, true
}

// Count returns the number of entries, including expired ones the sweep has
// not removed yet.
func (c *Cache) Count() int64 {
	return atomic.LoadInt64(&c.count)
}

// List returns a copy of every unexpired entry, in no particular order.
func (c *Cache) List() []BanEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entries := make([]BanEntry, 0, len(c.entries))
	now := time.Now()

	for _, entry := range c.entries {
		if now.Before(entry.ExpiresAt) {
			entries = append(entries, entry)
		}
	}

	return entries
}

// SetExpireHandler registers a callback invoked (outside the cache lock) with
// the IPs whose entries expired during cleanup.
func (c *Cache) SetExpireHandler(fn func(ips []string)) {
	c.mu.Lock()
	c.onExpire = fn
	c.mu.Unlock()
}

// TakeExpiredOnLoad returns, once, the IPs whose persisted ban had already
// expired when the cache was loaded from disk.
func (c *Cache) TakeExpiredOnLoad() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	ips := c.expiredOnLoad
	c.expiredOnLoad = nil
	return ips
}

// cleanupLoop runs once a minute for the life of the process. Each tick it
// sweeps expired entries, hands them to the expire handler (outside the
// cache lock, because the handler calls the firewall and takes the
// Manager's lock) and saves the file if anything changed since the last
// save. Batching writes to once a minute keeps disk traffic flat during an
// attack burst that adds many bans per second.
func (c *Cache) cleanupLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		expired := c.removeExpired()
		c.mu.RLock()
		onExpire := c.onExpire
		c.mu.RUnlock()
		if onExpire != nil {
			onExpire(expired)
		}

		// Save if dirty
		c.mu.RLock()
		dirty := c.dirty
		c.mu.RUnlock()
		if dirty {
			if err := c.save(); err != nil {
				log.Printf("Failed to save ban cache: %v", err)
			}
		}
	}
}

// removeExpired deletes expired entries and returns their addresses.
func (c *Cache) removeExpired() []string {
	c.mu.Lock()
	defer c.mu.Unlock()

	var expired []string
	now := time.Now()
	for ip, entry := range c.entries {
		if now.After(entry.ExpiresAt) {
			delete(c.entries, ip)
			atomic.AddInt64(&c.count, -1)
			c.dirty = true
			expired = append(expired, ip)
		}
	}
	return expired
}
