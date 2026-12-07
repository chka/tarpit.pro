package whitelist

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Cache is the on-disk form of a whitelist, stored as whitelist.json in a
// configuration directory. The local whitelist uses it as its only storage.
//
// The CLI writes the file and the agent reads it, from separate processes.
// Save is a plain write rather than an atomic replace, so a reader can
// observe a partial file; the agent copes by keeping its previous list when
// Load fails and trying again at its next poll.
type Cache struct {
	path     string
	entries  []Entry
	lastSync time.Time
	mu       sync.RWMutex
}

// CacheData is the JSON document stored in whitelist.json.
type CacheData struct {
	Entries  []Entry   `json:"entries"`
	LastSync time.Time `json:"last_sync"`
}

// NewCache returns an empty cache for configDir/whitelist.json; call Load to
// read the file.
func NewCache(configDir string) *Cache {
	return &Cache{
		path:    filepath.Join(configDir, "whitelist.json"),
		entries: make([]Entry, 0),
	}
}

// Load reads the file. A missing file is an empty whitelist, not an error.
func (c *Cache) Load() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	data, err := os.ReadFile(c.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // No cache file yet
		}
		return err
	}

	var cacheData CacheData
	if err := json.Unmarshal(data, &cacheData); err != nil {
		return err
	}

	c.entries = cacheData.Entries
	c.lastSync = cacheData.LastSync

	return nil
}

// Save writes the file with owner-only permissions; the notes may describe
// internal networks.
func (c *Cache) Save() error {
	c.mu.RLock()
	cacheData := CacheData{
		Entries:  c.entries,
		LastSync: c.lastSync,
	}
	c.mu.RUnlock()

	data, err := json.MarshalIndent(cacheData, "", "  ")
	if err != nil {
		return err
	}

	// Ensure directory exists
	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	return os.WriteFile(c.path, data, 0600)
}

// Update replaces the entries and records the time as the last sync.
func (c *Cache) Update(entries []Entry) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries = entries
	c.lastSync = time.Now()
}

// Entries returns a copy of the entries.
func (c *Cache) Entries() []Entry {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entries := make([]Entry, len(c.entries))
	copy(entries, c.entries)
	return entries
}

// LastSync returns the last sync time
func (c *Cache) LastSync() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastSync
}

// NeedsSync reports whether the last Update is older than interval.
func (c *Cache) NeedsSync(interval time.Duration) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return time.Since(c.lastSync) > interval
}
