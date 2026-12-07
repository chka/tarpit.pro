package ban

import (
	"testing"
	"time"
)

// An unban flushed right away must not come back when the cache is reloaded,
// which is what a restart within the minute save interval does.
func TestFlushPersistsRemovalBeforeRestart(t *testing.T) {
	dir := t.TempDir()
	c := NewCacheWithPath(dir)
	c.AddWithReason("203.0.113.7", time.Hour, "test")
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if !NewCacheWithPath(dir).IsBanned("203.0.113.7") {
		t.Fatal("ban not saved")
	}

	c.Remove("203.0.113.7")
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if NewCacheWithPath(dir).IsBanned("203.0.113.7") {
		t.Fatal("removed ban came back after reload")
	}
	if err := c.Flush(); err != nil {
		t.Fatal("clean flush failed:", err)
	}
}
