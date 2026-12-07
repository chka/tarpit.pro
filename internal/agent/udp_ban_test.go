package agent

import (
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/storage"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

// A nil ban manager makes any ban attempt panic, so passing proves the
// unverified attack was recorded without a ban or a fleet report.
func TestHandleAttackHonoursUnbannable(t *testing.T) {
	sm, err := storage.NewSyncManager(storage.DefaultSyncConfig(t.TempDir()), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{
		cfg:          &config.Config{},
		whitelist:    whitelist.NewChecker(),
		syncManager:  sm,
		payloadQueue: make(chan string, 4),
	}
	a.handleAttack(&honeypot.Attack{ID: "u1", Timestamp: time.Now(), SourceIP: "203.0.113.9", TargetPort: 5060, Service: "sip"})
	if a.totalBans != 0 {
		t.Fatalf("bans = %d", a.totalBans)
	}
}
