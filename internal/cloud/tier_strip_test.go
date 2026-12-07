package cloud

import (
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

func collectorAttack() *honeypot.Attack {
	return &honeypot.Attack{
		ID:         "a",
		PayloadHex: "41",
		Files:      []honeypot.PayloadFileRef{{Index: 0, Name: "transcript"}, {Index: 1, Name: "x", Size: 4}},
		FileData:   map[int][]byte{1: []byte("data")},
	}
}

// A collector keeps the tier it started with, so an agent that dropped to free
// without a restart still produces attacks carrying files.
func TestStreamFreeTierStripsCollectorFiles(t *testing.T) {
	a := collectorAttack()
	w := streamWire(a, "free")
	if w.Files != nil || w.FileData != nil || w.PayloadHex != "" {
		t.Fatalf("free wire kept captured files: %+v", w)
	}
	if a.Files == nil || a.FileData == nil {
		t.Fatal("stripping must not modify the stored attack")
	}
	if w := streamWire(a, "pro"); len(w.Files) != 2 || len(w.FileData) != 1 {
		t.Fatalf("pro wire lost files: %+v", w)
	}
}

func TestBatchTierFilterHandlesCollectorFiles(t *testing.T) {
	free := &Client{token: &token.Token{Tier: "free"}}
	if w := free.filterAttacksByTier([]*honeypot.Attack{collectorAttack()})[0]; w.Files != nil || w.FileData != nil {
		t.Fatalf("free batch kept captured files: %+v", w)
	}
	starter := &Client{token: &token.Token{Tier: "starter"}}
	if w := starter.filterAttacksByTier([]*honeypot.Attack{collectorAttack()})[0]; len(w.Files) != 2 || len(w.FileData) != 1 {
		t.Fatalf("starter batch dropped captured files: %+v", w)
	}
}

func TestWireKeepsSourceUnverified(t *testing.T) {
	a := &honeypot.Attack{ID: "a", SourceUnverified: true}
	for _, tier := range []string{"free", "starter", "pro"} {
		c := &Client{token: &token.Token{Tier: tier}}
		if !c.filterAttacksByTier([]*honeypot.Attack{a})[0].SourceUnverified {
			t.Errorf("%s batch dropped source_unverified", tier)
		}
		if !streamWire(a, tier).SourceUnverified {
			t.Errorf("%s stream dropped source_unverified", tier)
		}
	}
}
