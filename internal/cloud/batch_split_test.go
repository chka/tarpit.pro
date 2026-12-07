package cloud

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

func TestSplitBatchBySize(t *testing.T) {
	big := &honeypot.Attack{ID: "big", PayloadHex: strings.Repeat("ab", 1<<20), PayloadASCII: strings.Repeat("a", 1<<20)}
	small := func(id string) *honeypot.Attack { return &honeypot.Attack{ID: id, PayloadHex: "6869"} }
	in := []*honeypot.Attack{small("a"), big, big, small("b"), big, small("c")}

	chunks := splitBatchBySize(in, maxBatchBodyBytes)
	var n int
	for _, ch := range chunks {
		n += len(ch)
		body, _ := json.Marshal(AttackBatchRequest{AgentID: "x", Attacks: ch})
		if len(body) > maxBatchBodyBytes {
			t.Fatalf("chunk of %d attacks is %d bytes, over %d", len(ch), len(body), maxBatchBodyBytes)
		}
	}
	if n != len(in) {
		t.Fatalf("split lost attacks: %d of %d", n, len(in))
	}
	if len(chunks) < 3 {
		t.Fatalf("three ~3 MiB attacks need at least three requests, got %d", len(chunks))
	}

	// One attack larger than the limit still goes, alone, rather than being dropped.
	if got := splitBatchBySize([]*honeypot.Attack{big, small("d")}, 1<<20); len(got) != 2 || got[0][0] != big {
		t.Fatalf("oversized attack not sent alone: %v", got)
	}
	if got := splitBatchBySize([]*honeypot.Attack{small("e"), small("f")}, maxBatchBodyBytes); len(got) != 1 {
		t.Fatalf("small batch split into %d", len(got))
	}
}

func TestForWireDropsASCIIOnlyForLargePayloads(t *testing.T) {
	small := &honeypot.Attack{PayloadSize: 39, PayloadHex: "47", PayloadASCII: "G"}
	if forWire(small) != small {
		t.Fatal("payload at or under 16 KiB must go unchanged")
	}
	large := &honeypot.Attack{PayloadSize: 1 << 20, PayloadHex: "ab", PayloadASCII: "<<<"}
	w := forWire(large)
	if w.PayloadASCII != "" || w.PayloadHex != "ab" || w.PayloadSize != 1<<20 {
		t.Fatalf("wire copy = %+v", w)
	}
	if large.PayloadASCII != "<<<" {
		t.Fatal("forWire must not modify the stored attack")
	}
}
