package ban

import (
	"os"
	"testing"
	"time"
)

// Runs in a container that routes between two networks; see the TARPIT_REAL
// variables. Bans one address with the real backend.
func TestRealForwardBan(t *testing.T) {
	ip := os.Getenv("TARPIT_REAL_FORWARD_BAN")
	if ip == "" {
		t.Skip("TARPIT_REAL_FORWARD_BAN not set")
	}
	var b Backend = NewNftablesBackend()
	if os.Getenv("TARPIT_REAL_BACKEND") == "iptables" {
		b = NewIptablesBackend()
	}
	if err := b.Ban(ip, time.Hour, "test"); err != nil {
		t.Fatal(err)
	}
}
