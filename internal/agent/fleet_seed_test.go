package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/ban"
	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/firewall"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

type seedFW struct{ dur map[string]time.Duration }

func (f *seedFW) Ban(ip string, d time.Duration, _ string) error { f.dur[ip] = d; return nil }
func (f *seedFW) Unban(ip string) error                          { delete(f.dur, ip); return nil }
func (f *seedFW) IsBanned(ip string) (bool, error)               { _, ok := f.dur[ip]; return ok, nil }
func (f *seedFW) ListBanned() ([]string, error)                  { return nil, nil }

// A server whose firewall came up empty gets the fleet's bans back with the
// time each has left, and a pushed sync does not restart their clock.
func TestRestartedServerSeedsFromFleet(t *testing.T) {
	soon, past := time.Now().Add(5*time.Hour), time.Now().Add(-time.Hour)
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		json.NewEncoder(w).Encode([]map[string]any{
			{"ip": "203.0.113.1", "reason": "r", "permanent": false, "expires_at": soon, "created_at": time.Now()},
			{"ip": "203.0.113.2", "reason": "r", "permanent": false, "expires_at": past, "created_at": time.Now()},
			{"ip": "203.0.113.3", "reason": "r", "permanent": true, "created_at": time.Now()},
		})
	}))
	defer srv.Close()
	t.Setenv("TARPIT_ALLOW_INSECURE_URLS", "1")
	fw := &seedFW{dur: map[string]time.Duration{}}
	tok := token.NewFromSecret("s", "pro", srv.URL, "")
	a := &Agent{cfg: &config.Config{}, token: tok, cloudClient: cloud.NewClient(tok),
		banManager: ban.NewManagerOn(0, fw, t.TempDir()), whitelist: whitelist.NewChecker(),
		firewallManager: firewall.NewManagerWithBackend(firewall.NewNoopBackend())}
	a.fetchAndApplyFleetBans(context.Background(), &time.Time{})
	if query != "" {
		t.Errorf("first sync asked for %q, want everything", query)
	}
	near := func(ip string, want time.Duration) {
		t.Helper()
		if d := fw.dur[ip]; d > want || d < want-time.Minute {
			t.Errorf("%s banned for %v, want %v", ip, d, want)
		}
	}
	near("203.0.113.1", 5*time.Hour)
	near("203.0.113.3", ban.DurationPermanent)
	if _, ok := fw.dur["203.0.113.2"]; ok {
		t.Error("a ban that ran out was applied")
	}

	a.onFleetSync(cloud.FleetSyncMessage{Bans: []cloud.FleetSyncBan{
		{IP: "203.0.113.4", ExpiresAt: soon}, {IP: "203.0.113.5", ExpiresAt: past}, {IP: "203.0.113.6"}}})
	near("203.0.113.4", 5*time.Hour)
	near("203.0.113.6", 24*time.Hour)
	if _, ok := fw.dur["203.0.113.5"]; ok {
		t.Error("a synced ban that ran out was applied")
	}

	// Agents without a configured duration report "0s".
	a.onFleetBan(cloud.FleetBanMessage{IP: "203.0.113.7", Duration: "0s"})
	near("203.0.113.7", 24*time.Hour)
}

func TestRemoteBanDuration(t *testing.T) {
	if d, ok := remoteBanDuration(map[string]any{"ban_duration_seconds": 172800.0}); !ok || d != 48*time.Hour {
		t.Fatalf("%v %v", d, ok)
	}
	for _, bad := range []any{0.0, -1.0, 1.5, "24h", nil, 1e12} {
		if d, ok := remoteBanDuration(map[string]any{"ban_duration_seconds": bad}); ok {
			t.Errorf("%v accepted as %v", bad, d)
		}
	}
}
