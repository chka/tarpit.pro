package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/ban"
	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

// newProtectedBanManager builds a ban manager with the same infrastructure
// protection the daemon uses, so CLI-driven bans can never cut the agent off
// from its receivers or the API.
func newProtectedBanManager(ctx context.Context, cfg *config.Config, apiURL string) *ban.Manager {
	manager := ban.NewManagerWithBackend(cfg.Ban.Duration, cfg.Ban.Backend)
	protected := ban.NewProtectedIPs(filepath.Join(config.ConfigDir(), "data", "protected_ips.json"))
	if err := protected.LoadOrFetch(ctx, apiURL); err != nil {
		fmt.Printf("Warning: could not load protected infrastructure IPs, using built-in list: %v\n", err)
	}
	manager.SetProtectedIPs(protected)
	return manager
}

// applyFleetBans applies fleet bans locally via the provided ban manager
func applyFleetBans(manager *ban.Manager, defaultDuration time.Duration, bans []cloud.FleetBan) (applied, failed int) {
	for _, b := range bans {
		duration := defaultDuration
		if b.Permanent {
			duration = ban.DurationPermanent
		} else if !b.ExpiresAt.IsZero() {
			remaining := time.Until(b.ExpiresAt)
			if remaining > 0 {
				duration = remaining
			} else {
				// Already expired on the platform: banning it now would
				// outlive the fleet's own decision.
				continue
			}
		}

		reason := "fleet_ban"
		if b.Reason != "" {
			reason = "fleet_ban:" + b.Reason
		}

		if err := manager.BanWithDuration(b.IP, duration, reason); err != nil {
			failed++
		} else {
			applied++
		}
	}

	return applied, failed
}

// applyThreatFeedBans applies threat feed bans locally via the provided ban manager
func applyThreatFeedBans(manager *ban.Manager, entries []cloud.ThreatEntry) (applied, failed int) {
	for _, e := range entries {
		// A threat feed ban blocks an address this server has no evidence
		// against, so only entries the feed is confident about are applied;
		// a false positive here would lock out a legitimate client.
		if e.Confidence < 0.7 || e.ThreatScore < 50 {
			continue
		}

		reason := fmt.Sprintf("threat_feed:score=%.1f", e.ThreatScore)
		if e.IsBotnet {
			reason += ",botnet"
		}
		if e.IsScanner {
			reason += ",scanner"
		}

		if err := manager.BanWithDuration(e.IP, ban.DurationThreatFeed, reason); err != nil {
			failed++
		} else {
			applied++
		}
	}

	return applied, failed
}

// applyAIPermanentBans applies AI-recommended permanent bans via the provided ban manager
func applyAIPermanentBans(manager *ban.Manager, client *cloud.Client, ctx context.Context, bans []struct {
	IP     string
	Reason string
}) (applied, failed int) {
	for _, b := range bans {
		reason := "ai_permanent:" + b.Reason

		if err := manager.BanWithDuration(b.IP, ban.DurationPermanent, reason); err != nil {
			failed++
			continue
		}

		// The local ban stands even if reporting it fails; the platform
		// record only lets the rest of the fleet pick it up.
		if err := client.ApplyPermanentBan(ctx, b.IP); err != nil {
			fmt.Printf("Warning: failed to report permanent ban for %s to platform: %v\n", b.IP, err)
		}

		applied++
	}

	return applied, failed
}

// Threat feed status persistence

type threatFeedStatus struct {
	LastSync time.Time `json:"last_sync"`
	Count    int       `json:"count"`
}

func threatFeedStatusPath() string {
	return filepath.Join(config.ConfigDir(), "threat_feed_status.json")
}

func saveThreatFeedSyncTime(t time.Time) error {
	status := threatFeedStatus{
		LastSync: t,
	}

	data, err := json.Marshal(status)
	if err != nil {
		return err
	}

	return os.WriteFile(threatFeedStatusPath(), data, 0600)
}

func loadThreatFeedStatus() (time.Time, int, error) {
	data, err := os.ReadFile(threatFeedStatusPath())
	if err != nil {
		return time.Time{}, 0, err
	}

	var status threatFeedStatus
	if err := json.Unmarshal(data, &status); err != nil {
		return time.Time{}, 0, err
	}

	return status.LastSync, status.Count, nil
}
