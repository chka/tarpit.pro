package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

var threatsCmd = &cobra.Command{
	Use:   "threats",
	Short: "Manage global threat feed",
	Long: `View and manage the global threat feed (TarPit.pro Blocklist).

The threat feed contains known-bad IPs collected from TarPit-operated honeypots.
This data provides baseline protection against known attackers.

Available for paid tiers (Basic, Pro).`,
}

var threatsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List global threat feed entries",
	RunE:  runThreatsList,
}

var threatsSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Force-pull latest threat feed",
	RunE:  runThreatsSync,
}

var threatsStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show last sync time and count",
	RunE:  runThreatsStatus,
}

var (
	threatsLimit    int
	threatsMinScore float64
)

func init() {
	threatsListCmd.Flags().IntVarP(&threatsLimit, "limit", "n", 50, "Maximum number of entries to show")
	threatsListCmd.Flags().Float64VarP(&threatsMinScore, "min-score", "s", 0, "Minimum threat score (0-100)")

	threatsCmd.AddCommand(threatsListCmd)
	threatsCmd.AddCommand(threatsSyncCmd)
	threatsCmd.AddCommand(threatsStatusCmd)
	rootCmd.AddCommand(threatsCmd)
}

func runThreatsList(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier == "free" {
		return fmt.Errorf("threat feed requires a paid tier (Basic or Pro)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	entries, err := client.GetThreatFeed(ctx, time.Time{})
	if err != nil {
		return fmt.Errorf("failed to fetch threat feed: %w", err)
	}

	// Filter by minimum score
	var filtered []struct {
		entry interface{}
		score float64
	}
	for _, e := range entries {
		if e.ThreatScore >= threatsMinScore {
			filtered = append(filtered, struct {
				entry interface{}
				score float64
			}{e, e.ThreatScore})
		}
	}

	if len(filtered) == 0 {
		fmt.Println("No threat feed entries matching criteria")
		return nil
	}

	// Limit output
	count := len(filtered)
	if count > threatsLimit {
		count = threatsLimit
	}

	fmt.Printf("Global Threat Feed (%d entries, showing %d):\n\n", len(filtered), count)
	fmt.Printf("%-16s  %-6s  %-6s  %-10s  %s\n", "IP", "SCORE", "CONF", "TYPE", "FLAGS")
	fmt.Println("----------------------------------------------------------------")

	for i := 0; i < count; i++ {
		e := entries[i]
		flags := ""
		if e.IsBotnet {
			flags += "botnet "
		}
		if e.IsScanner {
			flags += "scanner "
		}
		attackType := "unknown"
		if len(e.AttackTypes) > 0 {
			attackType = e.AttackTypes[0]
		}
		fmt.Printf("%-16s  %5.1f  %5.1f%%  %-10s  %s\n",
			e.IP, e.ThreatScore, e.Confidence*100, truncate(attackType, 10), flags)
	}

	if len(filtered) > threatsLimit {
		fmt.Printf("\n... and %d more entries (use --limit to show more)\n", len(filtered)-threatsLimit)
	}

	return nil
}

func runThreatsSync(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier == "free" {
		return fmt.Errorf("threat feed requires a paid tier (Basic or Pro)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	fmt.Println("Syncing threat feed from platform...")

	entries, err := client.GetThreatFeed(ctx, time.Time{})
	if err != nil {
		return fmt.Errorf("failed to fetch threat feed: %w", err)
	}

	if len(entries) == 0 {
		fmt.Println("No threat feed entries to sync")
		return nil
	}

	// Apply threat feed bans locally
	cfg := config.LoadOrDefault()
	manager := newProtectedBanManager(ctx, cfg, tok.APIURL)
	applied, failed := applyThreatFeedBans(manager, entries)

	// Save last sync time
	if err := saveThreatFeedSyncTime(time.Now()); err != nil {
		fmt.Printf("Warning: failed to save sync time: %v\n", err)
	}

	fmt.Printf("Synced %d threat feed entries (%d applied, %d failed)\n", len(entries), applied, failed)

	return nil
}

func runThreatsStatus(cmd *cobra.Command, args []string) error {
	tok, _, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier == "free" {
		return fmt.Errorf("threat feed requires a paid tier (Basic or Pro)")
	}

	lastSync, count, err := loadThreatFeedStatus()
	if err != nil {
		fmt.Println("Threat feed not yet synced")
		fmt.Println("Run 'tarpit-pro threats sync' to fetch the latest feed")
		return nil
	}

	fmt.Println("Threat Feed Status:")
	fmt.Printf("  Last sync: %s (%s ago)\n", lastSync.Format("2006-01-02 15:04:05"), time.Since(lastSync).Round(time.Second))
	fmt.Printf("  Entries applied: %d\n", count)

	return nil
}
