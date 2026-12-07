package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

var fleetCmd = &cobra.Command{
	Use:   "fleet",
	Short: "Manage fleet-wide bans and agents",
	Long: `View and manage fleet-wide bans and agents in your company.

Fleet management is available for paid tiers (Basic, Pro).
Fleet bans propagate automatically to all agents in your company.`,
}

var fleetListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all agents in the fleet",
	RunE:  runFleetList,
}

var fleetBansCmd = &cobra.Command{
	Use:   "bans",
	Short: "List company-wide fleet bans",
	RunE:  runFleetBans,
}

var fleetInfoCmd = &cobra.Command{
	Use:   "info <id|hostname>",
	Short: "Show details for one agent in the fleet",
	Long: `Show one agent from 'tarpit-pro fleet list'. The ID can be shortened to a
unique prefix, or the agent named by its hostname.`,
	Args: cobra.ExactArgs(1),
	RunE: runFleetInfo,
}

var fleetSyncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Force sync bans from platform",
	RunE:  runFleetSync,
}

func init() {
	fleetCmd.AddCommand(fleetListCmd)
	fleetCmd.AddCommand(fleetBansCmd)
	fleetCmd.AddCommand(fleetSyncCmd)
	fleetCmd.AddCommand(fleetInfoCmd)
	rootCmd.AddCommand(fleetCmd)
}

func runFleetList(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier == "free" {
		return fmt.Errorf("fleet management requires a paid tier (Basic or Pro)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	agents, err := client.GetAgents(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch agents: %w", err)
	}

	if len(agents) == 0 {
		fmt.Println("No agents registered in fleet")
		return nil
	}

	fmt.Printf("Fleet Agents (%d):\n\n", len(agents))
	fmt.Printf("%-36s  %-20s  %-10s  %-8s  %s\n", "ID", "HOSTNAME", "OS", "STATUS", "LAST SEEN")
	fmt.Println("--------------------------------------------------------------------------------------------")

	for _, a := range agents {
		status := "offline"
		if a.Online {
			status = "online"
		}
		lastSeen := "never"
		if !a.LastSeen.IsZero() {
			lastSeen = a.LastSeen.Format("2006-01-02 15:04")
		}
		fmt.Printf("%-36s  %-20s  %-10s  %-8s  %s\n", a.ID, truncate(a.Hostname, 20), a.OS, status, lastSeen)
	}

	return nil
}

func runFleetBans(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier == "free" {
		return fmt.Errorf("fleet bans require a paid tier (Basic or Pro)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	bans, err := client.GetFleetBans(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to fetch fleet bans: %w", err)
	}

	if len(bans) == 0 {
		fmt.Println("No fleet-wide bans")
		return nil
	}

	fmt.Printf("Fleet Bans (%d):\n\n", len(bans))
	fmt.Printf("%-16s  %-10s  %-30s  %s\n", "IP", "TYPE", "REASON", "CREATED")
	fmt.Println("--------------------------------------------------------------------------------")

	for _, b := range bans {
		banType := "temporary"
		if b.Permanent {
			banType = "permanent"
		}
		created := b.CreatedAt.Format("2006-01-02 15:04")
		fmt.Printf("%-16s  %-10s  %-30s  %s\n", b.IP, banType, truncate(b.Reason, 30), created)
	}

	return nil
}

func runFleetSync(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier == "free" {
		return fmt.Errorf("fleet sync requires a paid tier (Basic or Pro)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fmt.Println("Syncing fleet bans from platform...")

	bans, err := client.GetFleetBans(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to fetch fleet bans: %w", err)
	}

	if len(bans) == 0 {
		fmt.Println("No fleet bans to sync")
		return nil
	}

	// Apply bans locally
	cfg := config.LoadOrDefault()
	manager := newProtectedBanManager(ctx, cfg, tok.APIURL)
	applied, failed := applyFleetBans(manager, cfg.Ban.Duration, bans)

	fmt.Printf("Synced %d bans (%d already applied, %d failed)\n", len(bans), applied, failed)

	return nil
}

// getCloudClient creates a cloud client from the stored token
func getCloudClient() (*token.Token, *cloud.Client, error) {
	// Load secret (extracted during init)
	secret, err := config.LoadSecret()
	if err != nil {
		return nil, nil, fmt.Errorf("not initialized: run 'tarpit-pro init --token <TOKEN>'")
	}

	// Load config for tier and API URL
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load config: %w", err)
	}

	// Create token from persisted secret + config
	tok := token.NewFromSecret(secret, cfg.License.Tier, cfg.Cloud.APIURL, cfg.Cloud.ReceiverURL)

	client := cloud.NewClient(tok)
	return tok, client, nil
}

// truncate truncates a string to max length
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func runFleetInfo(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}
	if tok.Tier == "free" {
		return fmt.Errorf("fleet management requires a paid tier (Basic or Pro)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	agents, err := client.GetAgents(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch agents: %w", err)
	}
	a, err := findFleetAgent(agents, args[0])
	if err != nil {
		return err
	}

	status := red("offline")
	if a.Online {
		status = green("online")
	}
	lastSeen := "never"
	if !a.LastSeen.IsZero() {
		lastSeen = a.LastSeen.Local().Format("2006-01-02 15:04:05")
	}
	fmt.Printf("%s %s\n", dim("Agent ID: "), a.ID)
	fmt.Printf("%s %s\n", dim("Hostname: "), a.Hostname)
	fmt.Printf("%s %s/%s\n", dim("Platform: "), a.OS, a.Arch)
	if a.Version != "" {
		fmt.Printf("%s %s\n", dim("OS:       "), a.Version)
	}
	fmt.Printf("%s %s\n", dim("Status:   "), status)
	fmt.Printf("%s %s\n", dim("Last seen:"), lastSeen)
	return nil
}

// findFleetAgent matches an exact ID, then a unique ID prefix, then a hostname.
func findFleetAgent(agents []cloud.Agent, key string) (*cloud.Agent, error) {
	key = strings.TrimSpace(key)
	var byPrefix, byHost []*cloud.Agent
	for i := range agents {
		a := &agents[i]
		if strings.EqualFold(a.ID, key) {
			return a, nil
		}
		if key != "" && strings.HasPrefix(strings.ToLower(a.ID), strings.ToLower(key)) {
			byPrefix = append(byPrefix, a)
		}
		if strings.EqualFold(a.Hostname, key) {
			byHost = append(byHost, a)
		}
	}
	for _, m := range [][]*cloud.Agent{byPrefix, byHost} {
		if len(m) == 1 {
			return m[0], nil
		}
		if len(m) > 1 {
			return nil, fmt.Errorf("%q matches %d agents; give more of the ID (see 'tarpit-pro fleet list')", key, len(m))
		}
	}
	return nil, fmt.Errorf("no agent %q in your fleet (see 'tarpit-pro fleet list')", key)
}
