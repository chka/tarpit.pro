package cli

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

var whitelistCmd = &cobra.Command{
	Use:   "whitelist",
	Short: "Manage addresses that are never banned",
	Long: `Manage this server's whitelist: addresses and CIDR ranges that the agent never
bans, whether the ban comes from this honeypot, the fleet or the threat feed.
Connections from them are not recorded as attacks.

Entries added here apply to this server only. Whitelist entries from the
dashboard apply to every server and are listed alongside.

A standalone server will not start until at least one address you manage it
from is whitelisted (observe mode excepted), so a test from your own
computer can never lock you out. A linked server can always be unbanned
from the dashboard.

Examples:
  tarpit-pro whitelist add 203.0.113.7,198.51.100.0/24 --reason "Home and office"
  tarpit-pro whitelist add 10.0.0.0/8 --reason "Internal network"
  tarpit-pro whitelist add 203.0.113.50 --reason "Monitoring server"
  tarpit-pro whitelist list
  tarpit-pro whitelist remove 203.0.113.50`,
}

var whitelistAddCmd = &cobra.Command{
	Use:   "add <ip|cidr>[,<ip|cidr>...]",
	Short: "Never ban these addresses or ranges (comma separated)",
	Args:  cobra.MinimumNArgs(1),
	RunE:  runWhitelistAdd,
}

var whitelistListCmd = &cobra.Command{
	Use:   "list",
	Short: "List whitelisted addresses",
	Args:  cobra.NoArgs,
	RunE:  runWhitelistList,
}

var whitelistRemoveCmd = &cobra.Command{
	Use:     "remove <ip|cidr>",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove an address or range from the whitelist",
	Args:    cobra.ExactArgs(1),
	RunE:    runWhitelistRemove,
}

var whitelistReason string

func init() {
	whitelistAddCmd.Flags().StringVarP(&whitelistReason, "reason", "r", "", "Why this address is trusted (shown in 'whitelist list')")
	whitelistCmd.AddCommand(whitelistAddCmd, whitelistListCmd, whitelistRemoveCmd)
	rootCmd.AddCommand(whitelistCmd)
}

func loadLocalWhitelist() (*whitelist.Cache, error) {
	c := whitelist.NewCache(config.ConfigDir())
	if err := c.Load(); err != nil {
		return nil, fmt.Errorf("failed to read the whitelist: %w", err)
	}
	return c, nil
}

func runWhitelistAdd(cmd *cobra.Command, args []string) error {
	added, err := addToWhitelist(splitAddressList(args), whitelistReason)
	if err != nil {
		return err
	}
	if len(added) == 0 {
		return nil
	}
	printSuccess("Whitelisted %s", strings.Join(added, ", "))
	notifyAgentOfWhitelist()
	return nil
}

func runWhitelistRemove(cmd *cobra.Command, args []string) error {
	network, err := whitelist.Normalize(args[0])
	if err != nil {
		network = args[0]
	}
	c, err := loadLocalWhitelist()
	if err != nil {
		return err
	}
	if !c.Remove(network) {
		return fmt.Errorf("%s is not on this server's whitelist (see 'tarpit-pro whitelist list')", args[0])
	}
	if err := c.Save(); err != nil {
		return fmt.Errorf("failed to save the whitelist: %w", err)
	}
	printSuccess("Removed %s from the whitelist", network)
	notifyAgentOfWhitelist()
	return nil
}

func runWhitelistList(cmd *cobra.Command, args []string) error {
	c, err := loadLocalWhitelist()
	if err != nil {
		return err
	}
	local := c.Entries()
	fmt.Printf("This server (%d):\n", len(local))
	printWhitelistEntries(local)

	if _, client, err := getCloudClient(); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if remote, err := client.GetWhitelist(ctx); err == nil {
			entries := make([]whitelist.Entry, len(remote))
			for i, e := range remote {
				entries[i] = whitelist.Entry{IPNetwork: e.IPNetwork, Description: e.Description}
			}
			fmt.Println()
			fmt.Printf("From the dashboard, all servers (%d):\n", len(entries))
			printWhitelistEntries(entries)
		} else {
			fmt.Println()
			fmt.Printf("%s\n", dim("Dashboard whitelist unavailable: "+err.Error()))
		}
	}
	fmt.Println()
	fmt.Println(dim("Localhost and TarPit.pro's own servers are always protected."))
	return nil
}

func printWhitelistEntries(entries []whitelist.Entry) {
	if len(entries) == 0 {
		fmt.Println("  (none)")
		return
	}
	for _, e := range entries {
		if e.Description != "" {
			fmt.Printf("  %-40s  %s\n", e.IPNetwork, dim(e.Description))
		} else {
			fmt.Printf("  %s\n", e.IPNetwork)
		}
	}
}

// notifyAgentOfWhitelist tells the user when the change takes effect. On
// Unix it also sends SIGHUP so the agent applies it at once; on Windows, and
// when no agent can be signalled, the agent's ten second poll picks it up.
func notifyAgentOfWhitelist() {
	if runtime.GOOS == "windows" {
		fmt.Println("The running agent applies the change within 10 seconds.")
		return
	}
	if err := signalAgentReload(); err != nil {
		fmt.Println("The running agent applies the change within 10 seconds (or at its next start).")
		return
	}
	fmt.Println("The running agent is applying the change.")
}
