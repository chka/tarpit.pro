package cli

import (
	"fmt"
	"os"
	"runtime"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/agent"
	"github.com/tarpit-pro/tarpit-agent/internal/ban"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

var bansCmd = &cobra.Command{
	Use:   "bans",
	Short: "Manage banned IPs",
	Long:  "View and manage banned IP addresses",
}

var bansListCmd = &cobra.Command{
	Use:   "list",
	Short: "List banned IPs",
	RunE:  runBansList,
}

var bansUnbanCmd = &cobra.Command{
	Use:   "unban <ip>",
	Short: "Unban an IP address",
	Args:  cobra.ExactArgs(1),
	RunE:  runBansUnban,
}

func init() {
	bansCmd.AddCommand(bansListCmd)
	bansCmd.AddCommand(bansUnbanCmd)
	rootCmd.AddCommand(bansCmd)
}

func runBansList(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	manager := ban.NewManagerWithBackend(cfg.Ban.Duration, cfg.Ban.Backend)

	banned, err := manager.ListBanned()
	if err != nil {
		return fmt.Errorf("failed to list banned IPs: %w", err)
	}

	if len(banned) == 0 {
		fmt.Println("No banned IPs")
		return nil
	}

	fmt.Printf("Banned IPs (%d):\n", len(banned))
	for _, ip := range banned {
		fmt.Printf("  %s\n", ip)
	}

	return nil
}

func runBansUnban(cmd *cobra.Command, args []string) error {
	ip := args[0]

	cfg := config.LoadOrDefault()
	manager := ban.NewManagerWithBackend(cfg.Ban.Duration, cfg.Ban.Backend)

	// Checked first so a mistyped address gets a clear "not banned" instead
	// of a silent success, and nothing is queued for the agent.
	banned, err := manager.ListBanned()
	if err != nil {
		return fmt.Errorf("failed to check banned IPs: %w", err)
	}

	found := false
	for _, bannedIP := range banned {
		if bannedIP == ip {
			found = true
			break
		}
	}

	if !found {
		return fmt.Errorf("%s is not banned", ip)
	}

	if err := manager.Unban(ip); err != nil {
		return fmt.Errorf("failed to unban %s: %w", ip, err)
	}

	fmt.Printf("Unbanned %s\n", ip)

	// The running agent still holds the ban in the cache it saves and would
	// restore the rule at its next start; queue it so the agent drops it too.
	if err := queueUnbanForAgent(ip); err != nil {
		printWarning("The firewall rule is gone, but the agent was not told (%v); the ban may return when it restarts", err)
		return nil
	}
	if runtime.GOOS != "windows" {
		_ = signalAgentReload()
	}
	return nil
}

// queueUnbanForAgent appends ip to the queue the agent drains on SIGHUP and
// on its periodic poll. Appending, rather than rewriting the file, lets
// several unbans queue up before the agent gets to them.
func queueUnbanForAgent(ip string) error {
	f, err := os.OpenFile(agent.UnbanRequestsPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, ip); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
