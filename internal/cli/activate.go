package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/osservice"
)

var activateCmd = &cobra.Command{
	Use:   "activate <code>",
	Short: "Link this server to your TarPit.pro account",
	Long: `Link this server to your TarPit.pro account with a registration code from
the dashboard. Same as 'tarpit-pro init --code <code>'; also reconnects a server
that was deactivated.

Example:
  tarpit-pro activate ABCD-1234-EFGH`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		initCode = args[0]
		return runInit(cmd, nil)
	},
}

var deactivateCmd = &cobra.Command{
	Use:   "deactivate",
	Short: "Unlink this server from the cloud; trap and ban keep working locally",
	Long: `Unlink this server from TarPit.pro: the stored credentials are deleted and the
agent stops syncing attacks, fleet bans and settings. The honeypot keeps
trapping and banning attackers on this server.

The server stays in your dashboard as offline until you remove it there.
Run 'tarpit-pro activate <code>' to link it again.`,
	Args: cobra.NoArgs,
	RunE: runDeactivate,
}

func init() {
	// Shares the variable with init's flag because activate runs runInit.
	activateCmd.Flags().BoolVar(&noAutoStart, "no-start", false, "Don't start the agent automatically after activation")
	rootCmd.AddCommand(activateCmd, deactivateCmd)
}

func runDeactivate(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("TarPit.pro is not set up on this server: %w", err)
	}
	if cfg.Cloud.Disabled && !config.IsInitialized() {
		printInfo("This server is already deactivated (local only)")
		return nil
	}

	deactivateConfig(cfg)
	// Saved before the secret goes, so an interruption leaves an agent that
	// runs locally rather than one that cannot start.
	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	if err := os.Remove(config.SecretPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to delete the stored credentials: %w", err)
	}
	printSuccess("Unlinked from TarPit.pro: credentials deleted, cloud sync off")
	fmt.Println("  The honeypot keeps trapping and banning attackers on this server.")
	fmt.Println("  The server shows as offline in your dashboard until you remove it there.")

	if st, err := osservice.Query(); err == nil && st.Running {
		if err := osservice.Restart(); err != nil {
			printWarning("Could not restart the service (%v); restart it to stop syncing", err)
		} else {
			printSuccess("Service restarted in local-only mode")
		}
	} else if pid := findProcessByName("tarpit-pro"); pid > 0 {
		printWarning("An agent is running (PID %d); restart it to stop syncing", pid)
	}
	fmt.Printf("  Run %s to link it again.\n", cyan("tarpit-pro activate <code>"))
	return nil
}

// deactivateConfig turns cfg into a local-only configuration.
func deactivateConfig(cfg *config.Config) {
	cfg.Cloud.Disabled = true
	cfg.License.Tier = config.TierLocal
}
