package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "tarpit-pro",
	Short: "TarPit.pro - Waste Their Time, Protect Yours",
	Long: `TarPit.pro is a TCP honeypot and tarpit that captures, analyzes,
and blocks malicious network attacks.

It runs honeypot listeners on configurable ports, captures attack data,
and automatically bans attackers via fail2ban integration.

Free tier: Full honeypot protection with automatic IP banning
Paid tiers: Cloud sync, dashboard, attack history, and more`,
	// Execute prints the error itself. Cobra's default would add the full
	// usage text after every failure, burying the one line that matters.
	SilenceUsage:  true,
	SilenceErrors: true,
}

// Execute runs the root command
func Execute() error {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return err
	}
	return nil
}

func init() {
	// Accepted by every command so scripts can pass it uniformly; no
	// command reads it at present.
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "Enable verbose output")
}
