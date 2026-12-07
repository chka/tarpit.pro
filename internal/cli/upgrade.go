package cli

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/upgrade"
)

var (
	upgradeForce bool
	upgradeCheck bool
)

var upgradeCmd = &cobra.Command{
	Use:   "upgrade",
	Short: "Upgrade to the latest version",
	Long: `Check for and install the latest version of TarPit.pro.

Examples:
  tarpit-pro upgrade          # Upgrade to latest version
  tarpit-pro upgrade --check  # Check for updates without installing
  tarpit-pro upgrade --force  # Force reinstall even if already latest`,
	RunE: runUpgrade,
}

func init() {
	upgradeCmd.Flags().BoolVarP(&upgradeForce, "force", "f", false, "Force reinstall even if already latest")
	upgradeCmd.Flags().BoolVarP(&upgradeCheck, "check", "c", false, "Check for updates without installing")
	rootCmd.AddCommand(upgradeCmd)
}

func runUpgrade(cmd *cobra.Command, args []string) error {
	currentVersion := Version

	// Get latest version info
	fmt.Println("Checking for updates...")
	latestVersion, err := upgrade.GetLatestVersion()
	if err != nil {
		return fmt.Errorf("failed to check for updates: %w", err)
	}

	fmt.Printf("  Current version: %s\n", currentVersion)
	fmt.Printf("  Latest version:  %s\n", latestVersion)
	fmt.Println()

	// Compare versions
	if !upgradeForce && upgrade.IsUpToDate(currentVersion, latestVersion) {
		printSuccess("You are running the latest version!")
		return nil
	}

	if upgradeCheck {
		printWarning("Update available: %s -> %s", currentVersion, latestVersion)
		fmt.Println("Run 'tarpit-pro upgrade' to install the update.")
		return nil
	}

	// Perform upgrade
	if err := upgrade.PerformUpgrade(latestVersion, currentVersion, upgradeForce); err != nil {
		return err
	}

	printSuccess("Upgraded to version %s", latestVersion)
	fmt.Println()
	fmt.Println("Restart the service to use the new version:")
	goos := runtime.GOOS
	if goos == "linux" {
		fmt.Println("  sudo systemctl restart tarpit-pro")
	} else if goos == "darwin" {
		fmt.Println("  sudo launchctl unload /Library/LaunchDaemons/pro.tarpit.agent.plist")
		fmt.Println("  sudo launchctl load /Library/LaunchDaemons/pro.tarpit.agent.plist")
	}

	return nil
}
