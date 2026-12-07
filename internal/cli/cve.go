package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

var cveCmd = &cobra.Command{
	Use:   "cve",
	Short: "Manage CVE signatures",
	Long: `Manage CVE detection signatures.

TarPit.pro includes built-in CVE signatures for detecting known exploits.
You can update signatures from the platform or add custom signatures.`,
}

var cveListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all CVE signatures",
	RunE:  runCVEList,
}

var cveUpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update CVE signatures from platform",
	RunE:  runCVEUpdate,
}

var cveStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show CVE signature status",
	RunE:  runCVEStatus,
}

var (
	cveListSeverity string
	cveListLimit    int
)

func init() {
	cveListCmd.Flags().StringVarP(&cveListSeverity, "severity", "s", "", "Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)")
	cveListCmd.Flags().IntVarP(&cveListLimit, "limit", "n", 50, "Maximum number of signatures to show")

	cveCmd.AddCommand(cveListCmd)
	cveCmd.AddCommand(cveUpdateCmd)
	cveCmd.AddCommand(cveStatusCmd)
	rootCmd.AddCommand(cveCmd)
}

func runCVEList(cmd *cobra.Command, args []string) error {
	dataDir := config.ConfigDir()
	updater := honeypot.GetCVEUpdater(dataDir)

	sigs := updater.GetAllSignatures()

	// Filter by severity if specified
	if cveListSeverity != "" {
		filtered := make([]honeypot.CVESignature, 0)
		for _, sig := range sigs {
			if sig.Severity == cveListSeverity {
				filtered = append(filtered, sig)
			}
		}
		sigs = filtered
	}

	if len(sigs) == 0 {
		fmt.Println("No CVE signatures match the criteria")
		return nil
	}

	count := len(sigs)
	if count > cveListLimit {
		count = cveListLimit
	}

	fmt.Printf("CVE Signatures (%d total, showing %d):\n\n", len(sigs), count)
	fmt.Printf("%-15s  %-10s  %-6s  %s\n", "CVE ID", "SEVERITY", "CVSS", "NAME")
	fmt.Println("----------------------------------------------------------")

	for i := 0; i < count; i++ {
		sig := sigs[i]
		fmt.Printf("%-15s  %-10s  %5.1f  %s\n", sig.CVEID, sig.Severity, sig.CVSSScore, sig.Name)
	}

	if len(sigs) > cveListLimit {
		fmt.Printf("\n... and %d more (use --limit to show more)\n", len(sigs)-cveListLimit)
	}

	return nil
}

func runCVEUpdate(cmd *cobra.Command, args []string) error {
	tok, _, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier == "free" {
		return fmt.Errorf("CVE signature updates require a paid tier")
	}

	dataDir := config.ConfigDir()
	updater := honeypot.GetCVEUpdater(dataDir)

	fmt.Println("Updating CVE signatures from platform...")

	if err := updater.UpdateSignatures(tok.Secret); err != nil {
		return fmt.Errorf("failed to update signatures: %w", err)
	}

	fmt.Printf("Updated %d custom signatures\n", updater.CustomSignatureCount())
	fmt.Printf("Total signatures available: %d\n", len(updater.GetAllSignatures()))

	return nil
}

func runCVEStatus(cmd *cobra.Command, args []string) error {
	dataDir := config.ConfigDir()
	updater := honeypot.GetCVEUpdater(dataDir)

	builtIn := len(honeypot.GetCVESignatures())
	custom := updater.CustomSignatureCount()
	total := len(updater.GetAllSignatures())
	lastUpdate := updater.LastUpdate()

	fmt.Println("CVE Signature Status")
	fmt.Println("====================")
	fmt.Println()
	fmt.Printf("Built-in signatures: %d\n", builtIn)
	fmt.Printf("Custom signatures:   %d\n", custom)
	fmt.Printf("Total signatures:    %d\n", total)
	fmt.Println()

	if lastUpdate.IsZero() {
		fmt.Println("Last update: Never (run 'tarpit-pro cve update' to fetch latest)")
	} else {
		fmt.Printf("Last update: %s (%s ago)\n", lastUpdate.Format("2006-01-02 15:04:05"), time.Since(lastUpdate).Round(time.Second))
	}

	// Show severity breakdown
	sigs := updater.GetAllSignatures()
	severityCounts := map[string]int{
		"CRITICAL": 0,
		"HIGH":     0,
		"MEDIUM":   0,
		"LOW":      0,
	}
	for _, sig := range sigs {
		severityCounts[sig.Severity]++
	}

	fmt.Println()
	fmt.Println("By Severity:")
	fmt.Printf("  CRITICAL: %d\n", severityCounts["CRITICAL"])
	fmt.Printf("  HIGH:     %d\n", severityCounts["HIGH"])
	fmt.Printf("  MEDIUM:   %d\n", severityCounts["MEDIUM"])
	fmt.Printf("  LOW:      %d\n", severityCounts["LOW"])

	return nil
}
