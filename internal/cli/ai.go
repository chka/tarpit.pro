package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

var aiCmd = &cobra.Command{
	Use:   "ai",
	Short: "AI threat intelligence",
	Long: `AI-powered threat analysis and recommendations.

The AI layer analyzes attack patterns to identify repeat offenders,
predict malicious behavior, and recommend permanent bans.

Available for Pro tier only.`,
}

var aiStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show AI model info and last analysis",
	RunE:  runAIStatus,
}

var aiRecommendCmd = &cobra.Command{
	Use:   "recommend",
	Short: "Show IPs recommended for permanent ban",
	RunE:  runAIRecommend,
}

var aiBanCmd = &cobra.Command{
	Use:   "ban",
	Short: "Apply AI-recommended permanent bans",
	RunE:  runAIBan,
}

var (
	aiBanApply bool
	aiBanAll   bool
	aiBanIP    string
)

func init() {
	aiBanCmd.Flags().BoolVar(&aiBanApply, "apply", false, "Apply the bans (required for safety)")
	aiBanCmd.Flags().BoolVar(&aiBanAll, "all", false, "Apply all recommended bans")
	aiBanCmd.Flags().StringVar(&aiBanIP, "ip", "", "Apply ban for specific IP only")

	aiCmd.AddCommand(aiStatusCmd)
	aiCmd.AddCommand(aiRecommendCmd)
	aiCmd.AddCommand(aiBanCmd)
	rootCmd.AddCommand(aiCmd)
}

func runAIStatus(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier != "pro" {
		return fmt.Errorf("AI insights require Pro tier (current: %s)", tok.Tier)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	insights, err := client.GetAIInsights(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch AI insights: %w", err)
	}

	fmt.Println("AI Threat Intelligence Status")
	fmt.Println("==============================")
	fmt.Println()
	fmt.Printf("Model: Company-specific (trained on your fleet data)\n")
	fmt.Printf("Top Threats: %d IPs identified\n", len(insights.TopThreats))
	fmt.Printf("Permanent Ban Candidates: %d IPs recommended\n", len(insights.PermanentBanCandidates))
	fmt.Printf("Subnets Analyzed: %d\n", len(insights.SubnetAnalysis))
	fmt.Println()

	if len(insights.TopThreats) > 0 {
		fmt.Println("Top 5 Threats:")
		limit := 5
		if len(insights.TopThreats) < limit {
			limit = len(insights.TopThreats)
		}
		for i := 0; i < limit; i++ {
			t := insights.TopThreats[i]
			fmt.Printf("  %d. %s (score: %.1f, attacks: %d, type: %s)\n",
				i+1, t.IP, t.ThreatScore, t.AttackCount, t.Classification)
		}
	}

	return nil
}

func runAIRecommend(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier != "pro" {
		return fmt.Errorf("AI insights require Pro tier (current: %s)", tok.Tier)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	insights, err := client.GetAIInsights(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch AI insights: %w", err)
	}

	candidates := insights.PermanentBanCandidates
	if len(candidates) == 0 {
		fmt.Println("No IPs currently recommended for permanent ban")
		return nil
	}

	fmt.Printf("Permanent Ban Recommendations (%d IPs):\n\n", len(candidates))
	fmt.Printf("%-16s  %-6s  %-8s  %s\n", "IP", "SCORE", "OFFENSES", "REASON")
	fmt.Println("---------------------------------------------------------------")

	for _, c := range candidates {
		fmt.Printf("%-16s  %5.1f  %8d  %s\n", c.IP, c.ThreatScore, c.OffenseCount, truncate(c.Reason, 30))
	}

	fmt.Println()
	fmt.Println("To apply these bans, run:")
	fmt.Println("  tarpit-pro ai ban --apply --all    # Apply all recommendations")
	fmt.Println("  tarpit-pro ai ban --apply --ip <IP>  # Apply for specific IP")

	return nil
}

func runAIBan(cmd *cobra.Command, args []string) error {
	tok, client, err := getCloudClient()
	if err != nil {
		return err
	}

	if tok.Tier != "pro" {
		return fmt.Errorf("AI insights require Pro tier (current: %s)", tok.Tier)
	}

	if !aiBanApply {
		fmt.Println("Safety check: use --apply flag to actually apply bans")
		fmt.Println("Run 'tarpit-pro ai recommend' to see recommendations first")
		return nil
	}

	if !aiBanAll && aiBanIP == "" {
		return fmt.Errorf("specify --all or --ip <IP> to select which bans to apply")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Fetch recommendations
	insights, err := client.GetAIInsights(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch AI insights: %w", err)
	}

	candidates := insights.PermanentBanCandidates
	if len(candidates) == 0 {
		fmt.Println("No IPs recommended for permanent ban")
		return nil
	}

	// Filter candidates
	var toApply []struct {
		IP     string
		Reason string
	}

	if aiBanIP != "" {
		// Apply for specific IP
		found := false
		for _, c := range candidates {
			if c.IP == aiBanIP {
				toApply = append(toApply, struct {
					IP     string
					Reason string
				}{c.IP, c.Reason})
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("IP %s is not in the recommendations list", aiBanIP)
		}
	} else if aiBanAll {
		// Apply all
		for _, c := range candidates {
			toApply = append(toApply, struct {
				IP     string
				Reason string
			}{c.IP, c.Reason})
		}
	}

	fmt.Printf("Applying %d permanent bans...\n", len(toApply))

	// Apply bans locally and report to platform
	cfg := config.LoadOrDefault()
	manager := newProtectedBanManager(ctx, cfg, tok.APIURL)
	applied, failed := applyAIPermanentBans(manager, client, ctx, toApply)

	fmt.Printf("Applied %d bans (%d failed)\n", applied, failed)

	return nil
}
