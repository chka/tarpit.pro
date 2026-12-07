package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/storage"
)

var attacksCmd = &cobra.Command{
	Use:   "attacks",
	Short: "View captured attacks",
	Long: `View attacks captured by the honeypot.

Free tier: shows attacks from local storage.
Paid tiers: shows this server's attacks from the cloud platform with CVE
detection; --all lists every server in your fleet.`,
}

var attacksListCmd = &cobra.Command{
	Use:   "list",
	Short: "List recent attacks",
	RunE:  runAttacksList,
}

func init() {
	attacksListCmd.Flags().IntP("limit", "n", 20, "Number of attacks to show (max 100)")
	attacksListCmd.Flags().StringP("ip", "", "", "Filter by source IP")
	attacksListCmd.Flags().Bool("all", false, "Show attacks on all your servers, not just this one")
	attacksListCmd.Flags().Bool("local", false, "Show this server's local storage, with the IDs 'attacks show' takes")
	attacksCmd.AddCommand(attacksListCmd)
	rootCmd.AddCommand(attacksCmd)
}

func runAttacksList(cmd *cobra.Command, args []string) error {
	limit, _ := cmd.Flags().GetInt("limit")
	ipFilter, _ := cmd.Flags().GetString("ip")
	all, _ := cmd.Flags().GetBool("all")
	local, _ := cmd.Flags().GetBool("local")

	if limit <= 0 || limit > 100 {
		limit = 20
	}

	if local {
		return runAttacksListLocal(limit)
	}
	// The platform keeps no history for the free tier, and a standalone
	// server has no credentials to ask it with; both read local storage.
	tok, client, err := getCloudClient()
	if err != nil || tok.Tier == "free" {
		return runAttacksListLocal(limit)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	attacks, err := client.GetAttacks(ctx, limit, ipFilter, all)
	if err != nil {
		fmt.Printf("Cloud unavailable (%v), showing local attacks...\n\n", err)
		return runAttacksListLocal(limit)
	}

	if len(attacks) == 0 {
		fmt.Println("No attacks recorded")
		return nil
	}

	if all {
		fmt.Printf("Recent Attacks, all servers (%d):\n\n", len(attacks))
	} else {
		fmt.Printf("Recent Attacks on this server (%d):\n\n", len(attacks))
	}

	hasCVE := false
	for _, a := range attacks {
		if a.CVE != "" {
			hasCVE = true
			break
		}
	}

	header := fmt.Sprintf("%-16s  %-5s  %-10s  %-12s  %-6s", "SOURCE IP", "PORT", "SERVICE", "TYPE", "BANNED")
	if all {
		header = fmt.Sprintf("%-13s  ", "SERVER") + header
	}
	if hasCVE {
		header += fmt.Sprintf("  %-18s", "CVE")
	}
	header += "  TIMESTAMP"
	fmt.Println(header)
	fmt.Println(strings.Repeat("-", len(header)+11))

	for _, a := range attacks {
		banned := "no"
		if a.WasBanned {
			banned = "yes"
		}
		line := fmt.Sprintf("%-16s  %-5d  %-10s  %-12s  %-6s",
			truncate(a.SourceIP, 16), a.TargetPort, truncate(a.Service, 10),
			truncate(a.AttackType, 12), banned)
		if all {
			line = fmt.Sprintf("%-13s  ", shortServerName(a.Server)) + line
		}
		if hasCVE {
			line += fmt.Sprintf("  %-18s", truncate(a.CVE, 18))
		}
		fmt.Println(line + "  " + a.Timestamp.Format("2006-01-02 15:04:05"))
	}

	return nil
}

// shortServerName keeps a fleet listing narrow: the first and last five
// characters are what tell servers apart, as in the dashboard's live feed.
func shortServerName(name string) string {
	r := []rune(name)
	if len(r) <= 13 {
		return name
	}
	return string(r[:5]) + "…" + string(r[len(r)-5:])
}

func runAttacksListLocal(limit int) error {
	dataDir := filepath.Join(config.ConfigDir(), "data")
	store, err := storage.NewSQLiteStore(dataDir)
	if err != nil {
		return fmt.Errorf("failed to open local storage: %w", err)
	}
	defer store.Close()

	attacks, err := store.GetRecentAttacks(limit)
	if err != nil {
		return fmt.Errorf("failed to read attacks: %w", err)
	}

	if len(attacks) == 0 {
		fmt.Println("No attacks recorded locally")
		return nil
	}

	fmt.Printf("Recent Attacks, local storage (%d):\n\n", len(attacks))

	// Check if any attack has CVE matches
	hasCVE := false
	for _, a := range attacks {
		if len(a.CVEMatches) > 0 {
			hasCVE = true
			break
		}
	}

	if hasCVE {
		fmt.Printf("%-8s  %-16s  %-5s  %-10s  %-12s  %-6s  %-18s  %s\n", "ID", "SOURCE IP", "PORT", "SERVICE", "TYPE", "BANNED", "CVE", "TIMESTAMP")
		fmt.Println("------------------------------------------------------------------------------------------------------------------------")
	} else {
		fmt.Printf("%-8s  %-16s  %-5s  %-10s  %-12s  %-6s  %s\n", "ID", "SOURCE IP", "PORT", "SERVICE", "TYPE", "BANNED", "TIMESTAMP")
		fmt.Println("----------------------------------------------------------------------------------------------")
	}

	for _, a := range attacks {
		banned := "no"
		if a.WasBanned {
			banned = "yes"
		}
		ts := a.Timestamp.Format("2006-01-02 15:04:05")
		cve := ""
		if len(a.CVEMatches) > 0 {
			cve = a.CVEMatches[0].CVEID
		}
		if hasCVE {
			fmt.Printf("%-8s  %-16s  %-5d  %-10s  %-12s  %-6s  %-18s  %s\n",
				shortID(a.ID), truncate(a.SourceIP, 16), a.TargetPort, truncate(a.Service, 10),
				truncate(a.AttackType, 12), banned, truncate(cve, 18), ts)
		} else {
			fmt.Printf("%-8s  %-16s  %-5d  %-10s  %-12s  %-6s  %s\n",
				shortID(a.ID), truncate(a.SourceIP, 16), a.TargetPort, truncate(a.Service, 10),
				truncate(a.AttackType, 12), banned, ts)
		}
	}

	return nil
}

// shortID is the prefix of an attack ID that 'attacks show' accepts.
func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
