package cli

import (
	"fmt"
	"sort"
	"strconv"

	"strings"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/scanner"
)

var portsCmd = &cobra.Command{
	Use:     "ports",
	Aliases: []string{"port"},
	Short:   "Manage honeypot ports",
	Long:    "Manage which ports the honeypot listens on",
}

var portsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List configured ports",
	RunE:  runPortsList,
}

var portsAddCmd = &cobra.Command{
	Use:   "add <port>",
	Short: "Add a port to monitor",
	Args:  cobra.ExactArgs(1),
	RunE:  runPortsAdd,
}

var portsRemoveCmd = &cobra.Command{
	Use:   "remove <port>",
	Short: "Remove a port from monitoring",
	Args:  cobra.ExactArgs(1),
	RunE:  runPortsRemove,
}

var portsProfileCmd = &cobra.Command{
	Use:   "profile <minimal|standard|full>",
	Short: "Set the port profile",
	Args:  cobra.ExactArgs(1),
	RunE:  runPortsProfile,
}

var portsScanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan which ports are available for the honeypot",
	Long:  "Check which ports from the current profile are not in use and can be used by the honeypot",
	RunE:  runPortsScan,
}

var portsAddDefaultsCmd = &cobra.Command{
	Use:   "add-defaults",
	Short: "Restore the default honeypot ports",
	Long: `Bring back every port of the port profile: ports removed with 'ports remove'
return, and a custom port list goes back to the standard profile. Ports added
with 'ports add' stay.`,
	Args: cobra.NoArgs,
	RunE: runPortsAddDefaults,
}

var portsScanProfile string

func init() {
	portsScanCmd.Flags().StringVarP(&portsScanProfile, "profile", "p", "", "Profile to scan (minimal, standard, full). Defaults to current profile.")

	portsCmd.AddCommand(portsListCmd)
	portsCmd.AddCommand(portsAddCmd)
	portsCmd.AddCommand(portsRemoveCmd)
	portsCmd.AddCommand(portsProfileCmd)
	portsCmd.AddCommand(portsScanCmd)
	portsCmd.AddCommand(portsAddDefaultsCmd)
	rootCmd.AddCommand(portsCmd)
}

func runPortsList(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()

	fmt.Printf("Port profile: %s\n", cfg.Ports.Profile)
	fmt.Println()

	// Get ports for each profile level
	minimalPorts := config.GetPortsForProfile("minimal")
	standardPorts := config.GetPortsForProfile("standard")
	fullPorts := config.GetPortsForProfile("full")

	// Build sets for quick lookup
	minimalSet := make(map[int]bool)
	for _, p := range minimalPorts {
		minimalSet[p] = true
	}
	standardSet := make(map[int]bool)
	for _, p := range standardPorts {
		standardSet[p] = true
	}
	fullSet := make(map[int]bool)
	for _, p := range fullPorts {
		fullSet[p] = true
	}

	// Build final port list
	portSet := make(map[int]bool)
	if cfg.Ports.Profile == "custom" {
		// Custom profile uses custom ports directly
		for _, p := range cfg.Ports.Custom {
			portSet[p] = true
		}
	} else {
		// Standard profiles: get profile ports, add custom, remove excluded
		basePorts := config.GetPortsForProfile(cfg.Ports.Profile)
		for _, p := range basePorts {
			portSet[p] = true
		}
		for _, p := range cfg.Ports.Custom {
			portSet[p] = true
		}
		for _, p := range cfg.Ports.Exclude {
			delete(portSet, p)
		}
	}

	// Sort ports
	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	fmt.Printf("Active ports (%d):\n", len(ports))
	for _, port := range ports {
		service := getServiceName(port)
		source := getPortSource(port, cfg.Ports.Custom, minimalSet, standardSet, fullSet)
		fmt.Printf("  %5d  %-20s  %s\n", port, service, source)
	}

	if len(cfg.Ports.Custom) > 0 {
		fmt.Println()
		fmt.Printf("Custom ports: %v\n", cfg.Ports.Custom)
	}

	if len(cfg.Ports.Exclude) > 0 {
		fmt.Println()
		fmt.Printf("Excluded ports: %v\n", cfg.Ports.Exclude)
	}

	return nil
}

// getPortSource returns the source/profile level for a port
func getPortSource(port int, customPorts []int, minimalSet, standardSet, fullSet map[int]bool) string {
	if contains(customPorts, port) {
		return "custom"
	}
	if minimalSet[port] {
		return "minimal"
	}
	if standardSet[port] {
		return "standard"
	}
	if fullSet[port] {
		return "full"
	}
	return "custom"
}

func runPortsAdd(cmd *cobra.Command, args []string) error {
	port, err := strconv.Atoi(args[0])
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port number: %s", args[0])
	}

	cfg := config.LoadOrDefault()

	// Check if already in custom ports
	if contains(cfg.Ports.Custom, port) {
		fmt.Printf("Port %d is already added\n", port)
		return nil
	}

	// Remove from exclude if present
	cfg.Ports.Exclude = removeInt(cfg.Ports.Exclude, port)

	// Add to custom
	cfg.Ports.Custom = append(cfg.Ports.Custom, port)

	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Printf("Added port %d (%s)\n", port, getServiceName(port))
	return nil
}

func runPortsRemove(cmd *cobra.Command, args []string) error {
	port, err := strconv.Atoi(args[0])
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid port number: %s", args[0])
	}

	cfg := config.LoadOrDefault()

	// Check if in profile
	basePorts := config.GetPortsForProfile(cfg.Ports.Profile)
	inProfile := contains(basePorts, port)

	// Remove from custom if present
	cfg.Ports.Custom = removeInt(cfg.Ports.Custom, port)

	// Add to exclude if in profile
	if inProfile && !contains(cfg.Ports.Exclude, port) {
		cfg.Ports.Exclude = append(cfg.Ports.Exclude, port)
	}

	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Printf("Removed port %d\n", port)
	return nil
}

func runPortsProfile(cmd *cobra.Command, args []string) error {
	profile := args[0]
	if profile != "minimal" && profile != "standard" && profile != "full" {
		return fmt.Errorf("invalid profile: %s (must be minimal, standard, or full)", profile)
	}

	cfg := config.LoadOrDefault()
	oldProfile := cfg.Ports.Profile
	cfg.Ports.Profile = profile

	// Clear excludes when changing profile
	cfg.Ports.Exclude = nil

	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	oldCount := config.GetProfilePortCount(oldProfile)
	newCount := config.GetProfilePortCount(profile)

	fmt.Printf("Changed profile from %s (%d ports) to %s (%d ports)\n",
		oldProfile, oldCount, profile, newCount)

	return nil
}

func getServiceName(port int) string {
	return strings.ToUpper(honeypot.GetServiceName(port))
}

func contains(slice []int, val int) bool {
	for _, v := range slice {
		if v == val {
			return true
		}
	}
	return false
}

func removeInt(slice []int, val int) []int {
	result := make([]int, 0, len(slice))
	for _, v := range slice {
		if v != val {
			result = append(result, v)
		}
	}
	return result
}

func runPortsScan(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()

	// Determine which profile to scan
	profile := portsScanProfile
	if profile == "" {
		profile = cfg.Ports.Profile
	}

	// Validate profile
	if profile != "minimal" && profile != "standard" && profile != "full" {
		return fmt.Errorf("invalid profile: %s (must be minimal, standard, or full)", profile)
	}

	fmt.Printf("Scanning %s profile ports for availability...\n", profile)
	fmt.Println()

	// Create scanner and run
	s := scanner.NewScanner()
	result, err := s.ScanProfile(profile)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	// Print results
	result.PrintResult()

	// Show summary
	fmt.Println()
	fmt.Printf("Summary: %d of %d ports available for honeypot use\n",
		len(result.AvailablePorts), result.TotalScanned)

	if len(result.InUsePorts) > 0 {
		fmt.Println()
		fmt.Println("Note: In-use ports are occupied by other services on this system.")
		fmt.Println("The honeypot will only listen on available ports.")
	}

	return nil
}

func runPortsAddDefaults(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	restored := restoreDefaultPorts(&cfg.Ports)
	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	if len(restored) == 0 {
		fmt.Printf("All %d ports of the %s profile are already active\n", config.GetProfilePortCount(cfg.Ports.Profile), cfg.Ports.Profile)
	} else {
		fmt.Printf("Restored %d default ports (%s profile): %v\n", len(restored), cfg.Ports.Profile, restored)
	}
	fmt.Println("Restart the agent to apply: tarpit-pro service restart")
	return nil
}

// restoreDefaultPorts re-enables every port of the profile, switching a
// custom list back to the standard profile, and keeps added ports. It
// returns the profile ports that were not active before, sorted.
func restoreDefaultPorts(p *config.PortsConfig) []int {
	active := map[int]bool{}
	if p.Profile == "custom" {
		for _, port := range p.Custom {
			active[port] = true
		}
	} else {
		for _, port := range config.GetPortsForProfile(p.Profile) {
			active[port] = true
		}
		for _, port := range p.Custom {
			active[port] = true
		}
		for _, port := range p.Exclude {
			delete(active, port)
		}
	}

	switch p.Profile {
	case "minimal", "standard", "full":
	default:
		p.Profile = config.Default().Ports.Profile
	}
	p.Exclude = nil

	profile := map[int]bool{}
	var restored []int
	for _, port := range config.GetPortsForProfile(p.Profile) {
		profile[port] = true
		if !active[port] {
			restored = append(restored, port)
		}
	}
	// Keep only the custom ports the profile does not already cover.
	var custom []int
	for _, port := range p.Custom {
		if !profile[port] {
			custom = append(custom, port)
		}
	}
	p.Custom = custom
	if p.Custom == nil {
		p.Custom = []int{}
	}
	sort.Ints(restored)
	return restored
}
