package cli

import (
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

var vulnScanCmd = &cobra.Command{
	Use:   "vuln-scan",
	Short: "Scan local system for vulnerabilities",
	Long: `Scan the local system for known vulnerabilities.

This command checks installed packages and running services
against known CVE signatures to identify potential vulnerabilities.

The scan correlates detected CVEs from honeypot attacks with
locally installed software versions.`,
	RunE: runVulnScan,
}

var (
	vulnScanQuick   bool
	vulnScanVerbose bool
)

// NOTE: vuln-scan feature disabled - too many false positives with distro-patched packages.
// Distros backport security fixes to older versions, so upstream version comparison is unreliable.
// func init() {
// 	vulnScanCmd.Flags().BoolVarP(&vulnScanQuick, "quick", "q", false, "Quick scan (packages only)")
// 	vulnScanCmd.Flags().BoolVarP(&vulnScanVerbose, "verbose", "v", false, "Verbose output")
//
// 	rootCmd.AddCommand(vulnScanCmd)
// }

// InstalledPackage represents an installed software package
type InstalledPackage struct {
	Name    string
	Version string
	Source  string // dpkg, rpm, brew, etc.
}

// RunningService represents a running service
type RunningService struct {
	Name    string
	Version string
	Port    int
}

// VulnScanResult represents the vulnerability scan results
type VulnScanResult struct {
	Packages        []InstalledPackage
	Services        []RunningService
	Vulnerabilities []VulnerabilityMatch
	TotalPackages   int
	TotalServices   int
	VulnerableCount int
}

// VulnerabilityMatch represents a matched vulnerability
type VulnerabilityMatch struct {
	CVEID       string
	Severity    string
	CVSSScore   float64
	Package     string
	Version     string
	Description string
}

func runVulnScan(cmd *cobra.Command, args []string) error {
	fmt.Println("TarPit.pro Vulnerability Scanner")
	fmt.Println("=================================")
	fmt.Println()

	result := &VulnScanResult{}

	// Scan installed packages
	fmt.Print("Scanning installed packages... ")
	packages, err := scanPackages()
	if err != nil {
		fmt.Printf("error: %v\n", err)
	} else {
		result.Packages = packages
		result.TotalPackages = len(packages)
		fmt.Printf("found %d packages\n", len(packages))
	}

	// Scan running services (unless quick mode)
	if !vulnScanQuick {
		fmt.Print("Scanning running services... ")
		services, err := scanServices()
		if err != nil {
			fmt.Printf("error: %v\n", err)
		} else {
			result.Services = services
			result.TotalServices = len(services)
			fmt.Printf("found %d services\n", len(services))
		}
	}

	// Check against CVE database
	fmt.Print("Checking against CVE signatures... ")
	vulns := checkVulnerabilities(result.Packages, result.Services)
	result.Vulnerabilities = vulns
	result.VulnerableCount = len(vulns)
	fmt.Printf("found %d potential vulnerabilities\n", len(vulns))

	fmt.Println()

	// Display results
	if len(vulns) == 0 {
		fmt.Println("No known vulnerabilities detected in installed packages.")
		fmt.Println()
		fmt.Println("Note: This scan checks against CVE signatures detected by TarPit.pro.")
		fmt.Println("For comprehensive vulnerability scanning, consider using dedicated tools")
		fmt.Println("like Trivy, Grype, or your distribution's security scanner.")
		return nil
	}

	fmt.Printf("Potential Vulnerabilities (%d):\n\n", len(vulns))
	fmt.Printf("%-15s  %-10s  %-6s  %-20s  %s\n", "CVE", "SEVERITY", "CVSS", "PACKAGE", "VERSION")
	fmt.Println("--------------------------------------------------------------------------------")

	for _, v := range vulns {
		fmt.Printf("%-15s  %-10s  %5.1f  %-20s  %s\n",
			v.CVEID, v.Severity, v.CVSSScore, truncate(v.Package, 20), v.Version)
		if vulnScanVerbose && v.Description != "" {
			fmt.Printf("  → %s\n", v.Description)
		}
	}

	fmt.Println()
	fmt.Println("Recommendations:")
	fmt.Println("  - Update affected packages to the latest versions")
	fmt.Println("  - Review firewall rules to limit exposure")
	fmt.Println("  - Monitor TarPit.pro alerts for exploitation attempts")

	return nil
}

// scanPackages scans installed packages based on the OS
func scanPackages() ([]InstalledPackage, error) {
	switch runtime.GOOS {
	case "linux":
		return scanLinuxPackages()
	case "darwin":
		return scanMacPackages()
	case "windows":
		return scanWindowsPackages()
	default:
		return nil, fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}
}

func scanLinuxPackages() ([]InstalledPackage, error) {
	var packages []InstalledPackage

	// Try dpkg (Debian/Ubuntu)
	if _, err := exec.LookPath("dpkg"); err == nil {
		out, err := exec.Command("dpkg", "-l").Output()
		if err == nil {
			packages = append(packages, parseDpkgOutput(string(out))...)
		}
	}

	// Try rpm (RHEL/CentOS/Fedora)
	if _, err := exec.LookPath("rpm"); err == nil {
		out, err := exec.Command("rpm", "-qa", "--queryformat", "%{NAME} %{VERSION}\n").Output()
		if err == nil {
			packages = append(packages, parseRpmOutput(string(out))...)
		}
	}

	return packages, nil
}

func scanMacPackages() ([]InstalledPackage, error) {
	var packages []InstalledPackage

	// Try Homebrew
	if _, err := exec.LookPath("brew"); err == nil {
		out, err := exec.Command("brew", "list", "--versions").Output()
		if err == nil {
			packages = append(packages, parseBrewOutput(string(out))...)
		}
	}

	return packages, nil
}

func scanWindowsPackages() ([]InstalledPackage, error) {
	// Package scanning is not implemented on Windows: this returns no
	// packages, so a scan there checks running services only.
	return nil, nil
}

func parseDpkgOutput(output string) []InstalledPackage {
	var packages []InstalledPackage
	lines := strings.Split(output, "\n")
	// dpkg -l format: ii  package-name  version  arch  description
	re := regexp.MustCompile(`^ii\s+(\S+)\s+(\S+)`)

	for _, line := range lines {
		matches := re.FindStringSubmatch(line)
		if len(matches) >= 3 {
			packages = append(packages, InstalledPackage{
				Name:    matches[1],
				Version: matches[2],
				Source:  "dpkg",
			})
		}
	}

	return packages
}

func parseRpmOutput(output string) []InstalledPackage {
	var packages []InstalledPackage
	lines := strings.Split(output, "\n")

	for _, line := range lines {
		parts := strings.SplitN(strings.TrimSpace(line), " ", 2)
		if len(parts) >= 2 {
			packages = append(packages, InstalledPackage{
				Name:    parts[0],
				Version: parts[1],
				Source:  "rpm",
			})
		}
	}

	return packages
}

func parseBrewOutput(output string) []InstalledPackage {
	var packages []InstalledPackage
	lines := strings.Split(output, "\n")

	for _, line := range lines {
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			packages = append(packages, InstalledPackage{
				Name:    parts[0],
				Version: parts[1],
				Source:  "brew",
			})
		}
	}

	return packages
}

// scanServices scans running services for version information
func scanServices() ([]RunningService, error) {
	var services []RunningService

	// Check common services
	serviceChecks := []struct {
		name    string
		command string
		args    []string
		parser  func(string) string
	}{
		{"openssh", "ssh", []string{"-V"}, parseSSHVersion},
		{"nginx", "nginx", []string{"-v"}, parseNginxVersion},
		{"apache", "apache2", []string{"-v"}, parseApacheVersion},
		{"mysql", "mysql", []string{"--version"}, parseMySQLVersion},
		{"postgresql", "psql", []string{"--version"}, parsePostgresVersion},
		{"redis", "redis-server", []string{"--version"}, parseRedisVersion},
	}

	for _, check := range serviceChecks {
		if _, err := exec.LookPath(check.command); err == nil {
			out, err := exec.Command(check.command, check.args...).CombinedOutput()
			if err == nil {
				version := check.parser(string(out))
				if version != "" {
					services = append(services, RunningService{
						Name:    check.name,
						Version: version,
					})
				}
			}
		}
	}

	return services, nil
}

func parseSSHVersion(output string) string {
	re := regexp.MustCompile(`OpenSSH_(\d+\.\d+)`)
	matches := re.FindStringSubmatch(output)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

func parseNginxVersion(output string) string {
	re := regexp.MustCompile(`nginx/(\d+\.\d+\.\d+)`)
	matches := re.FindStringSubmatch(output)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

func parseApacheVersion(output string) string {
	re := regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`)
	matches := re.FindStringSubmatch(output)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

func parseMySQLVersion(output string) string {
	re := regexp.MustCompile(`(\d+\.\d+\.\d+)`)
	matches := re.FindStringSubmatch(output)
	if len(matches) >= 1 {
		return matches[1]
	}
	return ""
}

func parsePostgresVersion(output string) string {
	re := regexp.MustCompile(`(\d+\.\d+)`)
	matches := re.FindStringSubmatch(output)
	if len(matches) >= 1 {
		return matches[1]
	}
	return ""
}

func parseRedisVersion(output string) string {
	re := regexp.MustCompile(`v=(\d+\.\d+\.\d+)`)
	matches := re.FindStringSubmatch(output)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

// checkVulnerabilities checks packages and services against CVE signatures
func checkVulnerabilities(packages []InstalledPackage, services []RunningService) []VulnerabilityMatch {
	var vulns []VulnerabilityMatch

	// Get CVE signatures from the honeypot detector
	signatures := honeypot.GetCVESignatures()

	// Check packages against known vulnerable versions
	packageVulnMap := map[string][]struct {
		CVEID       string
		MaxVersion  string
		Severity    string
		CVSSScore   float64
		Description string
	}{
		"log4j": {
			{CVEID: "CVE-2021-44228", MaxVersion: "2.14.1", Severity: "CRITICAL", CVSSScore: 10.0, Description: "Log4Shell RCE"},
		},
		"openssl": {
			{CVEID: "CVE-2022-3602", MaxVersion: "3.0.6", Severity: "HIGH", CVSSScore: 7.5, Description: "X.509 buffer overflow"},
		},
		"openssh": {
			{CVEID: "CVE-2023-38408", MaxVersion: "9.3", Severity: "HIGH", CVSSScore: 9.8, Description: "PKCS#11 RCE"},
		},
		"apache2": {
			{CVEID: "CVE-2021-41773", MaxVersion: "2.4.49", Severity: "HIGH", CVSSScore: 7.5, Description: "Path traversal"},
		},
		"nginx": {
			{CVEID: "CVE-2021-23017", MaxVersion: "1.20.0", Severity: "HIGH", CVSSScore: 7.7, Description: "DNS resolver vuln"},
		},
	}

	// Also check against signatures from detector
	for _, sig := range signatures {
		if sig.CVEID != "" {
			// Map signature to package if applicable
			for _, pkg := range packages {
				if strings.Contains(strings.ToLower(pkg.Name), strings.ToLower(sig.Name)) {
					vulns = append(vulns, VulnerabilityMatch{
						CVEID:       sig.CVEID,
						Severity:    sig.Severity,
						CVSSScore:   sig.CVSSScore,
						Package:     pkg.Name,
						Version:     pkg.Version,
						Description: sig.Name,
					})
				}
			}
		}
	}

	// Check against static vulnerability map
	for _, pkg := range packages {
		pkgLower := strings.ToLower(pkg.Name)
		for pkgName, vulnList := range packageVulnMap {
			if strings.Contains(pkgLower, pkgName) {
				for _, v := range vulnList {
					// Use semantic version comparison
					if compareVersions(pkg.Version, v.MaxVersion) <= 0 {
						vulns = append(vulns, VulnerabilityMatch{
							CVEID:       v.CVEID,
							Severity:    v.Severity,
							CVSSScore:   v.CVSSScore,
							Package:     pkg.Name,
							Version:     pkg.Version,
							Description: v.Description,
						})
					}
				}
			}
		}
	}

	// Check services
	for _, svc := range services {
		svcLower := strings.ToLower(svc.Name)
		for svcName, vulnList := range packageVulnMap {
			if strings.Contains(svcLower, svcName) {
				for _, v := range vulnList {
					if compareVersions(svc.Version, v.MaxVersion) <= 0 {
						vulns = append(vulns, VulnerabilityMatch{
							CVEID:       v.CVEID,
							Severity:    v.Severity,
							CVSSScore:   v.CVSSScore,
							Package:     svc.Name + " (service)",
							Version:     svc.Version,
							Description: v.Description,
						})
					}
				}
			}
		}
	}

	// Deduplicate
	seen := make(map[string]bool)
	var unique []VulnerabilityMatch
	for _, v := range vulns {
		key := v.CVEID + ":" + v.Package
		if !seen[key] {
			seen[key] = true
			unique = append(unique, v)
		}
	}

	return unique
}

// compareVersions compares two semantic version strings.
// Returns -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2.
// Handles versions like "3.0.13", "9.6p1", "1:9.6p1-3ubuntu13.14"
func compareVersions(v1, v2 string) int {
	// Strip epoch (e.g., "1:9.6p1" -> "9.6p1")
	if idx := strings.Index(v1, ":"); idx != -1 {
		v1 = v1[idx+1:]
	}
	if idx := strings.Index(v2, ":"); idx != -1 {
		v2 = v2[idx+1:]
	}

	// Extract numeric version parts (stop at first non-numeric/dot character)
	v1 = extractNumericVersion(v1)
	v2 = extractNumericVersion(v2)

	parts1 := strings.Split(v1, ".")
	parts2 := strings.Split(v2, ".")

	// Compare each numeric part
	maxLen := len(parts1)
	if len(parts2) > maxLen {
		maxLen = len(parts2)
	}

	for i := 0; i < maxLen; i++ {
		var n1, n2 int
		if i < len(parts1) {
			fmt.Sscanf(parts1[i], "%d", &n1)
		}
		if i < len(parts2) {
			fmt.Sscanf(parts2[i], "%d", &n2)
		}

		if n1 < n2 {
			return -1
		}
		if n1 > n2 {
			return 1
		}
	}

	return 0
}

// extractNumericVersion extracts the numeric version portion from a version string.
// E.g., "9.6p1-3ubuntu13.14" -> "9.6", "3.0.13-0ubuntu3.7" -> "3.0.13"
func extractNumericVersion(v string) string {
	var result strings.Builder
	for _, c := range v {
		if (c >= '0' && c <= '9') || c == '.' {
			result.WriteRune(c)
		} else {
			break
		}
	}
	return strings.TrimSuffix(result.String(), ".")
}

// NOTE: Ubuntu/Debian backport detection commented out - too complex for now.
// Distros backport security fixes to older versions (e.g., Ubuntu 3.0.2-0ubuntu1.7 has CVE-2022-3602 fix).
// This scanner only checks upstream versions, so may show false positives on patched distro packages.
