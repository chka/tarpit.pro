package cli

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/osservice"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show honeypot status",
	Long:  "Display the current status of the TarPit.pro honeypot",
	RunE:  runStatus,
}

func init() {
	rootCmd.AddCommand(statusCmd)
}

func runStatus(cmd *cobra.Command, args []string) error {
	// Check if initialized by looking for the secret file
	if !canStart() {
		fmt.Printf("%s %s\n", bold("Status:"), yellow("Not initialized"))
		fmt.Println()
		fmt.Printf("Run %s to initialize.\n", cyan("tarpit-pro init --local")+" (standalone) or "+cyan("tarpit-pro init --code <CODE>"))
		return nil
	}

	// Load config for tier and other info
	cfg, err := config.Load()
	if err != nil {
		cfg = config.Default()
	}

	// Check if running - try multiple methods
	running := false
	var pid int

	// Method 0: the service manager knows its own process (and Windows has
	// neither signal 0 nor pgrep).
	svcStatus, _ := osservice.Query()
	if svcStatus.Running {
		running = true
		pid = svcStatus.PID
	}

	// Method 1: Check PID file
	pidFile := config.PidPath()
	if data, err := os.ReadFile(pidFile); err == nil && !running {
		if p, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			pid = p
			// Check if process is actually running
			if process, err := os.FindProcess(pid); err == nil {
				// Signal 0 delivers nothing; it only reports whether the
				// process exists and may be signalled, which tells a live
				// agent from a stale PID file.
				if err := process.Signal(syscall.Signal(0)); err == nil {
					running = true
				}
			}
		}
	}

	// Method 2: If PID file check failed, try pgrep as fallback
	if !running {
		if p := findProcessByName("tarpit-pro"); p > 0 {
			pid = p
			running = true
		}
	}

	// Display status with colors
	fmt.Printf("%s ", bold("Status:"))
	if running {
		fmt.Printf("%s %s\n", green("●"), green(fmt.Sprintf("Running (PID %d)", pid)))
	} else {
		fmt.Printf("%s %s\n", red("○"), red("Stopped"))
	}

	fmt.Println()
	fmt.Println(bold("Configuration:"))
	fmt.Printf("  %s     %s\n", dim("Tier:"), bold(cfg.License.Tier))
	fmt.Printf("  %s  %s\n", dim("Profile:"), cfg.Ports.Profile)

	var portCount int
	if cfg.Ports.Profile == "custom" {
		portCount = len(cfg.Ports.Custom)
	} else {
		ports := config.GetPortsForProfile(cfg.Ports.Profile)
		portCount = len(ports) + len(cfg.Ports.Custom) - len(cfg.Ports.Exclude)
	}
	fmt.Printf("  %s    %s\n", dim("Ports:"), fmt.Sprintf("%d monitored", portCount))

	fmt.Printf("  %s   ", dim("Tarpit:"))
	if cfg.Tarpit.Enabled {
		fmt.Printf("%s %s\n", green("enabled"), dim("(delay: "+cfg.Tarpit.Delay.String()+")"))
	} else {
		fmt.Printf("%s\n", yellow("disabled"))
	}

	if cfg.Cloud.Disabled {
		fmt.Printf("  %s    %s\n", dim("Cloud:"), yellow("off (local only); 'tarpit-pro activate <code>' reconnects"))
	} else {
		fmt.Printf("  %s      %s\n", dim("API:"), cfg.Cloud.APIURL)
	}
	if svcStatus.Installed {
		fmt.Printf("  %s  %s\n", dim("Service:"), svcStatus.State)
	}

	if !running {
		fmt.Println()
		if svcStatus.Installed {
			fmt.Printf("Run %s to begin protecting your server.\n", cyan(selfCmd()+" service start"))
		} else {
			fmt.Printf("Run %s to begin protecting your server.\n", cyan("tarpit-pro start"))
		}
	}

	return nil
}

// findProcessByName searches for a running process by name using pgrep.
// Matching "<name> start" against the full command line finds the agent and
// skips short-lived CLI invocations such as this one. On Windows, which has
// no pgrep, it always returns 0.
func findProcessByName(name string) int {
	cmd := exec.Command("pgrep", "-f", name+" start")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return 0
	}

	// Get first PID (there might be multiple lines)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) > 0 && lines[0] != "" {
		if pid, err := strconv.Atoi(lines[0]); err == nil {
			return pid
		}
	}
	return 0
}
