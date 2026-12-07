package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/osservice"
)

var stopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop the running honeypot",
	Long: `Stop a running TarPit.pro honeypot daemon.

This command sends a SIGTERM signal to the running process.`,
	RunE: runStop,
}

func init() {
	rootCmd.AddCommand(stopCmd)
}

func runStop(cmd *cobra.Command, args []string) error {
	// A service manager would restart a signalled agent (systemd's
	// Restart=always, the SCM's recovery actions), and Windows has no SIGTERM.
	if st, err := osservice.Query(); err == nil && st.Running {
		if err := requireAdmin(); err != nil {
			return err
		}
		if err := osservice.Stop(); err != nil {
			return err
		}
		printSuccess("TarPit.pro service stopped")
		return nil
	}

	pidFile := config.PidPath()

	// Read PID from file
	data, err := os.ReadFile(pidFile)
	if err != nil {
		if os.IsNotExist(err) {
			// An agent started by hand before the PID file existed, or whose
			// file was deleted, can still be found by its command line.
			if pid := findProcessByName("tarpit-pro"); pid > 0 {
				return stopProcess(pid, "")
			}
			printWarning("TarPit.pro is not running (no PID file found)")
			return nil
		}
		return fmt.Errorf("failed to read PID file: %w", err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return fmt.Errorf("invalid PID file: %w", err)
	}

	return stopProcess(pid, pidFile)
}

func stopProcess(pid int, pidFile string) error {
	// Check if process exists
	process, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("failed to find process: %w", err)
	}

	// Send SIGTERM
	if err := process.Signal(syscall.SIGTERM); err != nil {
		// Process might already be dead
		if err == os.ErrProcessDone {
			if pidFile != "" {
				os.Remove(pidFile)
			}
			printWarning("TarPit.pro process (PID %d) is not running", pid)
			return nil
		}
		return fmt.Errorf("failed to stop process: %w", err)
	}

	// Removed at once so that a status run straight after does not report
	// an agent that is still shutting down; the agent also removes it on
	// exit.
	if pidFile != "" {
		os.Remove(pidFile)
	}

	printSuccess("TarPit.pro stopped (PID %d)", pid)
	return nil
}
