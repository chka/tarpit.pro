package cli

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"github.com/spf13/cobra"
)

var logsLines int
var logsFollow bool

var logsCmd = &cobra.Command{
	Use:   "logs",
	Short: "Show agent logs",
	Long:  `Stream or display recent logs from the TarPit.pro agent service.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		switch runtime.GOOS {
		case "linux":
			return showLogsLinux()
		case "darwin":
			return showLogsDarwin()
		default:
			return fmt.Errorf("logs command not supported on %s, check your service manager logs manually", runtime.GOOS)
		}
	},
}

func init() {
	logsCmd.Flags().IntVarP(&logsLines, "lines", "n", 50, "Number of recent log lines to show")
	logsCmd.Flags().BoolVarP(&logsFollow, "follow", "f", true, "Follow log output (Ctrl+C to stop)")
	rootCmd.AddCommand(logsCmd)
}

func showLogsLinux() error {
	args := []string{"-u", "tarpit-pro", "--no-pager", "-n", fmt.Sprintf("%d", logsLines)}
	if logsFollow {
		args = append(args, "-f")
	}
	cmd := exec.Command("journalctl", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func showLogsDarwin() error {
	// launchd logs go to /var/log/tarpit-pro/ or system log
	logFile := "/var/log/tarpit-pro/agent.log"
	if _, err := os.Stat(logFile); err == nil {
		args := []string{"-n", fmt.Sprintf("%d", logsLines)}
		if logsFollow {
			args = append(args, "-f")
		}
		args = append(args, logFile)
		cmd := exec.Command("tail", args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}

	// Fall back to system log
	args := []string{"stream", "--predicate", `process == "tarpit-pro"`}
	cmd := exec.Command("log", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
