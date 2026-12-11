package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/ban"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/osservice"
)

var installCmd = &cobra.Command{
	Use:   "install",
	Short: "Install and start the agent as a system service",
	Long: `Install TarPit.pro as a system service that starts at boot and restarts on failure:
systemd on Linux, a LaunchDaemon on macOS, a Windows service on Windows.

The binary is copied to ` + osservice.BinaryPath() + ` and the
configuration moves to the machine-wide location the service reads. If this
server is already initialized the service starts at once; otherwise run
'tarpit-pro init --local' (standalone) or 'tarpit-pro init --code <CODE>'
first.

Requires root (sudo) on Linux and macOS, an Administrator PowerShell on Windows.`,
	Args: cobra.NoArgs,
	RunE: runInstall,
}

var uninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Stop and remove the system service",
	Long: `Stop the TarPit.pro service and remove it from the service manager.

The binary, configuration and stored attacks stay in place, so 'tarpit-pro install'
brings the service back as it was.`,
	Args: cobra.NoArgs,
	RunE: runUninstall,
}

var serviceCmd = &cobra.Command{
	Use:   "service",
	Short: "Control the TarPit.pro system service",
	Long:  "Start, stop, restart or inspect the service installed by 'tarpit-pro install'.",
}

func init() {
	for _, c := range []*cobra.Command{
		{Use: "start", Short: "Start the service", Args: cobra.NoArgs, RunE: serviceAction("start", osservice.Start)},
		{Use: "stop", Short: "Stop the service", Args: cobra.NoArgs, RunE: serviceAction("stop", osservice.Stop)},
		{Use: "restart", Short: "Restart the service", Args: cobra.NoArgs, RunE: serviceAction("restart", osservice.Restart)},
		{Use: "status", Short: "Show the service status", Args: cobra.NoArgs, RunE: runServiceStatus},
	} {
		serviceCmd.AddCommand(c)
	}
	rootCmd.AddCommand(installCmd, uninstallCmd, serviceCmd)
}

// requireAdmin refuses early, with the fix, instead of failing halfway.
func requireAdmin() error {
	if runtime.GOOS == "windows" {
		return osservice.Supported()
	}
	if os.Geteuid() != 0 {
		return errors.New("root privileges required: run with sudo")
	}
	return nil
}

func runInstall(cmd *cobra.Command, args []string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := osservice.Supported(); err != nil {
		return err
	}
	// Remembered so that a reinstall over a running service restarts it on
	// the new binary instead of leaving the old one running.
	before, _ := osservice.Query()

	bin, err := installBinary(osservice.BinaryPath())
	if err != nil {
		return err
	}
	if err := moveConfigToMachineDir(); err != nil {
		return err
	}
	if err := osservice.Install(bin); err != nil {
		return err
	}
	printSuccess("TarPit.pro service installed")
	fmt.Printf("  %s  %s\n", dim("Binary:"), bin)
	fmt.Printf("  %s  %s\n", dim("Config:"), config.ConfigDir())
	fmt.Println()

	if !canStart() {
		printWarning("This server is not initialized yet, so the service was not started.")
		fmt.Printf("  Run %s, then %s\n", cyan(selfCmd()+" init --local -w <your IPs>"), cyan(selfCmd()+" service start"))
		return nil
	}

	if before.Running {
		err = osservice.Restart()
	} else {
		err = osservice.Start()
	}
	if err != nil {
		return fmt.Errorf("service installed but did not start: %w", err)
	}
	printSuccess("TarPit.pro service running; it starts at boot and restarts on failure")
	if hint := osservice.LogHint(); hint != "" {
		fmt.Printf("  %s   %s\n", dim("Logs:"), cyan(hint))
	}
	return nil
}

func runUninstall(cmd *cobra.Command, args []string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := osservice.Uninstall(); err != nil {
		return err
	}
	// With no agent left to answer on the maze ports, a redirect would send a
	// banned address's web traffic to a dead port and leave host firewall
	// openings for ports nothing listens on.
	if cfg, err := config.Load(); err == nil {
		if err := ban.NewManagerWithBackend(cfg.Ban.Duration, cfg.Ban.Backend).DisableMaze(); err != nil {
			fmt.Printf("  Could not remove the web maze firewall redirect: %v\n", err)
		}
	}
	printSuccess("TarPit.pro service stopped and removed")
	fmt.Printf("  The binary (%s) and configuration (%s) were left in place.\n", osservice.BinaryPath(), config.ConfigDir())
	return nil
}

func serviceAction(verb string, fn func() error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		if err := requireAdmin(); err != nil {
			return err
		}
		if verb != "stop" && !canStart() {
			return fmt.Errorf("TarPit.pro not initialized. Run '%s init --local' or '%s init --code <CODE>' first", selfCmd(), selfCmd())
		}
		if err := fn(); err != nil {
			return err
		}
		switch verb {
		case "start":
			printSuccess("TarPit.pro service started")
		case "stop":
			printSuccess("TarPit.pro service stopped")
		case "restart":
			printSuccess("TarPit.pro service restarted")
		}
		return nil
	}
}

func runServiceStatus(cmd *cobra.Command, args []string) error {
	st, err := osservice.Query()
	if err != nil {
		return err
	}
	fmt.Printf("%s ", bold("Service:"))
	switch {
	case !st.Installed:
		fmt.Printf("%s\n\n", yellow("not installed"))
		fmt.Printf("Run %s to install it.\n", cyan(selfCmd()+" install"))
		return nil
	case st.Running:
		fmt.Printf("%s %s\n", green("●"), green(fmt.Sprintf("running (PID %d)", st.PID)))
	default:
		fmt.Printf("%s %s\n", red("○"), red(st.State))
	}
	boot := yellow("no")
	if st.AutoStart {
		boot = green("yes")
	}
	fmt.Printf("  %s %s\n", dim("Starts at boot:"), boot)
	fmt.Printf("  %s %s\n", dim("State:         "), st.State)
	if hint := osservice.LogHint(); hint != "" {
		fmt.Printf("  %s %s\n", dim("Logs:          "), cyan(hint))
	}
	return nil
}

// canStart reports whether the agent has what `start` needs: a secret, or a
// config deactivated to run locally.
func canStart() bool {
	if config.IsInitialized() {
		return true
	}
	cfg, err := config.Load()
	return err == nil && cfg.Cloud.Disabled
}

// selfCmd is how the user should type this program in follow-up hints.
func selfCmd() string {
	if runtime.GOOS == "windows" {
		return `.\tarpit-pro.exe`
	}
	return "sudo tarpit-pro"
}

// installBinary copies the running binary to dst unless it already is dst.
func installBinary(dst string) (string, error) {
	src, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to locate this binary: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(src); err == nil {
		src = resolved
	}
	if si, err := os.Stat(src); err == nil {
		if di, err := os.Stat(dst); err == nil && os.SameFile(si, di) {
			return dst, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return "", fmt.Errorf("failed to create %s: %w", filepath.Dir(dst), err)
	}
	tmp := dst + ".new"
	if err := copyFile(src, tmp, 0755); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("failed to copy the binary to %s: %w", dst, err)
	}
	if runtime.GOOS == "windows" {
		// A running service's exe cannot be replaced, but it can be renamed.
		if _, err := os.Stat(dst); err == nil {
			os.Remove(dst + ".old")
			if err := os.Rename(dst, dst+".old"); err != nil {
				os.Remove(tmp)
				return "", fmt.Errorf("failed to move the old binary aside: %w", err)
			}
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("failed to install the binary at %s: %w", dst, err)
	}
	return dst, nil
}

func copyFile(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// moveConfigToMachineDir puts the configuration where the service reads it:
// a root `init` run before /etc/tarpit-pro existed wrote to root's home,
// which systemd's ProtectHome hides, and on Windows the LocalSystem service
// never sees an Administrator's %APPDATA%.
func moveConfigToMachineDir() error {
	src := filepath.Clean(config.ConfigDir())
	dst := filepath.Clean(config.MachineConfigDir())
	if src != dst {
		_, cfgErr := os.Stat(filepath.Join(dst, "config.yaml"))
		_, secErr := os.Stat(filepath.Join(dst, "secret"))
		_, srcErr := os.Stat(filepath.Join(src, "config.yaml"))
		switch {
		case cfgErr == nil || secErr == nil:
			printWarning("Keeping the existing configuration in %s; %s is not used by the service", dst, src)
		case srcErr == nil:
			if err := copyTree(src, dst); err != nil {
				return fmt.Errorf("failed to move the configuration from %s to %s: %w", src, dst, err)
			}
			printInfo("Moved the configuration from %s to %s", src, dst)
		}
	}
	if err := os.MkdirAll(dst, 0755); err != nil {
		return fmt.Errorf("failed to create %s: %w", dst, err)
	}
	return config.SecureDir(dst)
}

// copyTree copies the regular files under src into dst, keeping their modes.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(target, info.Mode().Perm()|0700)
		case d.Type().IsRegular():
			// A PID file names a process that belongs to the old location;
			// copied, it would point CLI commands at the wrong process.
			if filepath.Base(path) == filepath.Base(config.PidPath()) {
				return nil
			}
			return copyFile(path, target, info.Mode().Perm())
		}
		return nil
	})
}
