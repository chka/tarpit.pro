package cli

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/agent"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/osservice"
	"github.com/tarpit-pro/tarpit-agent/internal/signing"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

// Version is the agent version reported to the platform, shown by
// "tarpit-pro version" and compared by the upgrade check. It lives in the
// source rather than being injected at link time so that every build of a
// given commit, signed or not, reports the same version. It is raised with
// every change to the agent.
var Version = "1.109"

var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the honeypot",
	Long: `Start the TarPit.pro honeypot listeners.

The honeypot will listen on configured ports and capture attack data.
Attackers are automatically banned via fail2ban integration.

By default on Linux, the agent attempts to daemonize itself. Use --foreground
to keep it running in the current terminal (useful for debugging or when
running under a service manager).

On macOS and Windows, use --foreground since those platforms use launchd
or Windows Service for background operation.

Examples:
  tarpit-pro start              # Start (daemonizes on Linux)
  tarpit-pro start -f           # Start in foreground (all platforms)
  tarpit-pro start --foreground # Same as -f
  tarpit-pro start --capture 15M     # Keep up to 15 MiB of each attacker payload
  tarpit-pro start --capture default # Back to the default (16K)
  tarpit-pro start --honeycollector  # Collect payloads, fleet still bans
  tarpit-pro start --observe         # Never change this server's firewall; the fleet still bans

--capture is remembered, so the system service keeps using it. Beyond 1M the
full payload is uploaded to TarPit.pro separately and the local copy is
deleted once it has arrived.`,
	RunE: runStart,
}

var (
	startDaemon     bool
	startForeground bool
	startNoRoot     bool
	startCapture    string
	startCollector  bool
	startObserve    bool
)

func init() {
	startCmd.Flags().BoolVarP(&startDaemon, "daemon", "d", false, "Run as daemon in background (Linux only, deprecated)")
	startCmd.Flags().BoolVarP(&startForeground, "foreground", "f", false, "Run in foreground (don't daemonize)")
	// Add --fg as an alias for --foreground
	startCmd.Flags().BoolVar(&startForeground, "fg", false, "Alias for --foreground")
	startCmd.Flags().BoolVar(&startNoRoot, "no-root", false, "Allow running without root (only high ports >1024 will work)")
	startCmd.Flags().BoolVar(&startObserve, "observe", false, "Never change this server's firewall; still report bans to the fleet (remembered; --observe=false to turn off)")
	startCmd.Flags().BoolVar(&startCollector, "honeycollector", false, "Collect payloads, block only flooders locally, fleet still bans (remembered; --honeycollector=false to turn off)")
	startCmd.Flags().StringVar(&startCapture, "capture", "", "Max payload kept per attack, e.g. 13K, 15M, 180G, or \"default\" (remembered)")
	// Hide deprecated daemon flag and fg alias (keep -f and --foreground visible)
	startCmd.Flags().MarkHidden("daemon")
	startCmd.Flags().MarkHidden("fg")
	rootCmd.AddCommand(startCmd)
}

func runStart(cmd *cobra.Command, args []string) error {
	// Started by the Windows Service Control Manager: hand the process to it.
	// The SCM's stop request cancels the context like SIGTERM does elsewhere.
	if osservice.IsWindowsService() {
		return osservice.RunService(func(ctx context.Context) error {
			return startAgent(ctx, cmd, true)
		})
	}
	return startAgent(context.Background(), cmd, false)
}

func startAgent(parent context.Context, cmd *cobra.Command, underSCM bool) error {
	// An unsigned binary is a source or development build and is allowed to
	// run with a warning. A binary that carries a signature which does not
	// verify has been modified after signing, and is refused.
	if err := signing.VerifySelf(); err != nil {
		if err == signing.ErrNotSigned || err == signing.ErrNoCAKey {
			// Development build or unsigned: warn but continue
			printWarning("Binary signature not verified: %v", err)
		} else {
			// Tampered or invalid signature: refuse to start
			fmt.Println()
			printError("SECURITY ALERT: Binary has been tampered with!")
			fmt.Println()
			fmt.Println("  The agent binary has been modified since it was signed by TarPit.pro.")
			fmt.Println("  This could indicate a compromised system or a man-in-the-middle attack.")
			fmt.Println()
			fmt.Println("  To recover:")
			fmt.Printf("    1. Remove this server from your dashboard at %s\n", cyan("https://tarpit.pro"))
			fmt.Printf("    2. Re-download and install: %s\n", cyan("curl -fsSL https://get.tarpit.pro | bash"))
			fmt.Println()
			return fmt.Errorf("binary signature verification failed")
		}
	}

	// Load config
	cfg, err := config.Load()
	if err != nil {
		if ierr := checkInitialized(); ierr != nil {
			return ierr
		}
		return fmt.Errorf("failed to load config: %w", err)
	}
	// A deactivated agent has no secret and runs locally only, so only a
	// cloud-connected configuration needs one.
	if !cfg.Cloud.Disabled {
		if err := checkInitialized(); err != nil {
			return err
		}
	}

	if cmd.Flags().Changed("observe") {
		cfg.Observe = startObserve
		if err := config.Save(cfg); err != nil {
			return fmt.Errorf("failed to save observe setting: %w", err)
		}
	}
	// Only a standalone server needs a management whitelist before it may
	// start. A linked one can always be unbanned from the dashboard, which
	// reaches it through TarPit.pro servers the agent never bans.
	if cfg.Cloud.Disabled {
		if err := requireAdminWhitelist(cfg.Observe); err != nil {
			return err
		}
	}
	if cmd.Flags().Changed("honeycollector") {
		cfg.HoneyCollector = startCollector
		if err := config.Save(cfg); err != nil {
			return fmt.Errorf("failed to save honeycollector setting: %w", err)
		}
	}
	if cmd.Flags().Changed("capture") {
		n, err := config.ParseSize(startCapture)
		if err != nil {
			return err
		}
		// Saved so the service, which starts without flags, keeps the choice.
		cfg.Capture.Limit = n
		if err := config.Save(cfg); err != nil {
			return fmt.Errorf("failed to save capture limit: %w", err)
		}
	}

	// The SCM discards a service's stdout and stderr, so without a configured
	// log file the Windows service logs next to its config.
	logPath := cfg.Logging.File
	if logPath == "" && underSCM {
		logPath = serviceLogPath()
	}

	// Set up log file if configured (essential for Windows services where stderr is lost)
	if logPath != "" {
		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return fmt.Errorf("failed to open log file %s: %w", logPath, err)
		}
		defer logFile.Close()
		log.SetOutput(logFile)
		// Also redirect os.Stderr so ALL Go log output goes to the file
		// (essential on Windows where service stderr is not captured)
		os.Stderr = logFile
	}

	// Load the secret (extracted during init, no decryption needed)
	secret := ""
	if !cfg.Cloud.Disabled {
		if secret, err = config.LoadSecret(); err != nil {
			return fmt.Errorf("failed to load secret: %w", err)
		}
	}

	// Create token from persisted secret + config
	tok := token.NewFromSecret(secret, cfg.License.Tier, cfg.Cloud.APIURL, cfg.Cloud.ReceiverURL)

	// Show banner with version
	printBanner(Version)

	// Binding ports below 1024 and editing the firewall need root. On
	// Windows os.Geteuid returns -1, and the service already runs as
	// LocalSystem, so the check applies to Unix only.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if !startNoRoot {
			printError("TarPit.pro must be run as root")
			fmt.Println()
			fmt.Printf("  Use: %s\n", cyan("sudo tarpit-pro start"))
			fmt.Printf("  Or:  %s for testing (high ports only)\n", cyan("tarpit-pro start --no-root"))
			fmt.Println()
			return fmt.Errorf("root privileges required")
		}
		printWarning("Running without root privileges. Only ports above 1024 will work. Firewall banning is disabled.")
	}

	// Check for iptables/nftables on Linux (required for banning)
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		if err := checkFirewall(); err != nil {
			return err
		}
	}

	// Create context for graceful shutdown
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	// The PID file is how CLI commands find this process to signal it (see
	// the package documentation). It is world-readable so that status works
	// for unprivileged users.
	pidFile := config.PidPath()
	if err := os.WriteFile(pidFile, []byte(fmt.Sprintf("%d", os.Getpid())), 0644); err != nil {
		printWarning("Failed to write PID file: %v", err)
	}
	defer os.Remove(pidFile)

	// SIGINT and SIGTERM cancel the context instead of killing the process,
	// so the agent closes its listeners and saves its ban cache on the way
	// out.
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Println()
		printInfo("Shutting down gracefully...")
		cancel()
	}()

	// Get ports based on profile
	var ports []int
	if cfg.Ports.Profile == "custom" {
		// Custom profile uses the custom ports directly
		ports = cfg.Ports.Custom
	} else {
		// Standard profiles: get profile ports, add custom, remove excluded
		ports = config.GetPortsForProfile(cfg.Ports.Profile)
		for _, p := range cfg.Ports.Custom {
			ports = append(ports, p)
		}
		ports = filterPorts(ports, cfg.Ports.Exclude)
	}

	if len(ports) == 0 {
		printError("No ports configured")
		fmt.Printf("  Run %s to see options\n", cyan("tarpit-pro ports list"))
		return fmt.Errorf("no ports configured")
	}

	printSuccess("Starting TarPit.pro (%s tier)", bold(tok.Tier))
	fmt.Printf("  %s %d ports\n", dim("Monitoring:"), len(ports))
	fmt.Printf("  %s  %v\n", dim("Tarpit:"), func() string {
		if cfg.Tarpit.Enabled {
			return green("enabled") + dim(" (delay: "+cfg.Tarpit.Delay.String()+")")
		}
		return yellow("disabled")
	}())
	if cfg.HoneyCollector {
		fmt.Printf("  %s %s\n", dim("Mode:   "), cyan("honey collector (firewall open, fleet still bans)"))
	} else if cfg.Observe {
		fmt.Printf("  %s %s\n", dim("Mode:   "), cyan("observe (firewall untouched, fleet still bans)"))
	}
	if cfg.Capture.Limit > 0 {
		fmt.Printf("  %s %s per attack\n", dim("Capture:"), config.FormatSize(cfg.Capture.Limit))
	}
	if cfg.Cloud.Disabled {
		fmt.Printf("  %s  %s\n", dim("Cloud:"), yellow("off (tarpit-pro deactivate); run 'tarpit-pro activate <code>' to reconnect"))
	}
	if startForeground {
		fmt.Printf("  %s  %s\n", dim("Mode:"), cyan("foreground"))
	}
	fmt.Println()

	// All tiers use the full agent with cloud sync
	return runWithAgent(ctx, cfg, tok)
}

// runWithAgent starts the full agent with cloud sync for paid tiers
func runWithAgent(ctx context.Context, cfg *config.Config, tok *token.Token) error {
	// Determine data directory
	dataDir := filepath.Join(config.ConfigDir(), "data")

	// Create agent
	agentCfg := agent.Config{
		Version:   Version,
		Token:     tok,
		AppConfig: cfg,
		DataDir:   dataDir,
		Offline:   cfg.Cloud.Disabled,
	}
	if osservice.IsWindowsService() {
		// An error exit is what the SCM's recovery actions restart from, so
		// after a self-upgrade this brings the service back on the new binary.
		agentCfg.RestartSelf = func() {
			log.Printf("Exiting so the Windows service manager restarts the upgraded agent")
			os.Exit(1)
		}
	}

	ag, err := agent.New(agentCfg)
	if err != nil {
		return fmt.Errorf("failed to create agent: %w", err)
	}

	// `whitelist`, `bans unban` and `web` send SIGHUP so the running agent applies them.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				ag.ReloadWhitelist()
				ag.ApplyUnbanRequests()
				ag.ReloadWeb()
			}
		}
	}()

	// Start agent (blocks until context is cancelled)
	if err := ag.Start(ctx); err != nil {
		return fmt.Errorf("agent error: %w", err)
	}

	// Cleanup
	if err := ag.Stop(); err != nil {
		fmt.Printf("Warning: error during shutdown: %v\n", err)
	}

	return nil
}

// checkFirewall verifies that iptables or nftables is available
func checkFirewall() error {
	// Check for iptables first (most common)
	if _, err := exec.LookPath("iptables"); err == nil {
		return nil
	}

	// Check for nftables as alternative
	if _, err := exec.LookPath("nft"); err == nil {
		return nil
	}

	return fmt.Errorf("iptables not found. TarPit.pro requires iptables (or nftables) to ban attackers.\n\nInstall with:\n  apt-get install iptables    # Debian/Ubuntu\n  yum install iptables         # RHEL/CentOS\n  apk add iptables             # Alpine")
}

// filterPorts removes excluded ports from the list
func filterPorts(ports []int, exclude []int) []int {
	excludeMap := make(map[int]bool)
	for _, p := range exclude {
		excludeMap[p] = true
	}

	filtered := make([]int, 0, len(ports))
	for _, p := range ports {
		if !excludeMap[p] {
			filtered = append(filtered, p)
		}
	}
	return filtered
}

// serviceLogMax is the size at which the Windows service's default log is
// rotated, once, at start. Windows has no logrotate, and without this cap
// the file would grow for the life of the install.
const serviceLogMax = 50 << 20

// serviceLogPath is the Windows service's log when the config names none.
func serviceLogPath() string {
	dir := filepath.Join(config.ConfigDir(), "logs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return ""
	}
	path := filepath.Join(dir, "tarpit-pro.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > serviceLogMax {
		os.Rename(path, path+".1")
	}
	return path
}
