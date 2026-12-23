package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"gopkg.in/yaml.v3"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage configuration",
	Long:  "View and modify TarPit.pro configuration",
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show current configuration",
	RunE:  runConfigShow,
}

var configSetCmd = &cobra.Command{
	Use:   "set <key> <value>",
	Short: "Set a configuration value",
	Long: `Set a configuration value.

Available keys:
  tarpit.enabled           true/false - Enable/disable tarpit behavior
  tarpit.delay             duration (e.g., 3s, 5s, 10s) - Response delay
  tarpit.max_response_bytes int - Max bytes to send
  capture.idle_timeout     duration (e.g., 1.5s) - End payload capture after this much client silence
  capture.max_bytes        int - Per-connection payload cap (16384 to 1048576)
  capture.budget_bytes     int - Memory for payload capture across all connections
  capture.limit            size (e.g., 13K, 15M, 180G, default) - Your own per-attack cap; above 1M the full payload is uploaded separately
  honeycollector           true/false - Collect payloads, fleet still bans
  observe                  true/false - Never change this server's firewall; bans still reported to the fleet
  ban.duration             duration (e.g., 24h, 48h, 7d) - Ban duration
  logging.level            debug/info/warn/error
  logging.file             path to log file`,
	Example: `  tarpit-pro config set tarpit.delay 5s
  tarpit-pro config set ban.duration 48h
  tarpit-pro config set logging.level debug`,
	Args: func(cmd *cobra.Command, args []string) error {
		if len(args) < 2 {
			cmd.Help()
			return fmt.Errorf("requires <key> and <value> arguments")
		}
		return nil
	},
	RunE: runConfigSet,
}

var configResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Reset configuration to defaults",
	RunE:  runConfigReset,
}

var configPathCmd = &cobra.Command{
	Use:   "path",
	Short: "Show configuration file path",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println(config.ConfigPath())
	},
}

func init() {
	configCmd.AddCommand(configShowCmd)
	configCmd.AddCommand(configSetCmd)
	configCmd.AddCommand(configResetCmd)
	configCmd.AddCommand(configPathCmd)
	rootCmd.AddCommand(configCmd)
}

func runConfigShow(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	fmt.Println("Current configuration:")
	fmt.Println()
	fmt.Print(string(data))

	return nil
}

func runConfigSet(cmd *cobra.Command, args []string) error {
	key := args[0]
	value := args[1]

	cfg := config.LoadOrDefault()

	switch strings.ToLower(key) {
	case "tarpit.enabled":
		if value == "true" {
			cfg.Tarpit.Enabled = true
		} else if value == "false" {
			cfg.Tarpit.Enabled = false
		} else {
			return fmt.Errorf("invalid value for tarpit.enabled: %s (use true/false)", value)
		}

	case "tarpit.delay":
		d, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration: %s", value)
		}
		cfg.Tarpit.Delay = d

	case "tarpit.max_response_bytes":
		var n int
		if _, err := fmt.Sscanf(value, "%d", &n); err != nil {
			return fmt.Errorf("invalid number: %s", value)
		}
		cfg.Tarpit.MaxResponseBytes = n

	case "capture.idle_timeout":
		d, err := time.ParseDuration(value)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid duration: %s", value)
		}
		cfg.Capture.IdleTimeout = d

	case "capture.max_bytes", "capture.budget_bytes":
		var n int
		if _, err := fmt.Sscanf(value, "%d", &n); err != nil || n <= 0 {
			return fmt.Errorf("invalid number: %s", value)
		}
		if strings.ToLower(key) == "capture.max_bytes" {
			cfg.Capture.MaxBytes = honeypot.ClampCaptureMaxBytes(n)
		} else {
			cfg.Capture.BudgetBytes = n
		}

	case "honeycollector", "observe":
		on, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid value: %s (use true or false)", value)
		}
		if strings.ToLower(key) == "observe" {
			cfg.Observe = on
		} else {
			cfg.HoneyCollector = on
		}

	case "capture.limit":
		n, err := config.ParseSize(value)
		if err != nil {
			return err
		}
		cfg.Capture.Limit = n

	case "ban.duration":
		d, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("invalid duration: %s", value)
		}
		if d <= 0 {
			return fmt.Errorf("ban.duration must be longer than zero, e.g. 24h")
		}
		cfg.Ban.Duration = d

	case "logging.level":
		level := strings.ToLower(value)
		if level != "debug" && level != "info" && level != "warn" && level != "error" {
			return fmt.Errorf("invalid log level: %s (use debug/info/warn/error)", value)
		}
		cfg.Logging.Level = level

	case "logging.file":
		cfg.Logging.File = value

	case "service.hostname":
		cfg.Service.Hostname = strings.ToLower(strings.TrimSpace(value))

	default:
		return fmt.Errorf("unknown config key: %s", key)
	}

	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Printf("Set %s = %s\n", key, value)
	return nil
}

// runConfigReset restores the default settings but keeps what identifies
// this server's setup: whether it is standalone or linked, its tier and the
// platform addresses. Resetting those would turn a standalone server into an
// uninitialised one that refuses to start, and a linked one into the wrong
// tier; `deactivate` and `activate` are the commands that change them.
func runConfigReset(cmd *cobra.Command, args []string) error {
	cfg := config.Default()
	if old, err := config.Load(); err == nil {
		cfg.Cloud = old.Cloud
		cfg.License = old.License
	}

	if err := config.Save(cfg); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}

	fmt.Println("Configuration reset to defaults (standalone or linked setup kept)")
	return nil
}
