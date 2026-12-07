package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the content of config.yaml. The YAML keys are part of the file
// format operators edit by hand, so they must not be renamed.
type Config struct {
	Hostname string        `yaml:"hostname"` // Optional custom hostname (uses system hostname if empty)
	Ports    PortsConfig   `yaml:"ports"`
	Tarpit   TarpitConfig  `yaml:"tarpit"`
	Capture  CaptureConfig `yaml:"capture"`
	Ban      BanConfig     `yaml:"ban"`
	Logging  LoggingConfig `yaml:"logging"`
	Cloud    CloudConfig   `yaml:"cloud"`
	License  LicenseConfig `yaml:"license"`
	Service  ServiceConfig `yaml:"service,omitempty"`
	// HoneyCollector servers keep their own firewall open (flooders aside), so
	// attackers keep coming back with their full kit, but report every ban
	// decision so the rest of the fleet blocks them.
	HoneyCollector bool `yaml:"honeycollector,omitempty"`
	// Observe servers never change their own firewall (change-controlled
	// production hosts) but still report ban decisions, so the rest of the
	// fleet blocks the attacker.
	Observe bool `yaml:"observe,omitempty"`
}

// PortsConfig holds port configuration
type PortsConfig struct {
	Profile string `yaml:"profile"` // minimal, standard, full or custom
	Custom  []int  `yaml:"custom"`  // Added to the profile; with "custom", the complete list
	Exclude []int  `yaml:"exclude"` // Ports to exclude from profile
	// Modes override the default tarpit behaviour per port; ports absent here are tarpit.
	Modes map[int]PortMode `yaml:"modes,omitempty"`
}

// PortMode selects how a port answers: "tarpit" (default) or "collector".
// Persona optionally names the emulated system a collector port presents.
type PortMode struct {
	Mode    string `yaml:"mode" json:"mode"`
	Persona string `yaml:"persona,omitempty" json:"persona,omitempty"`
}

// TarpitConfig holds tarpit settings
type TarpitConfig struct {
	Enabled          bool          `yaml:"enabled"`
	Delay            time.Duration `yaml:"delay"`
	MaxResponseBytes int           `yaml:"max_response_bytes"`
}

// CaptureConfig bounds payload capture. Zero values mean the honeypot
// defaults, so configs written before these fields existed keep working.
type CaptureConfig struct {
	IdleTimeout time.Duration `yaml:"idle_timeout"` // end capture after the client is quiet this long
	MaxBytes    int           `yaml:"max_bytes"`    // per-connection cap, clamped to [16 KiB, 1 MiB]
	BudgetBytes int           `yaml:"budget_bytes"` // all connections' capture above 16 KiB each
	// Limit is the operator's own per-connection cap (start --capture). It
	// overrides MaxBytes and the platform's push and has no upper bound;
	// payloads above what the attack message carries are uploaded separately.
	Limit int64 `yaml:"limit,omitempty"`
}

// BanConfig holds ban settings
type BanConfig struct {
	Duration time.Duration `yaml:"duration"` // Default ban duration
	Backend  string        `yaml:"backend"`  // Linux only: "nftables", "iptables" or "fail2ban"; empty picks nftables when available, else iptables
}

// LoggingConfig holds logging settings
type LoggingConfig struct {
	Level string `yaml:"level"` // debug, info, warn, error
	File  string `yaml:"file"`  // Optional log file path
}

// CloudConfig holds cloud platform settings
type CloudConfig struct {
	APIURL      string `yaml:"api_url"`
	ReceiverURL string `yaml:"receiver_url,omitempty"`
	// Disabled is set by `tarpit-pro deactivate`: the agent keeps trapping
	// and banning locally but holds no credentials and never calls the platform.
	Disabled bool `yaml:"disabled,omitempty"`
}

// ServiceConfig tunes the service emulators.
type ServiceConfig struct {
	// Hostname is the one name every emulator claims; empty keeps a random one.
	Hostname string `yaml:"hostname,omitempty"`
}

// LicenseConfig holds license information
type LicenseConfig struct {
	Tier string `yaml:"tier"` // free, basic, pro
}

// Default returns the configuration a fresh installation starts from.
func Default() *Config {
	return &Config{
		Ports: PortsConfig{
			Profile: "standard",
			Custom:  []int{},
			Exclude: []int{},
		},
		Tarpit: TarpitConfig{
			Enabled:          true,
			Delay:            3 * time.Second,
			MaxResponseBytes: 1024,
		},
		Capture: CaptureConfig{
			IdleTimeout: 1500 * time.Millisecond,
			MaxBytes:    16 << 10,
			BudgetBytes: 64 << 20,
		},
		Ban: BanConfig{
			Duration: 24 * time.Hour,
		},
		Logging: LoggingConfig{
			Level: "info",
			File:  "",
		},
		Cloud: CloudConfig{
			APIURL: "https://api.tarpit.pro",
		},
		License: LicenseConfig{
			Tier: "free",
		},
	}
}

// Load reads and parses config.yaml. It reports a missing file as an error;
// LoadOrDefault is the forgiving variant.
func Load() (*Config, error) {
	path := ConfigPath()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("config file not found: %s", path)
		}
		return nil, fmt.Errorf("failed to read config: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	return &cfg, nil
}

// Save writes config.yaml with owner-only permissions. It is a plain write,
// not an atomic replace, so a reader in another process can briefly see a
// partial file.
func Save(cfg *Config) error {
	if err := EnsureConfigDir(); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	path := ConfigPath()
	// Write with restrictive permissions (0600) for security
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}

	return nil
}

// LoadOrDefault loads config.yaml, or returns Default when it is missing or
// cannot be parsed. CLI commands use it so they work before "init".
func LoadOrDefault() *Config {
	cfg, err := Load()
	if err != nil {
		return Default()
	}
	return cfg
}

// saveSecureFile writes data to path with 0600 permissions, ensuring the config directory exists.
func saveSecureFile(path, data string) error {
	if err := EnsureConfigDir(); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeFileAtomic(path, []byte(data), 0600)
}

// writeFileAtomic replaces path with data so that a crash leaves either the old or the
// new content, never a truncated file. The platform revokes the old secret once the agent
// confirms the new one is stored, so a half-written secret file would lock the agent out.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return fmt.Errorf("failed to set permissions on %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("failed to write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("failed to sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("failed to replace %s: %w", path, err)
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}

// loadSecureFile reads a file and returns a user-friendly error with missingMsg if not found.
func loadSecureFile(path, missingMsg string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("%s", missingMsg)
		}
		return "", fmt.Errorf("failed to read %s: %w", path, err)
	}
	return string(data), nil
}

// SaveSecret stores the agent's platform credential, atomically and
// owner-only.
func SaveSecret(secret string) error {
	return saveSecureFile(SecretPath(), secret)
}

// LoadSecret reads the agent's platform credential. A missing file means the
// agent was never initialised, and the error says how to fix that.
func LoadSecret() (string, error) {
	return loadSecureFile(SecretPath(), "not initialized: run 'tarpit-pro init --token <TOKEN>'")
}

// IsInitialized reports whether a credential is stored, which is what "init"
// leaves behind.
func IsInitialized() bool {
	_, err := LoadSecret()
	return err == nil
}
