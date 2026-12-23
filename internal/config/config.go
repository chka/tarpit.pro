package config

import (
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	// Web watches the real web server's access logs for requests no
	// legitimate visitor makes (tarpit-pro web enable).
	Web WebConfig `yaml:"web,omitempty"`
}

// WebConfig holds the web tripwire settings. Zero values mean the defaults
// (see WithDefaults), so configs written before the tripwire existed load as
// disabled with sane numbers.
type WebConfig struct {
	Enabled bool `yaml:"enabled"`
	// DisabledByOperator remembers an explicit `web disable` (or the
	// dashboard switch), so automatic enabling on Pro never overrides it.
	DisabledByOperator bool `yaml:"disabled_by_operator,omitempty"`
	// ConfigRev counts changes from the CLI and the platform, so a platform
	// push based on an older revision cannot undo a local change it never
	// saw. DisabledRev is the revision of the operator's last disable.
	ConfigRev       int64     `yaml:"config_rev,omitempty"`
	ConfigChangedAt time.Time `yaml:"config_changed_at,omitempty"`
	DisabledRev     int64     `yaml:"disabled_rev,omitempty"`
	// ReadyDays and ReadyRequests define a ready family: that long and that
	// many requests without a false positive or anything new about the site.
	ReadyDays     int   `yaml:"ready_days,omitempty"`
	ReadyRequests int64 `yaml:"ready_requests,omitempty"`
	// BanCommercialScanners bans commercial vulnerability scanners (Qualys,
	// Nessus, ...) instead of only recording them.
	BanCommercialScanners bool `yaml:"ban_commercial_scanners,omitempty"`
	// Logs are the access logs to follow; empty means auto-detect the usual
	// nginx and apache locations.
	Logs []string `yaml:"logs,omitempty"`
	// Port is the TargetPort web detections are reported under.
	Port int `yaml:"port,omitempty"`
	// LearnDays is when status starts reminding the operator to review
	// arming; learning only ends with tarpit-pro web arm.
	LearnDays      int           `yaml:"learn_days,omitempty"`
	BurstThreshold int           `yaml:"burst_threshold,omitempty"`
	BurstWindow    time.Duration `yaml:"burst_window,omitempty"`
	// Exceptions are requests the operator taught are normal for this site
	// (usually from a detection seen while learning).
	Exceptions []WebException `yaml:"exceptions,omitempty"`
	// DenyRules are the operator's "ban this" verdicts: requests they match
	// ban at once and fleet-wide, whatever state the families are in.
	DenyRules []WebDenyRule `yaml:"deny_rules,omitempty"`
	// TrustedProxies are addresses or CIDRs whose log lines hide the real
	// client, so they are never banned.
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`
	// TrapPaths are the honeylinks and robots.txt traps; any request to one
	// is an attack.
	TrapPaths []string   `yaml:"trap_paths,omitempty"`
	Maze      MazeConfig `yaml:"maze,omitempty"`
}

// WebException stops matching requests from counting as detections or
// burst misses. An exception without a family never covers secret files
// (.env, .git, .aws): those need family secret_files named explicitly.
type WebException struct {
	ID          string    `yaml:"id" json:"id"`
	Path        string    `yaml:"path" json:"path"`
	Match       string    `yaml:"match" json:"match"` // exact or prefix
	Family      string    `yaml:"family,omitempty" json:"family"`
	Status      int       `yaml:"status,omitempty" json:"status"` // 0: any
	Note        string    `yaml:"note,omitempty" json:"note"`
	CreatedAt   time.Time `yaml:"created_at" json:"created_at"`
	CreatedFrom string    `yaml:"created_from,omitempty" json:"created_from"`
}

// WebDenyRule marks requests as attacks: the mirror of WebException,
// without a family (deny rules are their own family, custom).
type WebDenyRule struct {
	ID          string    `yaml:"id" json:"id"`
	Path        string    `yaml:"path" json:"path"`
	Match       string    `yaml:"match" json:"match"`             // exact or prefix
	Status      int       `yaml:"status,omitempty" json:"status"` // 0: any
	Note        string    `yaml:"note,omitempty" json:"note"`
	CreatedAt   time.Time `yaml:"created_at" json:"created_at"`
	CreatedFrom string    `yaml:"created_from,omitempty" json:"created_from"`
}

// MaxWebDenyRules caps deny rules per server, as for exceptions.
const MaxWebDenyRules = 500

// Validate checks a deny rule. "/" is refused exact or as a prefix: it
// would ban every visitor.
func (d WebDenyRule) Validate() error {
	if !strings.HasPrefix(d.Path, "/") || len(d.Path) > MaxWebExceptionPath {
		return fmt.Errorf("deny path must start with / and be at most %d characters", MaxWebExceptionPath)
	}
	if strings.Trim(d.Path, "/") == "" {
		return fmt.Errorf("a deny rule on / would ban every visitor")
	}
	if d.Match != WebExceptionExact && d.Match != WebExceptionPrefix {
		return fmt.Errorf("deny match must be exact or prefix, got %q", d.Match)
	}
	if d.Status != 0 && (d.Status < 100 || d.Status > 599) {
		return fmt.Errorf("deny status must be 0 or 100-599, got %d", d.Status)
	}
	if len(d.Note) > MaxWebExceptionNote {
		return fmt.Errorf("deny note is longer than %d characters", MaxWebExceptionNote)
	}
	return nil
}

// Same reports whether a deny rule and an exception describe the same
// requests, which the operator cannot mean both ways.
func (d WebDenyRule) Same(x WebException) bool {
	return d.Path == x.Path && d.Match == x.Match && d.Status == x.Status
}

// NewWebDenyID returns an id in the platform's dny_<10 random> form.
func NewWebDenyID() string { return "dny_" + NewWebExceptionID()[4:] }

// Exception limits, shared with the platform's validation.
const (
	MaxWebExceptions     = 500
	MaxWebExceptionPath  = 512
	MaxWebExceptionNote  = 200
	WebExceptionExact    = "exact"
	WebExceptionPrefix   = "prefix"
	MaxWebBurstThreshold = 256
)

// WebFamilies are the web tripwire's detection families (webguard.Families
// is the authority; a webguard test keeps the two equal).
var WebFamilies = []string{
	"secret_files", "traversal", "exploits", "webshells", "admin_panels",
	"scanner_tools", "burst", "traps", "maze",
}

// Validate rejects an exception the tripwire cannot apply.
func (x WebException) Validate() error {
	if !strings.HasPrefix(x.Path, "/") || len(x.Path) > MaxWebExceptionPath {
		return fmt.Errorf("exception path must start with / and be at most %d characters", MaxWebExceptionPath)
	}
	if x.Match != WebExceptionExact && x.Match != WebExceptionPrefix {
		return fmt.Errorf("exception match must be exact or prefix, got %q", x.Match)
	}
	if x.Family != "" && !slices.Contains(WebFamilies, x.Family) {
		return fmt.Errorf("exception family %q unknown", x.Family)
	}
	if x.Status != 0 && (x.Status < 100 || x.Status > 599) {
		return fmt.Errorf("exception status must be 0 or 100-599, got %d", x.Status)
	}
	if len(x.Note) > MaxWebExceptionNote {
		return fmt.Errorf("exception note is longer than %d characters", MaxWebExceptionNote)
	}
	return nil
}

func validIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// NewWebExceptionID returns an id in the platform's exc_<10 random> form.
func NewWebExceptionID() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing means the OS is broken
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "exc_" + string(b)
}

// MazeConfig sends banned addresses that come back on 80/443 into a slow,
// endless maze of bait pages instead of dropping them.
type MazeConfig struct {
	Enabled   bool `yaml:"enabled"`
	HTTPPort  int  `yaml:"http_port,omitempty"`
	HTTPSPort int  `yaml:"https_port,omitempty"`
}

// Web tripwire defaults and limits.
const (
	DefaultWebPort          = 443
	DefaultWebLearnDays     = 7
	DefaultBurstThreshold   = 20
	DefaultBurstWindow      = 60 * time.Second
	DefaultMazeHTTPPort     = 48080
	DefaultMazeHTTPSPort    = 48443
	DefaultWebReadyDays     = 7
	DefaultWebReadyRequests = 100
)

// Touch records a change to the web settings.
func (w *WebConfig) Touch() {
	w.ConfigRev++
	w.ConfigChangedAt = time.Now().UTC().Truncate(time.Second)
}

// WithDefaults fills every unset field with its default.
func (w WebConfig) WithDefaults() WebConfig {
	if w.Port == 0 {
		w.Port = DefaultWebPort
	}
	if w.LearnDays == 0 {
		w.LearnDays = DefaultWebLearnDays
	}
	if w.BurstThreshold == 0 {
		w.BurstThreshold = DefaultBurstThreshold
	}
	if w.BurstWindow == 0 {
		w.BurstWindow = DefaultBurstWindow
	}
	if w.Maze.HTTPPort == 0 {
		w.Maze.HTTPPort = DefaultMazeHTTPPort
	}
	if w.Maze.HTTPSPort == 0 {
		w.Maze.HTTPSPort = DefaultMazeHTTPSPort
	}
	if w.ReadyDays == 0 {
		w.ReadyDays = DefaultWebReadyDays
	}
	if w.ReadyRequests == 0 {
		w.ReadyRequests = DefaultWebReadyRequests
	}
	return w
}

// Validate rejects settings the tripwire cannot run with. Zero values are
// valid: they mean the default.
func (w WebConfig) Validate() error {
	w = w.WithDefaults()
	if w.LearnDays < 1 {
		return fmt.Errorf("web.learn_days must be positive, got %d", w.LearnDays)
	}
	if w.Port < 1 || w.Port > 65535 {
		return fmt.Errorf("web.port must be 1-65535, got %d", w.Port)
	}
	if w.BurstThreshold < 1 || w.BurstThreshold > MaxWebBurstThreshold {
		return fmt.Errorf("web.burst_threshold must be 1-%d, got %d", MaxWebBurstThreshold, w.BurstThreshold)
	}
	if w.BurstWindow < time.Second {
		return fmt.Errorf("web.burst_window must be at least 1s, got %s", w.BurstWindow)
	}
	for _, p := range []int{w.Maze.HTTPPort, w.Maze.HTTPSPort} {
		if p < 1 || p > 65535 {
			return fmt.Errorf("web.maze ports must be 1-65535, got %d", p)
		}
	}
	if w.Maze.HTTPPort == w.Maze.HTTPSPort {
		return fmt.Errorf("web.maze.http_port and https_port must differ")
	}
	if w.ReadyDays < 1 || w.ReadyRequests < 1 {
		return fmt.Errorf("web.ready_days and web.ready_requests must be positive")
	}
	for _, p := range w.TrustedProxies {
		if !validIPOrCIDR(p) {
			return fmt.Errorf("web.trusted_proxies: %q is not an IP or CIDR", p)
		}
	}
	if len(w.Exceptions) > MaxWebExceptions {
		return fmt.Errorf("web.exceptions: at most %d, got %d", MaxWebExceptions, len(w.Exceptions))
	}
	for _, x := range w.Exceptions {
		if err := x.Validate(); err != nil {
			return fmt.Errorf("web.exceptions %s: %w", x.ID, err)
		}
	}
	if len(w.DenyRules) > MaxWebDenyRules {
		return fmt.Errorf("web.deny_rules: at most %d, got %d", MaxWebDenyRules, len(w.DenyRules))
	}
	for _, d := range w.DenyRules {
		if err := d.Validate(); err != nil {
			return fmt.Errorf("web.deny_rules %s: %w", d.ID, err)
		}
		for _, x := range w.Exceptions {
			if d.Same(x) {
				return fmt.Errorf("web.deny_rules %s is the same as exception %s", d.ID, x.ID)
			}
		}
	}
	return nil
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

// DefaultBanDuration is how long a ban lasts when no duration is configured.
const DefaultBanDuration = 24 * time.Hour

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
			Duration: DefaultBanDuration,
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
		Web: WebConfig{}.WithDefaults(),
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

	return parse(data)
}

func parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}
	// The installer's config has no ban section; a zero duration would be a
	// firewall entry that never expires and a cache entry that already has.
	if cfg.Ban.Duration <= 0 {
		cfg.Ban.Duration = DefaultBanDuration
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
