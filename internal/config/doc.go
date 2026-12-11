// Package config defines three things: the agent's configuration file, the
// place where it and the agent's other state files live on each operating
// system and the default values the agent starts from.
//
// # File locations
//
// Everything the agent keeps between runs lives under one configuration
// directory, returned by ConfigDir:
//
//   - Linux and other Unix systems: /etc/tarpit-pro if it exists (a service
//     installed by root), otherwise $XDG_CONFIG_HOME/tarpit-pro, otherwise
//     ~/.config/tarpit-pro.
//   - macOS: /etc/tarpit-pro if it exists, otherwise
//     ~/Library/Application Support/tarpit-pro.
//   - Windows: %ProgramData%\tarpit-pro. An installation that predates this
//     location and still has its config.yaml in %APPDATA%\tarpit-pro keeps
//     using that directory until "tarpit-pro install" moves it.
//
// The system-wide directory is checked first so that the CLI, run by an
// administrator, and the service, run as root or LocalSystem, find the same
// files. A per-user location would give each a different view: on Windows the
// service account has its own %APPDATA%, which is why the machine-wide
// directory became the default there.
//
// Inside the directory:
//
//   - config.yaml, the configuration described below;
//   - secret, the agent's credential for the platform, obtained at
//     "tarpit-pro init";
//   - state.json, command-nonces.json and tarpit-pro.pid, runtime state;
//   - whitelist.json, this server's local whitelist;
//   - data/, the agent's data directory (attack database, ban cache and
//     protected address cache).
//
// Logs go to /var/log/tarpit-pro when running as root on Unix, to an XDG data
// directory otherwise, to ~/Library/Logs/tarpit-pro on macOS and to
// %LOCALAPPDATA%\tarpit-pro\Logs on Windows.
//
// # Protection of the directory
//
// The directory is created with mode 0700 and secret files with 0600, so
// only the owner can read the credential. NTFS ignores Unix modes, so on
// Windows SecureDir replaces the inherited ACL of a newly created directory
// with one that grants access to SYSTEM and Administrators only; without it,
// every local user could read the secret from %ProgramData%.
//
// The secret is written by atomic replace with an fsync of the file and its
// directory. The platform revokes the previous secret once the agent reports
// that the new one is stored, so a crash that left a truncated file would
// lock the agent out permanently.
//
// # Defaults
//
// Default returns the configuration a fresh installation runs with: the
// standard port profile, tarpitting on with a three second delay and a
// 1 KiB response cap, payload capture of up to 16 KiB per connection within a
// 64 MiB budget across connections, a 24 hour ban and the free tier, talking
// to https://api.tarpit.pro. A loaded file is decoded onto an empty Config,
// not onto the defaults, so a field missing from the file is zero. Sections
// added in later versions, such as capture, treat zero as "use the built-in
// default" so that a config.yaml written by an older version keeps working.
//
// # Port profiles
//
// The set of honeypot ports is chosen by profile:
//
//   - minimal: ten of the most attacked ports (SSH, Telnet, HTTP and HTTPS,
//     MySQL, RDP, PostgreSQL, Redis, an alternate HTTP port and MongoDB), for
//     small hosts;
//   - standard: thirty ports adding mail, file sharing, further databases,
//     VNC and common search and cache services; the default;
//   - full: around ninety ports covering directory services, message
//     brokers, container and cluster APIs, legacy remote shells and more, for
//     the widest coverage;
//   - custom: exactly the ports listed in ports.custom.
//
// For the first three, ports.custom adds ports and ports.exclude removes
// them, so an operator can start from a profile and adjust it. A port the
// host's own services already use cannot be bound by the honeypot; the
// listener prints a warning and carries on with the remaining ports.
//
// # Modes
//
// Two server-wide switches change what the agent does with a ban decision.
// observe never changes the local firewall, for hosts under strict change
// control, but still reports each decision so the rest of the fleet blocks
// the attacker. honeycollector keeps the local firewall open as well, so
// attackers return with their full toolkit and the collector can record it.
// Per-port modes in ports.modes select between the default tarpit behaviour
// and collector behaviour for individual ports.
//
// # Web tripwire
//
// The web section (WebConfig) holds the web tripwire's settings: whether it
// is on and whether the operator switched it off for good, the access logs
// to follow (empty: auto-detect), the readiness thresholds, exceptions, deny
// rules, trusted proxies, trap paths and the maze with its two ports. Zero
// values mean the defaults applied by WithDefaults, so a config.yaml written
// before the tripwire existed loads with it off. Validate holds the limits
// the platform also enforces. Every change from the CLI or the dashboard
// calls Touch, which raises ConfigRev. A dashboard change based on an older
// revision applies only what it explicitly changes and never switches back
// on a tripwire the operator switched off since, so it cannot undo a local
// change it never saw.
// The family levels are not here: they live in the tripwire's own state file
// (package webguard). HasWebGuard names the tiers that include it: Pro and
// standalone.
package config
