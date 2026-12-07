package config

import (
	"os"
	"path/filepath"
	"runtime"
)

const appName = "tarpit-pro"

// systemConfigDir is the system-wide config location on Unix. Its mere
// existence selects it, so a root-installed service and an administrator's
// CLI agree on one set of files.
const systemConfigDir = "/etc/tarpit-pro"

// ConfigDir returns the configuration directory for this OS:
//
//	Linux/Unix: /etc/tarpit-pro if it exists, else $XDG_CONFIG_HOME/tarpit-pro, else ~/.config/tarpit-pro
//	macOS:      /etc/tarpit-pro if it exists, else ~/Library/Application Support/tarpit-pro
//	Windows:    %ProgramData%\tarpit-pro (an older %APPDATA%\tarpit-pro is still read)
//
// It is evaluated on every call rather than cached, so a directory created by
// "install" during the process's life is picked up.
func ConfigDir() string {
	switch runtime.GOOS {
	case "darwin":
		// Check system-wide config first (for service installs)
		if _, err := os.Stat(systemConfigDir); err == nil {
			return systemConfigDir
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "Library", "Application Support", appName)
	case "windows":
		return windowsConfigDir()
	default: // linux and others
		// Check system-wide config first (for service installs)
		if _, err := os.Stat(systemConfigDir); err == nil {
			return systemConfigDir
		}
		// Check XDG_CONFIG_HOME
		if xdgConfig := os.Getenv("XDG_CONFIG_HOME"); xdgConfig != "" {
			return filepath.Join(xdgConfig, appName)
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".config", appName)
	}
}

// ConfigPath returns the full path to the config file
func ConfigPath() string {
	return filepath.Join(ConfigDir(), "config.yaml")
}

// SecretPath returns the path of the agent's platform credential.
func SecretPath() string {
	return filepath.Join(ConfigDir(), "secret")
}

// StatePath returns the path of the agent's runtime state file.
func StatePath() string {
	return filepath.Join(ConfigDir(), "state.json")
}

// CommandNoncePath is where the agent remembers recently executed command
// nonces, so a replayed signed command is refused even across a restart.
func CommandNoncePath() string {
	return filepath.Join(ConfigDir(), "command-nonces.json")
}

// PidPath returns the path of the PID file the CLI uses to signal the
// running agent.
func PidPath() string {
	return filepath.Join(ConfigDir(), "tarpit-pro.pid")
}

// LogDir returns the log directory. On Unix, root logs to /var/log like
// other system services; an unprivileged user, who cannot write there, logs
// under the XDG data directory.
func LogDir() string {
	switch runtime.GOOS {
	case "darwin":
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "Library", "Logs", appName)
	case "windows":
		return filepath.Join(os.Getenv("LOCALAPPDATA"), appName, "Logs")
	default:
		// Use /var/log if running as root, otherwise ~/.local/share
		if os.Geteuid() == 0 {
			return filepath.Join("/var/log", appName)
		}
		if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
			return filepath.Join(xdgData, appName, "logs")
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".local", "share", appName, "logs")
	}
}

// windowsConfigDir is machine-wide so the service, which runs as LocalSystem
// with its own %APPDATA%, reads what an Administrator's `init` wrote. A config
// that only exists in the old per-user location keeps being used until
// `tarpit-pro install` moves it.
func windowsConfigDir() string {
	machine := programDataDir()
	if _, err := os.Stat(machine); err == nil {
		return machine
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		legacy := filepath.Join(appData, appName)
		if _, err := os.Stat(filepath.Join(legacy, "config.yaml")); err == nil {
			return legacy
		}
	}
	return machine
}

// MachineConfigDir is where the system service reads its configuration,
// whether or not it exists yet; "install" uses it as the destination.
func MachineConfigDir() string {
	if runtime.GOOS == "windows" {
		return programDataDir()
	}
	return systemConfigDir
}

// programDataDir returns %ProgramData%\tarpit-pro, falling back to the
// standard location when the variable is unset (as it can be for a service
// started with a minimal environment).
func programDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, appName)
}

// EnsureConfigDir creates the config directory if it doesn't exist. The ACL
// is applied only to a directory this call created, so an administrator's
// deliberate changes to an existing one are left alone.
func EnsureConfigDir() error {
	dir := ConfigDir()
	_, statErr := os.Stat(dir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if os.IsNotExist(statErr) {
		return SecureDir(dir)
	}
	return nil
}

// EnsureLogDir creates the log directory, owner-only, if it doesn't exist.
func EnsureLogDir() error {
	dir := LogDir()
	return os.MkdirAll(dir, 0700)
}
