//go:build linux

package osservice

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func binaryPath() string { return unixBinaryPath() }

// Supported reports whether this host has a service manager the agent can use.
func Supported() error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemctl not found: this host does not run systemd; start the agent with 'tarpit-pro start' from your init system instead")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("systemd is not the init system here; start the agent with 'tarpit-pro start' from your init system instead")
	}
	return nil
}

// Install writes the unit, reloads systemd and enables it at boot. It does not start it.
func Install(binPath string) error {
	if err := Supported(); err != nil {
		return err
	}
	// ProtectSystem=strict fails the unit if a ReadWritePaths entry is missing.
	for _, dir := range []string{UnixConfigDir, UnixDataDir, UnixLogDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(SystemdUnitPath, []byte(SystemdUnit(filepath.Dir(binPath))), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", SystemdUnitPath, err)
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	return systemctl("enable", Name)
}

// Uninstall stops and disables the unit and removes it.
func Uninstall() error {
	if _, err := os.Stat(SystemdUnitPath); os.IsNotExist(err) {
		return ErrNotInstalled
	}
	_ = systemctl("stop", Name)
	_ = systemctl("disable", Name)
	if err := os.Remove(SystemdUnitPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove %s: %w", SystemdUnitPath, err)
	}
	return systemctl("daemon-reload")
}

func Start() error   { return control("start") }
func Stop() error    { return control("stop") }
func Restart() error { return control("restart") }

func control(verb string) error {
	if _, err := os.Stat(SystemdUnitPath); os.IsNotExist(err) {
		return ErrNotInstalled
	}
	return systemctl(verb, Name)
}

// Query reports the unit's state. A host without systemd reports not installed.
func Query() (Status, error) {
	if Supported() != nil {
		return Status{}, nil
	}
	if _, err := os.Stat(SystemdUnitPath); os.IsNotExist(err) {
		return Status{}, nil
	}
	out, err := exec.Command("systemctl", "show", Name,
		"-p", "LoadState,ActiveState,SubState,MainPID,UnitFileState").Output()
	if err != nil {
		return Status{}, fmt.Errorf("systemctl show %s: %w", Name, err)
	}
	return ParseSystemctlShow(string(out)), nil
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// LogHint tells the user where the service's output goes.
func LogHint() string { return "journalctl -u " + Name + " -f" }
