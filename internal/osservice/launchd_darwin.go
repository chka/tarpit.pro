//go:build darwin

package osservice

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func binaryPath() string { return unixBinaryPath() }

// Supported reports whether this host has a service manager the agent can use.
func Supported() error { return nil }

// Install writes the LaunchDaemon plist. It does not load it: Start does.
func Install(binPath string) error {
	if err := os.MkdirAll(UnixLogDir, 0755); err != nil {
		return fmt.Errorf("failed to create %s: %w", UnixLogDir, err)
	}
	if err := os.WriteFile(LaunchdPlistPath, []byte(LaunchdPlist(filepath.Dir(binPath))), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", LaunchdPlistPath, err)
	}
	return nil
}

// Uninstall unloads the daemon and removes its plist.
func Uninstall() error {
	if _, err := os.Stat(LaunchdPlistPath); os.IsNotExist(err) {
		return ErrNotInstalled
	}
	_ = launchctl("unload", "-w", LaunchdPlistPath)
	if err := os.Remove(LaunchdPlistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove %s: %w", LaunchdPlistPath, err)
	}
	return nil
}

// Start loads the daemon; RunAtLoad starts it and KeepAlive keeps it up.
func Start() error {
	if _, err := os.Stat(LaunchdPlistPath); os.IsNotExist(err) {
		return ErrNotInstalled
	}
	if st, _ := Query(); st.Running {
		return nil
	}
	return launchctl("load", "-w", LaunchdPlistPath)
}

// Stop unloads the daemon: with KeepAlive, `launchctl stop` would only restart it.
func Stop() error {
	if _, err := os.Stat(LaunchdPlistPath); os.IsNotExist(err) {
		return ErrNotInstalled
	}
	return launchctl("unload", LaunchdPlistPath)
}

func Restart() error {
	if _, err := os.Stat(LaunchdPlistPath); os.IsNotExist(err) {
		return ErrNotInstalled
	}
	if st, _ := Query(); st.Running {
		if err := launchctl("kickstart", "-k", "system/"+LaunchdLabel); err == nil {
			return nil
		}
		_ = launchctl("unload", LaunchdPlistPath)
	}
	return launchctl("load", "-w", LaunchdPlistPath)
}

// Query reports whether the daemon is loaded and running.
func Query() (Status, error) {
	if _, err := os.Stat(LaunchdPlistPath); os.IsNotExist(err) {
		return Status{}, nil
	}
	out, err := exec.Command("launchctl", "list", LaunchdLabel).Output()
	if err != nil {
		// The plist exists but launchd does not have the job loaded.
		return Status{Installed: true, State: "not loaded"}, nil
	}
	return ParseLaunchctlList(string(out)), nil
}

func launchctl(args ...string) error {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// LogHint tells the user where the service's output goes.
func LogHint() string { return "tail -f " + UnixLogDir + "/tarpit-pro.log" }
