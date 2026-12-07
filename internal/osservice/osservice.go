// This file holds what every platform shares: the service name and paths,
// the systemd unit and launchd plist templates and parsers for the output
// of systemctl and launchctl. The parsers live here rather than behind build
// tags so they are tested on every platform. The package documentation is in
// doc.go.

package osservice

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	Name         = "tarpit-pro"
	DisplayName  = "TarPit.pro Honeypot Agent"
	Description  = "TarPit.pro honeypot and tarpit: traps attackers on decoy ports and bans them."
	LaunchdLabel = "pro.tarpit.agent"

	SystemdUnitPath  = "/etc/systemd/system/tarpit-pro.service"
	LaunchdPlistPath = "/Library/LaunchDaemons/pro.tarpit.agent.plist"

	UnixInstallDir = "/usr/local/bin"
	UnixConfigDir  = "/etc/tarpit-pro"
	UnixDataDir    = "/var/lib/tarpit-pro"
	UnixLogDir     = "/var/log/tarpit-pro"
)

// ErrNotInstalled is returned by service control calls when no service is registered.
var ErrNotInstalled = errors.New("the TarPit.pro service is not installed (run 'tarpit-pro install')")

// Status describes the registered service as the service manager sees it.
type Status struct {
	Installed bool
	Running   bool
	AutoStart bool
	PID       int
	State     string // the manager's own word for the state, e.g. "active", "running", "stopped"
}

// SystemdUnit is the unit scripts/install.sh writes, for a binary in installDir.
func SystemdUnit(installDir string) string {
	return fmt.Sprintf(`[Unit]
Description=TarPit.pro Honeypot Agent
Documentation=https://tarpit.pro/docs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%[1]s/%[2]s start
Restart=always
RestartSec=5
User=root
LimitNOFILE=65536

# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=%[1]s %[3]s %[4]s %[5]s
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, installDir, Name, UnixDataDir, UnixLogDir, UnixConfigDir)
}

// LaunchdPlist is the LaunchDaemon scripts/install.sh writes, for a binary in installDir.
func LaunchdPlist(installDir string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%[1]s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%[2]s/%[3]s</string>
        <string>start</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>%[4]s/tarpit-pro.log</string>
    <key>StandardErrorPath</key>
    <string>%[4]s/tarpit-pro.error.log</string>
</dict>
</plist>
`, LaunchdLabel, installDir, Name, UnixLogDir)
}

// ParseSystemctlShow reads `systemctl show -p LoadState,ActiveState,SubState,MainPID,UnitFileState`.
func ParseSystemctlShow(out string) Status {
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = v
		}
	}
	st := Status{
		Installed: kv["LoadState"] == "loaded",
		Running:   kv["ActiveState"] == "active",
		AutoStart: kv["UnitFileState"] == "enabled",
		State:     kv["ActiveState"],
	}
	if sub := kv["SubState"]; sub != "" && st.State != "" {
		st.State += " (" + sub + ")"
	}
	fmt.Sscanf(kv["MainPID"], "%d", &st.PID)
	return st
}

// ParseLaunchctlList reads `launchctl list <label>`, whose dictionary carries
// "PID" only while the job runs.
//
// AutoStart is always true because the plist sets RunAtLoad: a job launchd
// knows about will be started again at boot.
func ParseLaunchctlList(out string) Status {
	st := Status{Installed: true, AutoStart: true, State: "loaded, not running"}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, `"PID" = `) {
			continue
		}
		if _, err := fmt.Sscanf(strings.TrimSuffix(strings.TrimPrefix(line, `"PID" = `), ";"), "%d", &st.PID); err == nil && st.PID > 0 {
			st.Running = true
			st.State = "running"
		}
	}
	return st
}

// BinaryPath is where `tarpit-pro install` puts the binary the service runs.
func BinaryPath() string {
	return binaryPath()
}

func unixBinaryPath() string {
	return filepath.Join(UnixInstallDir, Name)
}
