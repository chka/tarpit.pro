package ban

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Paths of the files the fail2ban integration writes. They follow the stock
// fail2ban layout; the TARPIT_F2B_* environment variables relocate them for
// distributions that keep fail2ban elsewhere, and for tests.
var (
	jailName       = "tarpit-pro"
	logPath        = getEnvOrDefault("TARPIT_F2B_LOG", "/var/log/tarpit-pro/attacks.log")
	jailConfigPath = getEnvOrDefault("TARPIT_F2B_JAIL", "/etc/fail2ban/jail.d/tarpit-pro.conf")
	filterPath     = getEnvOrDefault("TARPIT_F2B_FILTER", "/etc/fail2ban/filter.d/tarpit-pro.conf")
)

func getEnvOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Fail2banBackend implements banning via fail2ban on Linux, for operators
// who already run fail2ban and want its own tooling (fail2ban-client status,
// its actions and notifications) to cover TarPit.pro bans as well.
//
// Two delivery paths are used on purpose. The log line is matched by the
// jail's filter, so fail2ban treats the ban as one of its own findings; the
// direct "banip" call makes it take effect at once instead of at fail2ban's
// next log poll. The jail's bantime, not the duration the
// agent asked for, decides when fail2ban lifts the ban.
type Fail2banBackend struct {
	logFile *os.File
}

// NewFail2banBackend creates a new fail2ban backend
func NewFail2banBackend() *Fail2banBackend {
	return &Fail2banBackend{}
}

func (f *Fail2banBackend) expiresNatively() {}

// Init opens the ban log for appending and, if the jail file does not yet
// exist, writes a filter and jail for it and reloads fail2ban. An existing
// jail file is left alone so an administrator's edits survive.
func (f *Fail2banBackend) Init() error {
	// Create log directory
	logDir := filepath.Dir(logPath)
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}

	// Open log file for writing
	logFile, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}
	f.logFile = logFile

	// Check if fail2ban config exists
	if _, err := os.Stat(jailConfigPath); os.IsNotExist(err) {
		if err := f.createConfig(); err != nil {
			return fmt.Errorf("failed to create fail2ban config: %w", err)
		}
	}

	return nil
}

// createConfig writes the filter and jail. maxretry = 1 with findtime = 1
// makes a single log line enough to ban; the agent has already decided, so
// fail2ban must not wait for repeats. The action blocks every TCP port.
func (f *Fail2banBackend) createConfig() error {
	// Create filter
	filterConfig := `[Definition]
failregex = ^<HOST> - TARPIT-PRO-BAN - .*$
ignoreregex =
`
	if err := os.WriteFile(filterPath, []byte(filterConfig), 0644); err != nil {
		return fmt.Errorf("failed to write filter config: %w", err)
	}

	// Create jail
	jailConfig := fmt.Sprintf(`[%s]
enabled = true
filter = %s
logpath = %s
maxretry = 1
findtime = 1
bantime = 86400
action = iptables-multiport[name=%s, port="0:65535", protocol=tcp]
`, jailName, jailName, logPath, jailName)

	if err := os.WriteFile(jailConfigPath, []byte(jailConfig), 0644); err != nil {
		return fmt.Errorf("failed to write jail config: %w", err)
	}

	// Reload fail2ban
	return f.reload()
}

// reload reloads fail2ban configuration
func (f *Fail2banBackend) reload() error {
	cmd := exec.Command("fail2ban-client", "reload")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to reload fail2ban: %w", err)
	}
	return nil
}

// Ban writes the ban to the log and asks fail2ban to ban directly. A failed
// direct call is not reported because the log line may still be picked up.
func (f *Fail2banBackend) Ban(ip string, duration time.Duration, reason string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}

	// Write to log file (fail2ban will pick it up)
	if f.logFile != nil {
		timestamp := time.Now().Format("2006-01-02 15:04:05")
		// Reason can carry platform-supplied text (fleet server names); a
		// newline in it would forge extra log lines that fail2ban acts on.
		logLine := fmt.Sprintf("%s - TARPIT-PRO-BAN - %s\n", ip, sanitizeReason(reason))
		if _, err := f.logFile.WriteString(timestamp + " " + logLine); err != nil {
			return fmt.Errorf("failed to write to log: %w", err)
		}
		f.logFile.Sync()
	}

	// Also ban directly via fail2ban-client for immediate effect
	cmd := exec.Command("fail2ban-client", "set", jailName, "banip", ip)
	if err := cmd.Run(); err != nil {
		// Not a fatal error - fail2ban might pick it up from log
		return nil
	}

	return nil
}

// Unban asks fail2ban to lift the ban.
func (f *Fail2banBackend) Unban(ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}

	cmd := exec.Command("fail2ban-client", "set", jailName, "unbanip", ip)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to unban IP: %w", err)
	}
	return nil
}

// IsBanned reports whether ip is in the jail's current ban list.
func (f *Fail2banBackend) IsBanned(ip string) (bool, error) {
	banned, err := f.ListBanned()
	if err != nil {
		return false, err
	}

	for _, bannedIP := range banned {
		if bannedIP == ip {
			return true, nil
		}
	}

	return false, nil
}

// ListBanned parses the "Banned IP list" line of "fail2ban-client status".
// A jail that does not exist yet yields an empty list, not an error.
func (f *Fail2banBackend) ListBanned() ([]string, error) {
	cmd := exec.Command("fail2ban-client", "status", jailName)
	output, err := cmd.Output()
	if err != nil {
		// Jail might not exist yet
		return nil, nil
	}

	// Parse output to extract banned IPs
	// Format: "|- Banned IP list:	1.2.3.4 5.6.7.8"
	var banned []string
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "Banned IP list:") {
			parts := strings.Split(line, ":")
			if len(parts) > 1 {
				ips := strings.Fields(parts[1])
				banned = append(banned, ips...)
			}
		}
	}

	return banned, nil
}

// Close closes the ban log.
func (f *Fail2banBackend) Close() error {
	if f.logFile != nil {
		return f.logFile.Close()
	}
	return nil
}
