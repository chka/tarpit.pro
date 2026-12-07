package ban

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// firewallRulePrefix starts the name of every ban rule. Windows Firewall has
// no sets or chains, so the rule name is the only handle the agent has: it
// encodes the address, which lets Unban and IsBanned address a rule directly
// and lets ListBanned recover the ban list from the firewall alone.
const (
	firewallRulePrefix = "TarPitPro-Block-"
)

// WindowsFirewallBackend implements banning via Windows Defender Firewall
// through netsh advfirewall. Rules persist across reboots and have no
// timeout, so the Manager removes them when the cached ban expires.
type WindowsFirewallBackend struct{}

// NewWindowsFirewallBackend creates a new Windows Firewall backend
func NewWindowsFirewallBackend() *WindowsFirewallBackend {
	return &WindowsFirewallBackend{}
}

// Ban bans an IP address via Windows Firewall.
// netsh's remoteip= accepts keywords ("any", "localsubnet"), ranges and CIDRs,
// so anything but a single unicast address would block whole networks,
// including the agent's own link to the platform. The backend therefore
// normalises again and repeats the infrastructure check, independent of the
// Manager.
//
// Both directions are blocked: inbound stops the attacker, and outbound stops
// this host from answering or connecting back. The outbound rule is best
// effort; the inbound one is what the ban depends on.
func (w *WindowsFirewallBackend) Ban(ip string, duration time.Duration, reason string) error {
	ip, err := NormalizeBanIP(ip)
	if err != nil {
		return err
	}
	if isFallbackInfrastructure(ip) {
		return fmt.Errorf("refusing to ban infrastructure IP %s", ip)
	}
	ruleName := firewallRulePrefix + ip

	// Create inbound rule to block IP
	cmd := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleName,
		"dir=in",
		"action=block",
		"remoteip="+ip,
		"enable=yes",
	)

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to add firewall rule: %w", err)
	}

	// Also block outbound
	cmdOut := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleName+"-out",
		"dir=out",
		"action=block",
		"remoteip="+ip,
		"enable=yes",
	)

	cmdOut.Run() // Ignore error for outbound

	return nil
}

// Unban deletes both rules for ip. netsh reports an error when no rule
// matches, which is the normal state after a partial ban, so errors are
// ignored.
func (w *WindowsFirewallBackend) Unban(ip string) error {
	ip, err := NormalizeBanIP(ip)
	if err != nil {
		return err
	}
	ruleName := firewallRulePrefix + ip

	// Remove inbound rule
	cmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule",
		"name="+ruleName,
	)
	cmd.Run() // Ignore error

	// Remove outbound rule
	cmdOut := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule",
		"name="+ruleName+"-out",
	)
	cmdOut.Run() // Ignore error

	return nil
}

// IsBanned reports whether the inbound rule for ip exists. "show rule name="
// matches the name exactly and fails when there is none.
func (w *WindowsFirewallBackend) IsBanned(ip string) (bool, error) {
	ip, err := NormalizeBanIP(ip)
	if err != nil {
		return false, nil
	}
	ruleName := firewallRulePrefix + ip

	cmd := exec.Command("netsh", "advfirewall", "firewall", "show", "rule",
		"name="+ruleName,
	)
	output, err := cmd.Output()
	if err != nil {
		// Rule doesn't exist
		return false, nil
	}

	// If output contains the rule name, it exists
	return strings.Contains(string(output), ruleName), nil
}

// ListBanned recovers the banned addresses from the names of inbound rules
// carrying the prefix. It parses the "Rule Name:" label of the English netsh
// output.
func (w *WindowsFirewallBackend) ListBanned() ([]string, error) {
	cmd := exec.Command("netsh", "advfirewall", "firewall", "show", "rule",
		"name=all",
		"dir=in",
	)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to list firewall rules: %w", err)
	}

	var banned []string
	lines := strings.Split(string(output), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Rule Name:") && strings.Contains(line, firewallRulePrefix) {
			// Extract IP from rule name
			ruleName := strings.TrimPrefix(line, "Rule Name:")
			ruleName = strings.TrimSpace(ruleName)
			ip := strings.TrimPrefix(ruleName, firewallRulePrefix)
			ip = strings.TrimSuffix(ip, "-out")
			if net.ParseIP(ip) != nil {
				banned = append(banned, ip)
			}
		}
	}

	return banned, nil
}
