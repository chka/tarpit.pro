package ban

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// chainName is the agent's own chain in the filter table. Bans are rules in
// this chain, never in INPUT itself, so the agent can list, flush or remove
// its rules without touching anything an administrator wrote.
const (
	chainName = "TARPIT-PRO"
)

// IptablesBackend implements banning via iptables (IPv4) and ip6tables (IPv6)
// on Linux, with one DROP rule per banned address. Rules have no timeout, so
// the Manager removes them when the cached ban expires.
//
// initialized is a plain map: it is touched only from Ban, which the Manager
// calls under its lock (RestoreBans aside, which on Linux runs once at
// startup before any other ban path is live).
type IptablesBackend struct {
	iptablesCmd  string // "iptables" or "iptables-legacy"
	ip6tablesCmd string // "ip6tables" or "ip6tables-legacy"
	initialized  map[string]bool
	// Maze redirect ports, and the binaries (families) it is active for.
	mazeHTTP, mazeHTTPS int
	mazeOn              map[string]bool
	mazeNoIpset         sync.Once
	mazeExempt          mazeExemptList
}

// NewIptablesBackend creates an iptables backend. Modern distributions ship
// iptables as a front end to nftables ("iptables v1.8.x (nf_tables)"); when
// that is the case and the legacy binaries are installed, the backend uses
// iptables-legacy and ip6tables-legacy instead. Rules in the legacy tables
// are evaluated by the kernel in addition to the nftables ruleset and are
// not touched when a firewall manager flushes or reloads that ruleset.
func NewIptablesBackend() *IptablesBackend {
	backend := &IptablesBackend{
		iptablesCmd:  "iptables",
		ip6tablesCmd: "ip6tables",
		initialized:  make(map[string]bool),
	}

	// Check if iptables uses nftables backend (Ubuntu 22.04+)
	// If so, try to use iptables-legacy instead
	checkCmd := exec.Command("iptables", "--version")
	output, err := checkCmd.Output()
	if err == nil && strings.Contains(string(output), "nf_tables") {
		if _, err := exec.LookPath("iptables-legacy"); err == nil {
			backend.iptablesCmd = "iptables-legacy"
			log.Printf("Using iptables-legacy (nftables backend detected)")
		}
		if _, err := exec.LookPath("ip6tables-legacy"); err == nil {
			backend.ip6tablesCmd = "ip6tables-legacy"
		}
	}

	return backend
}

func (i *IptablesBackend) cmdFor(ip net.IP) string {
	if ip.To4() != nil {
		return i.iptablesCmd
	}
	return i.ip6tablesCmd
}

var forwardHooks = []string{"FORWARD", "DOCKER-USER"}

// Init creates the TARPIT-PRO chain for one family and inserts the jump to
// it at position 1 of INPUT, ahead of any ACCEPT rule (such as the usual
// ESTABLISHED,RELATED rule) that would otherwise let a banned source through.
// Each step checks first ("-L" for the chain, "-C" for the jump), so Init is
// idempotent across agent restarts and never stacks a second jump.
func (i *IptablesBackend) Init(bin string) error {
	if i.initialized[bin] {
		return nil
	}

	if err := exec.Command(bin, "-n", "-L", chainName).Run(); err != nil {
		if err := exec.Command(bin, "-N", chainName).Run(); err != nil {
			return fmt.Errorf("failed to create chain %s (%s): %w", chainName, bin, err)
		}
	}

	if err := exec.Command(bin, "-C", "INPUT", "-j", chainName).Run(); err != nil {
		if err := exec.Command(bin, "-I", "INPUT", "1", "-j", chainName).Run(); err != nil {
			return fmt.Errorf("failed to add chain to INPUT (%s): %w", bin, err)
		}
	}
	// Ports Docker publishes are forwarded and never pass INPUT. Docker keeps
	// DOCKER-USER ahead of its own rules, which it re-inserts over ours.
	for _, hook := range forwardHooks {
		if exec.Command(bin, "-n", "-L", hook).Run() != nil || exec.Command(bin, "-C", hook, "-j", chainName).Run() == nil {
			continue
		}
		if err := exec.Command(bin, "-I", hook, "1", "-j", chainName).Run(); err != nil {
			log.Printf("Bans do not cover ports published by Docker: %s %s: %v", bin, hook, err)
		}
	}

	i.initialized[bin] = true
	return nil
}

// Ban appends a DROP rule for ip, after making sure none exists. Order inside
// the chain does not matter because every rule is a terminal DROP for a
// single address. The "tarpit-pro:" comment prefix marks the rule as the
// agent's.
func (i *IptablesBackend) Ban(ip string, duration time.Duration, reason string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}
	bin := i.cmdFor(parsed)

	if err := i.Init(bin); err != nil {
		return err
	}

	if rules, err := i.listRules(bin); err == nil {
		for _, r := range rules {
			if parsed.Equal(r) {
				i.mazeOnBan(bin, parsed)
				return nil
			}
		}
	}

	cmd := exec.Command(bin, "-A", chainName, "-s", parsed.String(), "-j", "DROP",
		"-m", "comment", "--comment", "tarpit-pro:"+sanitizeComment(reason))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to ban IP %s: %w", ip, err)
	}
	i.mazeOnBan(bin, parsed)

	return nil
}

// Unban removes every DROP rule for ip from the chain. Duplicates can exist
// (an older agent, or a manual rule), so it deletes by rule number in a
// loop, re-reading the chain each time because numbers shift after every
// deletion. The attempt cap stops a misbehaving iptables from looping
// forever.
func (i *IptablesBackend) Unban(ip string) error {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return fmt.Errorf("invalid IP address: %s", ip)
	}
	bin := i.cmdFor(parsed)
	i.mazeOnUnban(bin, parsed)

	const maxAttempts = 10
	removed := 0

	for removed < maxAttempts {
		rules, err := i.listRules(bin)
		if err != nil {
			break
		}
		lineNum := 0
		for idx, r := range rules {
			if parsed.Equal(r) {
				lineNum = idx + 1
				break
			}
		}
		if lineNum == 0 {
			break
		}

		if err := exec.Command(bin, "-D", chainName, fmt.Sprintf("%d", lineNum)).Run(); err != nil {
			log.Printf("Failed to delete rule %d for %s: %v", lineNum, ip, err)
			break
		}
		removed++
	}

	if removed >= maxAttempts {
		log.Printf("Warning: hit max removal attempts (%d) for %s, may have residual rules", maxAttempts, ip)
	}
	return nil
}

// IsBanned reports whether the chain holds a DROP rule for ip, comparing
// parsed addresses so that equivalent spellings match.
func (i *IptablesBackend) IsBanned(ip string) (bool, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false, nil
	}
	rules, err := i.listRules(i.cmdFor(parsed))
	if err != nil {
		return false, nil
	}
	for _, r := range rules {
		if parsed.Equal(r) {
			return true, nil
		}
	}
	return false, nil
}

// ListBanned returns the source address of every DROP rule in both
// families' chains.
func (i *IptablesBackend) ListBanned() ([]string, error) {
	var banned []string
	for _, bin := range []string{i.iptablesCmd, i.ip6tablesCmd} {
		rules, err := i.listRules(bin)
		if err != nil {
			continue
		}
		for _, r := range rules {
			if r != nil {
				banned = append(banned, r.String())
			}
		}
	}
	return banned, nil
}

// listRules returns the source address of each rule in the chain, in rule
// order (index+1 is the rule number). Rules that are not single-host DROPs
// yield nil so numbering stays aligned. `-S` is parsed rather than `-L`
// because the `-L` column layout differs between iptables and ip6tables.
func (i *IptablesBackend) listRules(bin string) ([]net.IP, error) {
	output, err := exec.Command(bin, "-S", chainName).Output()
	if err != nil {
		return nil, err
	}
	return parseIptablesRules(string(output)), nil
}

// parseIptablesRules turns "iptables -S" output into one entry per "-A"
// line, in order, so the slice index plus one is the iptables rule number.
func parseIptablesRules(output string) []net.IP {
	var rules []net.IP
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "-A" {
			continue
		}
		var src net.IP
		isDrop := false
		for j := 0; j < len(fields)-1; j++ {
			switch fields[j] {
			case "-s":
				src = parseHostSource(fields[j+1])
			case "-j":
				isDrop = fields[j+1] == "DROP"
			}
		}
		if !isDrop {
			src = nil
		}
		rules = append(rules, src)
	}
	return rules
}

// parseHostSource accepts "1.2.3.4", "1.2.3.4/32" or "2001:db8::1/128".
// iptables prints single hosts with a full-length prefix. A shorter prefix is
// a network, not a ban, and yields nil so it is never mistaken for one.
func parseHostSource(s string) net.IP {
	if ip, n, err := net.ParseCIDR(s); err == nil {
		if ones, bits := n.Mask.Size(); ones != bits {
			return nil
		}
		return ip
	}
	return net.ParseIP(s)
}

// Cleanup removes the jump from INPUT, then flushes and deletes the chain,
// in that order because iptables refuses to delete a chain that is still
// referenced or not empty. Errors are ignored so a partial earlier cleanup
// does not block a later one.
func (i *IptablesBackend) Cleanup() error {
	for _, bin := range []string{i.iptablesCmd, i.ip6tablesCmd} {
		i.removeMazeChain(bin)
		for _, hook := range append([]string{"INPUT"}, forwardHooks...) {
			exec.Command(bin, "-D", hook, "-j", chainName).Run()
		}
		exec.Command(bin, "-F", chainName).Run()
		exec.Command(bin, "-X", chainName).Run()
	}
	i.destroyMazeSets()
	return nil
}

// Command returns the IPv4 binary in use, iptables or iptables-legacy.
func (i *IptablesBackend) Command() string {
	return i.iptablesCmd
}
