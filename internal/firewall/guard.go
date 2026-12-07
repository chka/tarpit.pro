package firewall

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Breadth limits. A block wider than these is almost certainly a mistake
// (or a criteria-less rule in disguise) and, applied fleet-wide, takes every
// server offline at once.
const (
	minBlockPrefixV4 = 8
	minBlockPrefixV6 = 32
	// Blocks of a management port from a source wider than these lock the
	// operator out; the limits match what the platform already requires for
	// a narrow allow.
	minMgmtPrefixV4 = 16
	minMgmtPrefixV6 = 48
	// Replies from receivers and the API arrive on the agent's ephemeral
	// ports. 32768 is the lowest default ephemeral port across Linux,
	// macOS and Windows, so any local port at or above it may carry them.
	ephemeralPortLow = 32768
	infraServicePort = 443
)

// Flow is one connection the agent depends on, seen from this host: Local
// is this server, Remote the peer.
type Flow struct {
	Protocol   string
	Local      net.IP
	LocalPort  int
	Remote     net.IP
	RemotePort int
}

// Guard refuses rules that would cut the agent off from the platform or the
// operator off from the server. Push authenticity does not help here: a
// legitimately signed but mistaken rule bricks the fleet just the same, and
// once the agent's stream is cut the removal can never arrive.
type Guard struct {
	// Infrastructure returns the receiver and API IPs/CIDRs.
	Infrastructure func() []string
	// ControlFlows returns the agent's live control connections.
	ControlFlows func() []Flow
	// ManagementPorts returns the SSH (or RDP on Windows) ports in use.
	ManagementPorts func() []int
}

// Check returns a *RefusedError when the rule must not be applied. It runs on
// a validated rule (canonical addresses). The checks go from the cheapest and
// most general to the ones that need host knowledge, and the first refusal
// wins. A nil Guard still applies the checks that need no host knowledge.
//
// The infrastructure check is narrower than "any rule touching these
// addresses": the agent reaches TarPit.pro over TCP to port 443 from an
// ephemeral local port, so only a block that could match those replies is
// refused. A block of, say, UDP from a receiver address is harmless and
// allowed.
func (g *Guard) Check(rule *Rule) error {
	if rule.SourceIP == "" && rule.DestinationIP == "" && rule.LocalPort == 0 && rule.RemotePort == 0 {
		return refuse("rule has no source, destination or port and would match all traffic")
	}
	for _, a := range []string{rule.SourceIP, rule.DestinationIP} {
		if n := parseNet(a); n != nil {
			if ones, _ := n.Mask.Size(); ones == 0 {
				return refuse("%s matches every address", a)
			}
		}
	}
	if rule.Action != "block" {
		return nil
	}

	src := parseNet(rule.SourceIP)
	if src != nil {
		ones, bits := src.Mask.Size()
		if (bits == 32 && ones < minBlockPrefixV4) || (bits == 128 && ones < minBlockPrefixV6) {
			return refuse("block source %s is broader than /%d (IPv4) or /%d (IPv6)", rule.SourceIP, minBlockPrefixV4, minBlockPrefixV6)
		}
	}
	if g == nil {
		return nil
	}

	var local net.IP
	if g.ControlFlows != nil {
		for _, f := range g.ControlFlows() {
			if local == nil {
				local = f.Local
			}
			if matchesFlow(rule, f) {
				return refuse("would block the agent's control connection to %s", f.Remote)
			}
		}
	}

	if g.Infrastructure != nil {
		for _, entry := range g.Infrastructure() {
			infra := parseNet(entry)
			if infra == nil || !overlaps(src, infra) {
				continue
			}
			if protoMatches(rule, "tcp") &&
				(rule.RemotePort == 0 || rule.RemotePort == infraServicePort) &&
				(rule.LocalPort == 0 || rule.LocalPort >= ephemeralPortLow) &&
				destCovers(rule, local) {
				return refuse("would block TarPit.pro infrastructure %s", entry)
			}
		}
	}

	if g.ManagementPorts != nil && rule.RemotePort == 0 && protoMatches(rule, "tcp") && broadForManagement(src) {
		for _, p := range g.ManagementPorts() {
			if rule.LocalPort == 0 || rule.LocalPort == p {
				return refuse("would block management port %d from %s", p, describeSource(rule.SourceIP))
			}
		}
	}
	return nil
}

// describeSource renders an empty source as words for a refusal message.
func describeSource(s string) string {
	if s == "" {
		return "every source"
	}
	return s
}

// broadForManagement reports whether a block source is wide enough to lock
// the operator out of the management port; a missing source means every
// address and is always too wide.
func broadForManagement(src *net.IPNet) bool {
	if src == nil {
		return true
	}
	ones, bits := src.Mask.Size()
	return (bits == 32 && ones < minMgmtPrefixV4) || (bits == 128 && ones < minMgmtPrefixV6)
}

// protoMatches reports whether rule can match packets of proto.
func protoMatches(rule *Rule, proto string) bool {
	return rule.Protocol == "" || rule.Protocol == "all" || rule.Protocol == proto
}

// matchesFlow reports whether rule would match inbound packets of the live
// connection f: the rule's source is the flow's remote end and its
// destination the flow's local end.
func matchesFlow(rule *Rule, f Flow) bool {
	if !protoMatches(rule, f.Protocol) {
		return false
	}
	if src := parseNet(rule.SourceIP); src != nil && (f.Remote == nil || !src.Contains(f.Remote)) {
		return false
	}
	if !destCovers(rule, f.Local) {
		return false
	}
	if rule.LocalPort != 0 && rule.LocalPort != f.LocalPort {
		return false
	}
	if rule.RemotePort != 0 && rule.RemotePort != f.RemotePort {
		return false
	}
	return true
}

// destCovers reports whether rule's destination includes local. It is
// conservative: an unknown local address counts as covered, so a rule is
// refused rather than allowed when the guard cannot tell.
func destCovers(rule *Rule, local net.IP) bool {
	dst := parseNet(rule.DestinationIP)
	if dst == nil || local == nil {
		return true
	}
	return dst.Contains(local)
}

// overlaps reports whether two networks share any address; for CIDR
// networks that is true exactly when one contains the other's base address.
// A nil source means "any address" and overlaps everything.
func overlaps(src, other *net.IPNet) bool {
	if src == nil {
		return true
	}
	return src.Contains(other.IP) || other.Contains(src.IP)
}

// parseNet reads an address or network as a *net.IPNet, with IPv4 always in
// its 4-byte form so masks and Contains behave the same whichever way the
// address was written. It returns nil for an empty or malformed string.
func parseNet(s string) *net.IPNet {
	if s == "" {
		return nil
	}
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
	}
	if _, n, err := net.ParseCIDR(s); err == nil {
		if v4 := n.IP.To4(); v4 != nil {
			ones, _ := n.Mask.Size()
			return &net.IPNet{IP: v4, Mask: net.CIDRMask(ones, 32)}
		}
		return n
	}
	return nil
}

// DetectManagementPorts returns the ports an operator uses to reach this
// server: sshd's on Unix, RDP's on Windows. When nothing can be read it
// falls back to the standard port, because guarding the usual port is better
// than guarding none.
func DetectManagementPorts() []int {
	if runtime.GOOS == "windows" {
		return []int{windowsRDPPort()}
	}
	files := []string{"/etc/ssh/sshd_config"}
	if extra, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		files = append(files, extra...)
	}
	var ports []int
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		ports = append(ports, parseSSHDPorts(string(data))...)
	}
	if len(ports) == 0 {
		return []int{22}
	}
	return ports
}

// parseSSHDPorts collects ports from Port and ListenAddress host:port lines.
// It does not evaluate Match blocks or Include directives beyond the
// sshd_config.d files the caller already reads.
func parseSSHDPorts(conf string) []int {
	var ports []int
	sc := bufio.NewScanner(strings.NewReader(conf))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "port":
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
				ports = append(ports, p)
			}
		case "listenaddress":
			if _, ps, err := net.SplitHostPort(fields[1]); err == nil {
				if p, err := strconv.Atoi(ps); err == nil && p > 0 && p <= 65535 {
					ports = append(ports, p)
				}
			}
		}
	}
	return ports
}

// windowsRDPPort reads the RDP listener's configured port from the registry,
// falling back to 3389.
func windowsRDPPort() int {
	out, err := exec.Command("reg", "query",
		`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`,
		"/v", "PortNumber").Output()
	if err != nil {
		return 3389
	}
	return parseRDPPort(string(out))
}

// parseRDPPort extracts PortNumber from "reg query" output, where the REG_DWORD
// value is printed in hexadecimal ("0xd3d").
func parseRDPPort(out string) int {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && strings.EqualFold(fields[0], "PortNumber") {
			if p, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(fields[2]), "0x"), 16, 32); err == nil && p > 0 && p <= 65535 {
				return int(p)
			}
		}
	}
	return 3389
}
