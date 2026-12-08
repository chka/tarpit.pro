package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

// The agent bans any address that touches a decoy port, and an operator
// testing the new decoys from their own desk, or a port scan from their own
// monitoring, is indistinguishable from an attacker. A ban drops every
// packet from that address, SSH and Remote Desktop included, so the operator
// would be locked out of the server with no way back except the provider's
// console. The agent therefore refuses to start until at least one address
// the server is managed from is on its whitelist.
//
// Observe mode is exempt: it never changes this server's firewall, so it
// cannot lock anyone out.

// errNoAdminWhitelist is returned by requireAdminWhitelist; callers print
// adminWhitelistHelp alongside it.
var errNoAdminWhitelist = errors.New("no management address is whitelisted")

// hasAdminWhitelist reports whether the server's own whitelist holds an
// entry other than loopback. Loopback is trusted anyway and does not prove
// that the operator's remote address is safe.
func hasAdminWhitelist() (bool, error) {
	c := whitelist.NewCache(config.ConfigDir())
	if err := c.Load(); err != nil {
		return false, fmt.Errorf("failed to read the whitelist: %w", err)
	}
	for _, e := range c.Entries() {
		ip, network, err := net.ParseCIDR(e.IPNetwork)
		if err != nil {
			ip = net.ParseIP(e.IPNetwork)
		} else {
			ip = network.IP
		}
		if ip != nil && !ip.IsLoopback() {
			return true, nil
		}
	}
	return false, nil
}

// requireAdminWhitelist fails, with instructions, unless the operator has
// whitelisted where they manage this server from.
func requireAdminWhitelist(observe bool) error {
	if observe {
		return nil
	}
	ok, err := hasAdminWhitelist()
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	printError("Whitelist the computers you manage this server from before starting TarPit.pro.")
	fmt.Println()
	fmt.Println("  TarPit.pro bans every address that connects to a decoy port, yours included.")
	fmt.Println("  A banned address cannot reach SSH or Remote Desktop on this server either, so")
	fmt.Println("  without a whitelist one test from your own computer locks you out.")
	fmt.Println()
	fmt.Println("  Add your home, office and VPN addresses (comma separated, CIDR ranges allowed):")
	fmt.Printf("    %s\n", cyan(sudoPrefix()+" whitelist add 203.0.113.7,198.51.100.0/24"))
	if ip := operatorAddress(); ip != "" {
		fmt.Println()
		fmt.Printf("  You are connected from %s.\n", bold(ip))
	}
	fmt.Println()
	fmt.Printf("  To record attacks without ever touching this server's firewall instead, run\n  %s.\n", cyan("tarpit-pro start --observe"))
	fmt.Println()
	return errNoAdminWhitelist
}

// sudoPrefix is how the help text spells the command on this platform.
func sudoPrefix() string {
	if runtime.GOOS == "windows" {
		return `.\tarpit-pro.exe`
	}
	return "sudo tarpit-pro"
}

// operatorAddress makes a best-effort guess at the address of the person at
// the keyboard, for the hint above. sshd sets SSH_CONNECTION for the login
// shell; sudo usually strips it, in which case `who -m` reads the same
// remote host from utmp. A wrong guess costs nothing, because the operator
// still types the addresses themselves.
func operatorAddress() string {
	for _, v := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if f := strings.Fields(os.Getenv(v)); len(f) > 0 && net.ParseIP(f[0]) != nil {
			return f[0]
		}
	}
	if runtime.GOOS == "windows" {
		return ""
	}
	out, err := exec.Command("who", "-m").Output()
	if err != nil {
		return ""
	}
	s := string(out)
	if i, j := strings.LastIndexByte(s, '('), strings.LastIndexByte(s, ')'); i >= 0 && j > i {
		if host := s[i+1 : j]; net.ParseIP(host) != nil {
			return host
		}
	}
	return ""
}

// splitAddressList turns "a,b c" and repeated arguments into one list, so
// `whitelist add` and `init --whitelist` accept addresses either way.
func splitAddressList(args []string) []string {
	var out []string
	for _, a := range args {
		for _, f := range strings.FieldsFunc(a, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			out = append(out, f)
		}
	}
	return out
}

// addToWhitelist validates every address first and saves only if all are
// valid, so a typo in the third address does not leave the first two
// half-applied.
func addToWhitelist(addrs []string, reason string) (added []string, err error) {
	if len(addrs) == 0 {
		return nil, errors.New("no address given")
	}
	networks := make([]string, 0, len(addrs))
	for _, a := range addrs {
		n, err := whitelist.Normalize(a)
		if err != nil {
			return nil, err
		}
		networks = append(networks, n)
	}
	c, err := loadLocalWhitelist()
	if err != nil {
		return nil, err
	}
	for _, n := range networks {
		if c.Add(whitelist.Entry{IPNetwork: n, Description: reason}) {
			added = append(added, n)
		} else {
			fmt.Printf("%s is already whitelisted\n", n)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	if err := c.Save(); err != nil {
		return nil, fmt.Errorf("failed to save the whitelist: %w", err)
	}
	return added, nil
}
