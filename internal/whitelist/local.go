package whitelist

import (
	"fmt"
	"net"
	"strings"
)

// This file holds the helpers behind "tarpit-pro whitelist add|remove",
// which edit the server's own whitelist.json.

// Normalize returns the canonical form of an IP address or CIDR network as
// the whitelist stores it: a bare address for a single host, the network
// address with its prefix for a range ("10.1.2.3/8" becomes "10.0.0.0/8").
// A canonical form makes duplicate detection and removal by text reliable.
// A /0 network is refused because it would trust every address; an operator
// who wants a server that never bans has observe mode for that.
func Normalize(s string) (string, error) {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
		return ip.String(), nil
	}
	_, network, err := net.ParseCIDR(s)
	if err != nil {
		return "", fmt.Errorf("%q is not an IP address or CIDR network", s)
	}
	if ones, _ := network.Mask.Size(); ones == 0 {
		return "", fmt.Errorf("%s would whitelist every address and disable banning; use 'tarpit-pro start --observe' to stop this server banning instead", s)
	}
	ones, bits := network.Mask.Size()
	if bits == 32 && ones == 32 || bits == 128 && ones == 128 {
		return network.IP.String(), nil
	}
	return network.String(), nil
}

// Add stores entry unless its network is already listed, and reports whether
// it did. The caller saves the cache afterwards.
func (c *Cache) Add(entry Entry) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		if e.IPNetwork == entry.IPNetwork {
			return false
		}
	}
	c.entries = append(c.entries, entry)
	return true
}

// Remove drops the entry for network and reports whether there was one. The
// caller saves the cache afterwards.
func (c *Cache) Remove(network string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, e := range c.entries {
		if e.IPNetwork == network {
			c.entries = append(c.entries[:i], c.entries[i+1:]...)
			return true
		}
	}
	return false
}
