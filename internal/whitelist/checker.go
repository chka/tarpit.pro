package whitelist

import (
	"net"
	"sync"
)

// Entry is one whitelist entry: an address or CIDR network with a note
// saying why it is trusted. The JSON names match the platform API and
// whitelist.json.
type Entry struct {
	IPNetwork   string `json:"ip_network"`
	Description string `json:"description"`
}

// Checker answers "is this address trusted?" for one list. entries keeps the
// text as given, networks the parsed form used for matching. Update keeps
// entries that do not parse in entries (so List shows what the source sent),
// but they get no network and never match; Add and AddEntries drop them.
type Checker struct {
	entries  []Entry
	networks []*net.IPNet
	mu       sync.RWMutex
}

// DefaultWhitelistEntries are the loopback addresses, trusted on every host
// because local services and health checks connect from them.
var DefaultWhitelistEntries = []Entry{
	{IPNetwork: "127.0.0.1", Description: "localhost (IPv4) - internal services"},
	{IPNetwork: "::1", Description: "localhost (IPv6) - internal services"},
}

// NewChecker creates a checker that trusts only the loopback addresses.
func NewChecker() *Checker {
	c := &Checker{
		entries:  make([]Entry, 0),
		networks: make([]*net.IPNet, 0),
	}

	// Loopback traffic is the host talking to itself (a reverse proxy in
	// front of a local service, health checks); treating it as an attack
	// would break the host rather than stop anyone.
	c.Update(DefaultWhitelistEntries)

	return c
}

// Update replaces the whole list. The platform always sends its complete
// whitelist, so replacing rather than merging is what makes a deletion in the
// dashboard take effect. The caller is responsible for including
// DefaultWhitelistEntries if loopback should stay listed; package ban
// protects loopback regardless.
func (c *Checker) Update(entries []Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries = entries
	c.networks = make([]*net.IPNet, 0, len(entries))

	for _, entry := range entries {
		// Try to parse as CIDR
		_, network, err := net.ParseCIDR(entry.IPNetwork)
		if err != nil {
			// Try to parse as single IP
			ip := net.ParseIP(entry.IPNetwork)
			if ip != nil {
				// Convert to /32 or /128 CIDR
				if ip.To4() != nil {
					_, network, _ = net.ParseCIDR(entry.IPNetwork + "/32")
				} else {
					_, network, _ = net.ParseCIDR(entry.IPNetwork + "/128")
				}
			}
		}

		if network != nil {
			c.networks = append(c.networks, network)
		}
	}

	return nil
}

// Add appends one entry. An entry that does not parse is ignored.
func (c *Checker) Add(entry Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Parse network
	_, network, err := net.ParseCIDR(entry.IPNetwork)
	if err != nil {
		ip := net.ParseIP(entry.IPNetwork)
		if ip != nil {
			if ip.To4() != nil {
				_, network, _ = net.ParseCIDR(entry.IPNetwork + "/32")
			} else {
				_, network, _ = net.ParseCIDR(entry.IPNetwork + "/128")
			}
		}
	}

	if network != nil {
		c.entries = append(c.entries, entry)
		c.networks = append(c.networks, network)
	}

	return nil
}

// Remove deletes the first entry whose text equals ipNetwork exactly.
func (c *Checker) Remove(ipNetwork string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for i, entry := range c.entries {
		if entry.IPNetwork == ipNetwork {
			c.entries = append(c.entries[:i], c.entries[i+1:]...)
			c.networks = append(c.networks[:i], c.networks[i+1:]...)
			return
		}
	}
}

// IsWhitelisted reports whether ipStr lies in any listed network. A string
// that is not an address is never whitelisted.
func (c *Checker) IsWhitelisted(ipStr string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	for _, network := range c.networks {
		if network.Contains(ip) {
			return true
		}
	}

	return false
}

// List returns a copy of the entries, safe to use after the lock is released.
func (c *Checker) List() []Entry {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entries := make([]Entry, len(c.entries))
	copy(entries, c.entries)
	return entries
}

// Count returns the number of entries.
func (c *Checker) Count() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// AddEntries merges entries into the list and returns how many it added. An
// entry whose text is already present is skipped. Duplicates are detected by
// text, so the same network written two ways is stored twice; that costs one
// extra comparison per lookup and nothing else.
func (c *Checker) AddEntries(entries []Entry) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Build a set of existing IP networks
	existing := make(map[string]bool)
	for _, e := range c.entries {
		existing[e.IPNetwork] = true
	}

	added := 0
	for _, entry := range entries {
		// Skip duplicates
		if existing[entry.IPNetwork] {
			continue
		}

		// Parse network
		_, network, err := net.ParseCIDR(entry.IPNetwork)
		if err != nil {
			ip := net.ParseIP(entry.IPNetwork)
			if ip != nil {
				if ip.To4() != nil {
					_, network, _ = net.ParseCIDR(entry.IPNetwork + "/32")
				} else {
					_, network, _ = net.ParseCIDR(entry.IPNetwork + "/128")
				}
			}
		}

		if network != nil {
			c.entries = append(c.entries, entry)
			c.networks = append(c.networks, network)
			existing[entry.IPNetwork] = true
			added++
		}
	}

	return added
}
