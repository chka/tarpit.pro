package whitelist

import (
	"log"
	"net"
	"net/url"
	"strings"
)

// ReceiverWhitelist adds the addresses of the TarPit.pro API and receivers the
// agent talks to into a Checker, so the agent never records its own control
// traffic as an attack. It works from host names, not fixed addresses,
// because the servers behind a name can change; the names are kept so
// RefreshReceivers can resolve them again.
//
// The entries are merged with AddEntries into the platform Checker. A later
// full Update of that Checker replaces them until the next refresh adds them
// back; package ban protects these servers through its own list in the
// meantime.
//
// hostnames is not locked: only WhitelistReceivers and
// WhitelistAdditionalReceivers write it, and they must not run concurrently
// with RefreshReceivers. The agent calls WhitelistReceivers once, at start,
// before the refresh loop runs.
type ReceiverWhitelist struct {
	checker   *Checker
	hostnames []string // Hostnames we're tracking for re-resolution
}

// NewReceiverWhitelist creates a manager that adds entries to checker.
func NewReceiverWhitelist(checker *Checker) *ReceiverWhitelist {
	return &ReceiverWhitelist{
		checker:   checker,
		hostnames: make([]string, 0),
	}
}

// WhitelistReceivers resolves receiver hostnames to IPs and adds them to the whitelist.
// This should be called on agent init/start.
// Parameters:
//   - apiURL: The central API URL (e.g., "https://api.tarpit.pro")
//   - receiverURL: Primary receiver URL (e.g., "https://receiver-eu02.tarpit.pro")
//   - fallbackURL: Secondary receiver URL (may be empty)
func (rw *ReceiverWhitelist) WhitelistReceivers(apiURL, receiverURL, fallbackURL string) {
	var entries []Entry
	rw.hostnames = make([]string, 0)

	// Whitelist central API
	if apiURL != "" {
		if apiEntries := rw.resolveURLToEntries(apiURL, "Central API"); len(apiEntries) > 0 {
			entries = append(entries, apiEntries...)
		}
	}

	// Whitelist primary receiver
	if receiverURL != "" {
		if recvEntries := rw.resolveURLToEntries(receiverURL, "Primary Receiver"); len(recvEntries) > 0 {
			entries = append(entries, recvEntries...)
		}
	}

	// Whitelist fallback/secondary receiver
	if fallbackURL != "" {
		if fbEntries := rw.resolveURLToEntries(fallbackURL, "Secondary Receiver"); len(fbEntries) > 0 {
			entries = append(entries, fbEntries...)
		}
	}

	if len(entries) > 0 {
		added := rw.checker.AddEntries(entries)
		log.Printf("Whitelisted %d receiver/API IPs (resolved from %d hostnames)", added, len(rw.hostnames))

		// Log the whitelisted IPs at startup for transparency
		for _, entry := range entries {
			log.Printf("  - %s (%s)", entry.IPNetwork, entry.Description)
		}
	}
}

// RefreshReceivers re-resolves the tracked host names and adds any new
// addresses. It never removes an address that stopped resolving: a server
// that was trusted a moment ago is not a threat, and a DNS hiccup must not
// turn the agent against its own receivers. Call it periodically, for
// example hourly.
func (rw *ReceiverWhitelist) RefreshReceivers() {
	if len(rw.hostnames) == 0 {
		return
	}

	var entries []Entry
	for _, hostname := range rw.hostnames {
		ips, err := net.LookupIP(hostname)
		if err != nil {
			continue
		}

		for _, ip := range ips {
			// Link-local addresses are only meaningful with a zone and are never
			// where a public server's traffic comes from.
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}

			entries = append(entries, Entry{
				IPNetwork:   ip.String(),
				Description: "Receiver/API: " + hostname,
			})
		}
	}

	if len(entries) > 0 {
		added := rw.checker.AddEntries(entries)
		if added > 0 {
			log.Printf("Refreshed receiver whitelist: %d new IPs added", added)
		}
	}
}

// resolveURLToEntries resolves the host of rawURL to whitelist entries and
// records the host for later refreshes. A host that is already an address
// is used as is.
func (rw *ReceiverWhitelist) resolveURLToEntries(rawURL, description string) []Entry {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		log.Printf("Warning: failed to parse %s URL %s: %v", description, rawURL, err)
		return nil
	}

	hostname := parsedURL.Hostname()
	if hostname == "" {
		return nil
	}

	// Track hostname for future re-resolution
	rw.hostnames = append(rw.hostnames, hostname)

	// Check if it's already an IP address
	if ip := net.ParseIP(hostname); ip != nil {
		return []Entry{{
			IPNetwork:   ip.String(),
			Description: description + ": " + hostname,
		}}
	}

	// Resolve hostname to IPs
	ips, err := net.LookupIP(hostname)
	if err != nil {
		log.Printf("Warning: failed to resolve %s hostname %s: %v", description, hostname, err)
		return nil
	}

	var entries []Entry
	for _, ip := range ips {
		// Skip IPv6 link-local addresses
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}

		entries = append(entries, Entry{
			IPNetwork:   ip.String(),
			Description: description + ": " + hostname,
		})
	}

	return entries
}

// GetHostnames returns the tracked host names.
func (rw *ReceiverWhitelist) GetHostnames() []string {
	return rw.hostnames
}

// WhitelistAdditionalReceivers adds additional receiver URLs to the whitelist.
// Use this when the receiver list is fetched from the platform.
func (rw *ReceiverWhitelist) WhitelistAdditionalReceivers(receiverURLs []string) {
	var entries []Entry

	for _, rawURL := range receiverURLs {
		// Skip empty URLs and duplicates
		if rawURL == "" {
			continue
		}

		// Check if we already have this hostname tracked
		parsedURL, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		hostname := parsedURL.Hostname()

		// Check for duplicate
		found := false
		for _, existing := range rw.hostnames {
			if strings.EqualFold(existing, hostname) {
				found = true
				break
			}
		}
		if found {
			continue
		}

		if recvEntries := rw.resolveURLToEntries(rawURL, "Receiver"); len(recvEntries) > 0 {
			entries = append(entries, recvEntries...)
		}
	}

	if len(entries) > 0 {
		added := rw.checker.AddEntries(entries)
		if added > 0 {
			log.Printf("Added %d additional receiver IPs to whitelist", added)
		}
	}
}
