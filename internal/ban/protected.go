package ban

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// fallbackInfrastructureIPs are the public addresses of TarPit.pro's API and
// receiver servers, compiled into the binary. The authoritative list comes
// from the API at runtime; this copy is the safety net for the very first
// start, when the API may be unreachable and no cached list exists yet. It
// is always honoured in addition to the fetched list, so a fetch that
// returns an incomplete list cannot remove the protection.
var fallbackInfrastructureIPs = []string{
	"138.201.251.39",
	"5.75.164.45",
	"178.156.223.4",
	"5.223.63.21",
}

// ProtectedIPs is the list of TarPit.pro infrastructure addresses that must
// never be banned, plus loopback, which is always protected.
//
// Banning one of these would cut the agent off from the servers that deliver
// its configuration, fleet bans and commands. The unban could then never
// arrive, so the mistake would be permanent until someone logged in to the
// host. A source address is easy to spoof for a probe, which makes this a
// real risk rather than a theoretical one.
//
// Entries may be single addresses or CIDR networks. The list is refreshed
// from the API and cached on disk so it is available at the next start
// before the network is.
type ProtectedIPs struct {
	ips       map[string]bool // Fast lookup for exact IPs
	mu        sync.RWMutex
	cachePath string
}

// NewProtectedIPs creates a new ProtectedIPs manager.
// If cachePath is empty, no persistence is used.
func NewProtectedIPs(cachePath string) *ProtectedIPs {
	p := &ProtectedIPs{
		ips:       make(map[string]bool),
		cachePath: cachePath,
	}
	return p
}

// Load loads protected IPs from the disk cache.
// Returns nil if cache doesn't exist (first run).
func (p *ProtectedIPs) Load() error {
	if p.cachePath == "" {
		return nil
	}

	data, err := os.ReadFile(p.cachePath)
	if os.IsNotExist(err) {
		return nil // First run, no cache yet
	}
	if err != nil {
		return err
	}

	var ips []string
	if err := json.Unmarshal(data, &ips); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ip := range ips {
		p.ips[ip] = true
	}

	return nil
}

// Save persists the fetched list to disk. The file is not secret (these are
// public addresses), hence the world-readable mode.
func (p *ProtectedIPs) Save() error {
	if p.cachePath == "" {
		return nil
	}

	p.mu.RLock()
	ips := make([]string, 0, len(p.ips))
	for ip := range p.ips {
		ips = append(ips, ip)
	}
	p.mu.RUnlock()

	data, err := json.Marshal(ips)
	if err != nil {
		return err
	}

	// Ensure directory exists
	dir := filepath.Dir(p.cachePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	return os.WriteFile(p.cachePath, data, 0644)
}

// Update replaces the fetched list with ips. The compiled-in fallback and
// loopback stay protected regardless of what the list contains.
func (p *ProtectedIPs) Update(ips []string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Clear existing infrastructure IPs
	p.ips = make(map[string]bool)

	// Add new IPs
	for _, ip := range ips {
		p.ips[ip] = true
	}
}

// IsProtected reports whether ip must never be banned: loopback
// (127.0.0.0/8, ::1), the compiled-in fallback list or an entry of the
// fetched list.
//
// Comparison is by parsed address, not by string, so alternate spellings of the
// same address (IPv4-mapped IPv6, leading zeros, case) cannot slip past.
func (p *ProtectedIPs) IsProtected(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || isFallbackInfrastructure(ip.String()) {
		return true
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	for entry := range p.ips {
		if ipMatches(ip, entry) {
			return true
		}
	}
	return false
}

// isFallbackInfrastructure reports whether ipStr is loopback or one of the
// compiled-in infrastructure addresses. It needs no ProtectedIPs instance, so
// the Manager can use it before one is installed and the Windows backend can
// use it as an independent check.
func isFallbackInfrastructure(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, fip := range fallbackInfrastructureIPs {
		if ip.Equal(net.ParseIP(fip)) {
			return true
		}
	}
	return false
}

// ipMatches compares ip with a list entry that is either one address or a
// CIDR network. A malformed entry matches nothing.
func ipMatches(ip net.IP, entry string) bool {
	if strings.Contains(entry, "/") {
		_, n, err := net.ParseCIDR(entry)
		return err == nil && n.Contains(ip)
	}
	return ip.Equal(net.ParseIP(entry))
}

// List returns all currently protected infrastructure IPs (not including localhost).
func (p *ProtectedIPs) List() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	ips := make([]string, 0, len(p.ips))
	for ip := range p.ips {
		ips = append(ips, ip)
	}
	return ips
}

// Infrastructure returns the fetched infrastructure IPs plus the built-in
// fallback, which still applies when the API was never reachable.
func (p *ProtectedIPs) Infrastructure() []string {
	ips := p.List()
	return append(ips, fallbackInfrastructureIPs...)
}

// Count returns the number of protected infrastructure IPs.
func (p *ProtectedIPs) Count() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.ips)
}

// infrastructureResponse is the body of GET /v1/agent/infrastructure.
type infrastructureResponse struct {
	ProtectedIPs []string `json:"protected_ips"`
}

// FetchFromAPI replaces the list with the one served by the TarPit.pro API.
// The endpoint needs no credentials, so the list can be fetched before the
// agent is registered. On any error the current list is kept.
func (p *ProtectedIPs) FetchFromAPI(ctx context.Context, apiURL string) error {
	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	url := apiURL + "/v1/agent/infrastructure"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch infrastructure IPs: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("API returned status %d", resp.StatusCode)
	}

	var result infrastructureResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}

	p.Update(result.ProtectedIPs)
	return nil
}

// FetchAndCache fetches the list and, only if that succeeded, saves it, so a
// failed fetch never overwrites a good cache.
func (p *ProtectedIPs) FetchAndCache(ctx context.Context, apiURL string) error {
	if err := p.FetchFromAPI(ctx, apiURL); err != nil {
		return err
	}
	return p.Save()
}

// LoadOrFetch makes a list available as early as possible. With a cached
// list it returns at once and refreshes in the background, so agent startup
// never waits on the network. Without one it fetches synchronously, because
// starting to ban before the list is known is exactly the situation this
// type exists to prevent (the compiled-in fallback still applies if that
// fetch fails).
func (p *ProtectedIPs) LoadOrFetch(ctx context.Context, apiURL string) error {
	// Try to load from cache first
	if err := p.Load(); err == nil && p.Count() > 0 {
		// Cache exists, refresh in background
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = p.FetchAndCache(bgCtx, apiURL)
		}()
		return nil
	}

	// No cache or empty, must fetch synchronously
	return p.FetchAndCache(ctx, apiURL)
}
