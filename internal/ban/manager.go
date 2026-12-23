package ban

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Standard ban durations shared by the callers that apply platform bans.
// "Permanent" is deliberately finite: every entry eventually expires, so an
// address that is later reassigned to an innocent party is not blocked
// forever.
const (
	DurationDefault    = 24 * time.Hour       // when no duration is configured
	DurationThreatFeed = 7 * 24 * time.Hour   // 7 days for threat feed bans
	DurationPermanent  = 365 * 24 * time.Hour // 1 year for permanent/AI bans
)

// Manager is the single point through which the agent creates and lifts
// bans. It owns the policy (validation, protection, disabled modes) and
// delegates the mechanism to a Backend.
//
// mu guards duration, allowlist and bansDisabled, and it is also held across
// each backend call plus the matching cache update, so a ban, an unban and
// an expiry for the same address reach the firewall and the cache in the
// same order.
type Manager struct {
	backend      Backend
	cache        *Cache
	duration     time.Duration
	protectedIPs *ProtectedIPs
	allowlist    func(ip string) bool
	bansDisabled bool
	mu           sync.RWMutex

	mazeUnsupported sync.Once
	// mazeMu serialises maze enable/disable without holding mu through the
	// slow ufw and firewalld calls, which would stall bans.
	mazeMu     sync.Mutex
	mazeOpened mazeHostPorts
	mazeExempt mazeExemptList
}

// SetBansDisabled turns every ban path into a no-op, including fleet bans and
// bans restored from the cache, for honey collector and observe servers.
func (m *Manager) SetBansDisabled(on bool) {
	m.mu.Lock()
	m.bansDisabled = on
	m.mu.Unlock()
}

// BansDisabled reports whether SetBansDisabled is in effect.
func (m *Manager) BansDisabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bansDisabled
}

// Backend is one operating system firewall seen as a set of single-address
// drop rules. Backends receive addresses already normalised by
// NormalizeBanIP and make no policy decisions of their own. The Manager
// checks its cache before calling Ban, and RestoreBans calls IsBanned first,
// because not every backend is idempotent: iptables and netsh would happily
// add a second identical rule.
type Backend interface {
	Ban(ip string, duration time.Duration, reason string) error
	Unban(ip string) error
	IsBanned(ip string) (bool, error)
	ListBanned() ([]string, error)
}

// orDefault keeps an unset duration from reaching a backend, where zero means
// a ban that never expires.
func orDefault(d time.Duration) time.Duration {
	if d <= 0 {
		return DurationDefault
	}
	return d
}

// NewManager creates a new ban manager with default backend for the OS
func NewManager(duration time.Duration) *Manager {
	return NewManagerWithBackend(duration, "")
}

// NewManagerOn runs a manager on the given backend, for callers that test
// what they ban without touching a real firewall.
func NewManagerOn(duration time.Duration, b Backend, dataDir string) *Manager {
	return &Manager{cache: NewCacheWithPath(dataDir), duration: duration, backend: b}
}

// NewManagerWithBackend creates a new ban manager with a specific backend
// backend options: "iptables", "fail2ban", "nftables" (Linux), "pfctl" (macOS), "netsh" (Windows)
// Empty string uses the default for the OS
func NewManagerWithBackend(duration time.Duration, backend string) *Manager {
	return NewManagerWithDataDir(duration, backend, "")
}

// NewManagerWithDataDir creates a ban manager whose cache persists to
// bans.json in dataDir. An empty dataDir keeps the cache in memory only,
// which is what the CLI uses: the file belongs to the agent process.
//
// Construction reconciles three views of the ban list: the persisted cache,
// the entries in it that expired while the agent was down and the rules
// actually present in the firewall. Protection is not configured yet at this
// point, so only loopback and the compiled-in infrastructure list are
// honoured here; RestoreBans, called after SetProtectedIPs and SetAllowlist,
// applies the full set.
func NewManagerWithDataDir(duration time.Duration, backend string, dataDir string) *Manager {
	m := &Manager{
		cache:        NewCacheWithPath(dataDir),
		duration:     orDefault(duration),
		protectedIPs: nil, // Set via SetProtectedIPs
	}

	// Select backend based on OS and config
	switch runtime.GOOS {
	case "linux":
		m.backend = selectLinuxBackend(backend)
	case "darwin":
		m.backend = NewPfctlBackend()
	case "windows":
		m.backend = NewWindowsFirewallBackend()
	default:
		m.backend = NewNoopBackend()
	}

	// Rules whose persisted ban ran out while the agent was down must not be
	// re-cached with a fresh duration by loadExistingBans. Their removal runs
	// in the background because netsh takes seconds per rule.
	expired := m.cache.TakeExpiredOnLoad()
	m.cache.SetExpireHandler(m.unbanExpired)

	// Load existing bans from backend into cache (only for IPs not already loaded from disk)
	m.loadExistingBans(expired)
	go m.unbanExpired(expired)

	return m
}

// nativeExpiry is implemented by backends whose firewall entries carry their
// own timeout (nftables set timeouts, fail2ban bantime). For those the
// kernel or fail2ban removes the entry, and an Unban from the agent would be
// redundant work.
type nativeExpiry interface {
	expiresNatively()
}

// unbanExpired removes firewall rules for bans whose cache entry has expired.
// iptables, pf and Windows rules have no timeout of their own and would
// otherwise stay forever.
//
// The cache is re-checked under the lock for each address because a new ban
// may have been issued for it between the expiry sweep and this call; that
// newer ban must keep its rule.
func (m *Manager) unbanExpired(ips []string) {
	if len(ips) == 0 {
		return
	}
	if _, ok := m.backend.(nativeExpiry); ok {
		return
	}
	for _, ip := range ips {
		m.mu.Lock()
		if !m.cache.IsBanned(ip) {
			if err := m.backend.Unban(ip); err != nil {
				log.Printf("Failed to remove expired ban for %s: %v", ip, err)
			}
		}
		m.mu.Unlock()
	}
}

// NormalizeBanIP accepts exactly one unicast IP address and returns its
// canonical form. Ranges, CIDRs and keywords such as "any" are rejected
// because some backends (netsh, pf) would interpret them as whole networks.
func NormalizeBanIP(s string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return "", fmt.Errorf("invalid IP address: %q", s)
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return "", fmt.Errorf("refusing to ban non-unicast address %s", ip)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), nil
	}
	return ip.String(), nil
}

// sanitizeReason strips control characters so a reason cannot forge extra
// lines in line-oriented sinks such as the fail2ban log, and caps the length
// because the reason is stored in every cache entry and firewall comment.
func sanitizeReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// serverRuleReason marks a ban found in the firewall that the cache did not
// know.
const serverRuleReason = "Server rule"

// loadExistingBans adopts rules already present in the firewall into the
// cache, so they are listed, counted and expired like the agent's own. This
// covers a lost or deleted bans.json and rules added by hand to the agent's
// chain or set. Entries already in the cache keep their recorded reason and
// expiry; adopted ones get the default duration because the firewall does
// not record when they were made. Addresses in expired are skipped because
// their rule is about to be removed, and protected addresses are unbanned on
// sight to repair a ban made before they became protected.
func (m *Manager) loadExistingBans(expired []string) {
	ips, err := m.backend.ListBanned()
	if err != nil {
		return
	}
	skip := make(map[string]bool, len(expired))
	for _, ip := range expired {
		skip[ip] = true
	}

	for _, ip := range ips {
		if _, err := NormalizeBanIP(ip); err != nil || skip[ip] {
			continue
		}
		// Auto-unban any protected IPs (cleanup from previous misconfiguration)
		if m.isProtected(ip) {
			_ = m.backend.Unban(ip)
			continue
		}
		// Skip if already loaded from persisted cache (has proper reason)
		if m.cache.IsBanned(ip) {
			continue
		}
		m.cache.AddWithReason(ip, m.Duration(), serverRuleReason)
	}
}

// RestoreBans re-applies every unexpired cached ban to the firewall, with the
// time it has left rather than a fresh duration, and returns how many rules
// it created. Firewall state is usually lost on reboot while bans.json is
// not, so this is what makes bans outlive a restart.
//
// Call it after SetProtectedIPs and SetAllowlist, so whitelisted entries are
// lifted from the firewall instead of restored. On Windows each netsh call
// takes seconds and the agent runs this in the background, so the loop does
// not hold the lock for the whole pass.
func (m *Manager) RestoreBans() int {
	// With bans off (a collector) only its own flood bans come back.
	floodOnly := m.BansDisabled()
	entries := m.cache.List()
	restored := 0
	// Listed once: asking the backend per address re-reads the whole set.
	present := map[string]bool{}
	if ips, err := m.backend.ListBanned(); err == nil {
		for _, ip := range ips {
			if n, err := NormalizeBanIP(ip); err == nil {
				present[n] = true
			}
		}
	}

	for _, entry := range entries {
		if _, err := NormalizeBanIP(entry.IP); err != nil {
			m.cache.Remove(entry.IP)
			continue
		}
		// An address protected or whitelisted since it was banned may still
		// have its rule in the firewall (the agent restarted without a
		// reboot): lift it there too, not only from the cache.
		if m.isProtected(entry.IP) {
			m.mu.Lock()
			if err := m.backend.Unban(entry.IP); err != nil {
				log.Printf("Failed to lift restored ban on protected %s: %v", entry.IP, err)
			}
			m.cache.Remove(entry.IP)
			m.mu.Unlock()
			continue
		}
		if floodOnly && !isFlood(entry.Reason) {
			continue
		}

		// Calculate remaining duration
		remaining := time.Until(entry.ExpiresAt)
		if remaining <= 0 {
			continue
		}

		// The rule may have survived (no reboot, or a backend whose state
		// persists); adding it again would duplicate it on iptables and
		// Windows.
		if present[entry.IP] {
			continue
		}

		// Restore to backend
		if err := m.backend.Ban(entry.IP, remaining, entry.Reason); err == nil {
			restored++
		}
	}

	return restored
}

// selectLinuxBackend returns the backend named in the configuration or, when
// none is named, nftables if the nft tool runs and iptables otherwise.
// nftables is preferred because a set lookup costs the same for one ban or
// ten thousand and its elements expire natively, whereas iptables walks one
// rule per banned address.
func selectLinuxBackend(backend string) Backend {
	switch backend {
	case "iptables":
		return NewIptablesBackend()
	case "fail2ban":
		return NewFail2banBackend()
	case "nftables":
		return NewNftablesBackend()
	default:
		// Auto-detect: prefer nftables if available (Ubuntu 20.04+, Debian 10+, RHEL 8+)
		if isNftablesAvailable() {
			return NewNftablesBackend()
		}
		return NewIptablesBackend()
	}
}

// isNftablesAvailable reports whether the nft tool runs. It does not prove
// the kernel side works; a failure there surfaces on the first Ban.
func isNftablesAvailable() bool {
	cmd := exec.Command("nft", "--version")
	return cmd.Run() == nil
}

// isLocalhost checks if an IP is localhost (127.0.0.1 or ::1)
func isLocalhost(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// SetProtectedIPs installs the live list of TarPit.pro infrastructure
// addresses. Until it is called the compiled-in fallback list applies.
func (m *Manager) SetProtectedIPs(p *ProtectedIPs) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.protectedIPs = p
}

// SetAllowlist makes every address for which allowed reports true unbannable,
// the same as protected infrastructure: the operator's whitelist.
func (m *Manager) SetAllowlist(allowed func(ip string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowlist = allowed
}

// UnbanMatching lifts every cached ban on an address match accepts, for
// addresses whitelisted after they were banned. It returns how many it lifted.
// It walks a snapshot of the cache and takes the lock once per address
// through Unban, so new bans are not held up for the whole pass.
func (m *Manager) UnbanMatching(match func(ip string) bool) int {
	lifted := 0
	for _, e := range m.cache.List() {
		if match(e.IP) && m.Unban(e.IP) == nil {
			lifted++
		}
	}
	return lifted
}

// IsProtected reports whether ip may never be banned, so a caller can say
// why a requested ban did nothing.
func (m *Manager) IsProtected(ip string) bool { return m.isProtected(ip) }

// isProtected reports whether ip must never be banned: loopback,
// TarPit.pro infrastructure or the operator's whitelist. The allowlist
// function is copied out under the read lock and called without it, so a
// whitelist lookup, which takes the whitelist's own locks, never runs while
// m.mu is held.
func (m *Manager) isProtected(ip string) bool {
	// Always check localhost first (no lock needed)
	if isLocalhost(ip) {
		return true
	}
	m.mu.RLock()
	allowed := m.allowlist
	m.mu.RUnlock()
	if allowed != nil && allowed(ip) {
		return true
	}
	if m.protectedIPs != nil {
		return m.protectedIPs.IsProtected(ip)
	}
	return isFallbackInfrastructure(ip)
}

// Ban bans ip for the configured default duration.
func (m *Manager) Ban(ip string, reason string) error {
	m.mu.RLock()
	duration := m.duration
	m.mu.RUnlock()
	return m.BanWithDuration(ip, duration, reason)
}

// BanWithDuration bans ip for duration. It returns nil without banning for a
// protected address or when bans are disabled, so callers that apply bulk
// lists (fleet bans, the threat feed) do not count those as failures.
func (m *Manager) BanWithDuration(ip string, duration time.Duration, reason string) error {
	return m.ban(ip, duration, reason, false)
}

// FloodReason prefixes every collector flood ban, so restarts can tell
// them from the bans a collector must drop.
const FloodReason = "TarPit.pro collector flood"

func isFlood(reason string) bool { return strings.HasPrefix(reason, FloodReason) }

// LocalWebReasonPrefix starts the reason of a web tripwire local ban.
const LocalWebReasonPrefix = "TarPit.pro web tripwire (local)"

// BannedFor returns the reason ip is banned for, if it is.
func (m *Manager) BannedFor(ip string) (string, bool) {
	ip, err := NormalizeBanIP(ip)
	if err != nil {
		return "", false
	}
	e, ok := m.cache.GetEntry(ip)
	return e.Reason, ok
}

// UnbanIfReason lifts ip's ban only when it is banned for exactly reason
// and not permanently: a deny rule's undo must never lift a ban something
// else put there. It reports whether it lifted one.
func (m *Manager) UnbanIfReason(ip, reason string) (bool, error) {
	ip, err := NormalizeBanIP(ip)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.cache.GetEntry(ip)
	if !ok || e.Reason != reason || e.ExpiresAt.Sub(e.BannedAt) >= DurationPermanent {
		return false, nil
	}
	if err := m.backend.Unban(ip); err != nil {
		return false, err
	}
	m.cache.Remove(ip)
	return true, nil
}

// BanFlood bans a source that floods a collector even though collector bans
// are otherwise off: the collector stays open to everyone else.
func (m *Manager) BanFlood(ip string, duration time.Duration, reason string) error {
	return m.ban(ip, duration, reason, true)
}

// ban is the common path for every kind of ban. The order of the checks is
// deliberate: normalisation first, so every later check and the cache key
// see the canonical form; protection next, before the lock is taken, because
// it calls into the whitelist; then, under the lock, the disabled check, the
// duplicate check and finally the backend call followed by the cache insert.
// The cache is written only after the firewall accepted the rule, so it never
// claims a ban that is not enforced.
func (m *Manager) ban(ip string, duration time.Duration, reason string, flood bool) error {
	ip, err := NormalizeBanIP(ip)
	if err != nil {
		return err
	}
	// NEVER ban protected IPs (localhost + infrastructure)
	if m.isProtected(ip) {
		return nil
	}
	reason = sanitizeReason(reason)
	duration = orDefault(duration)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.bansDisabled && !flood {
		return nil
	}

	// An existing ban keeps its original expiry: a repeat offence does not
	// extend it, and the backend is spared a call that would duplicate the
	// rule on iptables or Windows. A web tripwire local ban is a day's
	// probation: a longer ban arriving for the same address (a fleet ban, an
	// everywhere detection) replaces it instead of being lost to it.
	if e, ok := m.cache.GetEntry(ip); ok {
		if !strings.HasPrefix(e.Reason, LocalWebReasonPrefix) || !time.Now().Add(duration).After(e.ExpiresAt) {
			return nil
		}
		if err := m.backend.Unban(ip); err != nil {
			return err
		}
		m.cache.Remove(ip)
	}

	// Ban via backend
	if err := m.backend.Ban(ip, duration, reason); err != nil {
		return err
	}

	// Add to cache with reason
	m.cache.AddWithReason(ip, duration, reason)

	return nil
}

// Unban lifts the ban on ip in the firewall and then forgets it. If the
// backend fails the cache entry is kept, so the ban is still listed and the
// expiry sweep will try again.
func (m *Manager) Unban(ip string) error {
	ip, err := NormalizeBanIP(ip)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Remove from backend
	if err := m.backend.Unban(ip); err != nil {
		return err
	}

	// Remove from cache
	m.cache.Remove(ip)

	return nil
}

// Flush saves the ban cache now instead of at the next minute tick. Call it
// at shutdown and after operator-initiated unbans; the package documentation
// explains why.
func (m *Manager) Flush() error { return m.cache.Flush() }

// ClearAll lifts every ban the backend reports and returns how many it
// removed. It works from the firewall's list, not the cache, so it also
// clears rules the cache never knew about.
func (m *Manager) ClearAll() (int, error) { return m.clear(false) }

// ClearAllButFloods removes every ban except a collector's flood bans, so a
// restart does not let a looping source back in.
func (m *Manager) ClearAllButFloods() (int, error) { return m.clear(true) }

func (m *Manager) clear(keepFloods bool) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Get all banned IPs
	ips, err := m.backend.ListBanned()
	if err != nil {
		return 0, err
	}

	cleared := 0
	for _, ip := range ips {
		if keepFloods {
			if e, ok := m.cache.GetEntry(ip); ok && isFlood(e.Reason) {
				continue
			}
		}
		if err := m.backend.Unban(ip); err != nil {
			continue
		}
		m.cache.Remove(ip)
		cleared++
	}

	return cleared, nil
}

// IsBanned reports whether the cache holds an unexpired ban for ip. It does
// not query the firewall; use ListBannedFromBackendWithInfo when another
// process may have changed the firewall.
func (m *Manager) IsBanned(ip string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cache.IsBanned(ip)
}

// ListBanned returns the addresses the firewall backend currently blocks.
func (m *Manager) ListBanned() ([]string, error) {
	return m.backend.ListBanned()
}

// ListBannedWithInfo returns the cached bans with reason and expiry. It is
// cheap but reflects only what this process knows.
func (m *Manager) ListBannedWithInfo() []BanEntry {
	return m.cache.List()
}

// ListBannedFromBackendWithInfo returns the authoritative list of banned IPs
// from the firewall backend, enriched with metadata from cache where available.
// This is preferred when you need accurate ban state (e.g., after external CLI changes).
func (m *Manager) ListBannedFromBackendWithInfo() ([]BanEntry, error) {
	// Get authoritative list from backend (iptables/nftables/etc)
	ips, err := m.backend.ListBanned()
	if err != nil {
		return nil, err
	}

	entries := make([]BanEntry, 0, len(ips))
	now := time.Now()

	for _, ip := range ips {
		// Try to get cached metadata for this IP
		if cached, found := m.cache.GetEntry(ip); found {
			entries = append(entries, cached)
		} else {
			// IP is banned but not in our cache (banned externally or cache was cleared)
			// Create a placeholder entry with reasonable defaults
			entries = append(entries, BanEntry{
				IP:        ip,
				Reason:    "TarPit.pro honeypot",
				BannedAt:  now,                           // Unknown, use current time
				ExpiresAt: now.Add(24 * 365 * time.Hour), // Unknown, assume long duration
			})
		}
	}

	return entries, nil
}

// BannedCount returns the number of cached bans, including any that have
// expired but not yet been swept (at most a minute old).
func (m *Manager) BannedCount() int64 {
	return m.cache.Count()
}

// SetDuration updates the default ban duration. Existing bans keep theirs.
func (m *Manager) SetDuration(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.duration = orDefault(d)
}

// Duration is how long a ban lasts when the caller names no duration.
func (m *Manager) Duration() time.Duration {
	if m == nil {
		return DurationDefault
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return orDefault(m.duration)
}

// BackendName returns a short name for the active backend, for status
// output and logs.
func (m *Manager) BackendName() string {
	switch m.backend.(type) {
	case *IptablesBackend:
		return "iptables"
	case *NftablesBackend:
		return "nftables"
	case *PfctlBackend:
		return "pfctl"
	case *WindowsFirewallBackend:
		return "windows"
	case *Fail2banBackend:
		return "fail2ban"
	case *NoopBackend:
		return "none"
	default:
		return "unknown"
	}
}
