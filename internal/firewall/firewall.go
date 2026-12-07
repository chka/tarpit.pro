package firewall

import (
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

// chainName is the iptables chain that holds dashboard rules. It is distinct
// from the ban chain (TARPIT-PRO) so each can be flushed and rebuilt without
// disturbing the other.
const (
	chainName = "TARPIT-PRO-FW"
)

// Rule is one firewall rule from the dashboard, seen from this host:
// SourceIP and RemotePort describe the peer, DestinationIP and LocalPort
// this server. Empty or zero fields match anything.
type Rule struct {
	ID            string `json:"id"`
	Action        string `json:"action"`                   // "allow" or "block"
	Protocol      string `json:"protocol"`                 // "tcp", "udp", "all"
	SourceIP      string `json:"source_ip,omitempty"`      // Source IP/CIDR (who connects)
	DestinationIP string `json:"destination_ip,omitempty"` // Destination IP/CIDR (where traffic goes)
	RemotePort    int    `json:"remote_port,omitempty"`
	LocalPort     int    `json:"local_port,omitempty"`
	Comment       string `json:"comment,omitempty"`
	Source        string `json:"source,omitempty"` // "manual", "tarpit-fw", "whitelist"
}

// sameEffect reports whether two rules would produce identical firewall
// entries. Source (where the rule came from) is bookkeeping and ignored, so
// re-applying an unchanged rule costs no firewall calls.
func (r *Rule) sameEffect(o *Rule) bool {
	return r.Action == o.Action && r.Protocol == o.Protocol && r.SourceIP == o.SourceIP &&
		r.DestinationIP == o.DestinationIP && r.RemotePort == o.RemotePort &&
		r.LocalPort == o.LocalPort && r.Comment == o.Comment
}

// Desired is one entry of the platform's full rule set for this server.
type Desired struct {
	Rule    *Rule
	Enabled bool
}

// Result statuses reported to the platform.
const (
	StatusApplied = "applied"
	StatusRemoved = "removed"
	StatusFailed  = "failed"
)

// Result is the outcome of applying or removing one rule.
type Result struct {
	RuleID  string
	Status  string
	Reason  string
	Refused bool
	// Changed is true when this outcome differs from the last one reported
	// for the rule, so periodic reconciles only report what moved.
	Changed bool
}

// RefusedError marks a rule the agent will not apply because it could lock
// the server out or match far more traffic than any sane rule should.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "refused: " + e.Reason }

// Refused lets callers outside this package detect a refusal without
// importing it.
func (e *RefusedError) Refused() bool { return true }

func refuse(format string, args ...interface{}) error {
	return &RefusedError{Reason: fmt.Sprintf(format, args...)}
}

// Manager applies dashboard rules through one backend. mu serialises every
// operation: firewall tools are not safe to drive concurrently (two
// iptables processes race for the xtables lock, and rule numbers shift under
// each other), and the Manager's maps must agree with what the backend did.
type Manager struct {
	mu       sync.Mutex
	rules    map[string]*Rule // id -> rule as last applied by this process
	backend  Backend
	initDone bool
	guard    *Guard

	// seq and pushed let a reconcile skip rules a push changed after the
	// reconcile fetched its desired set; the push is newer and must win.
	seq    uint64
	pushed map[string]uint64

	reported map[string]string // id -> status|reason last reported
}

// Backend interface for platform-specific firewall management. Every backend
// only ever touches rules it tagged itself: the TARPIT-PRO-FW chain and its
// "tarpit-fw:<id>" comments, the pf anchor or the "TarPit-Pro-" netsh names.
type Backend interface {
	Init() error
	AddRule(rule *Rule) error
	RemoveRule(ruleID string) error
	UpdateRule(rule *Rule) error
	// ListRules returns the IDs of the rules the backend currently enforces.
	ListRules() ([]*Rule, error)
	Cleanup() error
	DeduplicateRules() (int, error)
}

// NewManager creates a manager on the backend for the running OS. Platforms
// without one get a NoopBackend that only remembers rules.
func NewManager() *Manager {
	var b Backend
	switch runtime.GOOS {
	case "linux":
		b = NewIptablesBackend()
	case "darwin":
		b = NewPfctlBackend()
	case "windows":
		b = NewNetshBackend()
	default:
		b = NewNoopBackend()
	}
	return NewManagerWithBackend(b)
}

// NewManagerWithBackend creates a manager on an explicit backend.
func NewManagerWithBackend(b Backend) *Manager {
	return &Manager{
		rules:    make(map[string]*Rule),
		backend:  b,
		pushed:   make(map[string]uint64),
		reported: make(map[string]string),
	}
}

// SetGuard installs the self-lockout guard consulted before any rule is
// applied. Without one, only the checks that need no host knowledge (match
// everything, /0, overly wide block sources) are enforced.
func (m *Manager) SetGuard(g *Guard) {
	m.mu.Lock()
	m.guard = g
	m.mu.Unlock()
}

// Init prepares the backend (creates the chain or anchor). It is idempotent
// and also run lazily by the first Apply or Reconcile.
func (m *Manager) Init() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.initLocked()
}

func (m *Manager) initLocked() error {
	if m.initDone {
		return nil
	}
	if err := m.backend.Init(); err != nil {
		return err
	}
	m.initDone = true
	return nil
}

// ruleIDPattern restricts rule IDs to characters that are safe in every
// place an ID is embedded: an iptables comment, a pf label and a netsh rule
// name. It also lets the backends recover IDs from those places with a
// regular expression.
var ruleIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidateRule checks every field that ends up in a firewall command or in
// pf rule text. pf rules are loaded as a text ruleset, so an unvalidated
// newline in any field would inject arbitrary rules. Comments are sanitised
// in place.
func ValidateRule(rule *Rule) error {
	if !ruleIDPattern.MatchString(rule.ID) {
		return fmt.Errorf("invalid rule id %q", rule.ID)
	}
	if rule.Action != "allow" && rule.Action != "block" {
		return fmt.Errorf("invalid action %q", rule.Action)
	}
	switch rule.Protocol {
	case "", "all", "tcp", "udp":
	default:
		return fmt.Errorf("invalid protocol %q", rule.Protocol)
	}
	for _, addr := range []*string{&rule.SourceIP, &rule.DestinationIP} {
		if *addr == "" {
			continue
		}
		canon, err := canonicalAddr(*addr)
		if err != nil {
			return err
		}
		*addr = canon
	}
	if rule.LocalPort < 0 || rule.LocalPort > 65535 || rule.RemotePort < 0 || rule.RemotePort > 65535 {
		return fmt.Errorf("invalid port")
	}
	if _, err := addrFamily(rule); err != nil {
		return err
	}
	rule.Comment = sanitizeRuleComment(rule.Comment)
	return nil
}

// canonicalAddr returns an address or network in canonical form; a network
// is reduced to its base address ("10.1.2.3/8" becomes "10.0.0.0/8"), so two
// spellings of one rule compare equal and the firewall shows what it
// enforces.
func canonicalAddr(s string) (string, error) {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n.String(), nil
	}
	return "", fmt.Errorf("invalid IP or CIDR %q", s)
}

// addrFamily returns 4 or 6 when an address pins the rule to one family, 0
// when the rule has no address and therefore applies to both.
func addrFamily(rule *Rule) (int, error) {
	fam := 0
	for _, a := range []string{rule.SourceIP, rule.DestinationIP} {
		if a == "" {
			continue
		}
		f := 6
		if n := parseNet(a); n != nil && n.IP.To4() != nil {
			f = 4
		}
		if fam != 0 && fam != f {
			return 0, fmt.Errorf("source and destination are different IP families")
		}
		fam = f
	}
	return fam, nil
}

// sanitizeRuleComment removes control characters and double quotes (which
// would end the quoted comment in pf or netsh) and caps the length.
func sanitizeRuleComment(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '"' {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// protocolsFor expands "all" into tcp and udp when the rule matches on a
// port: a port is meaningless without a protocol, and dropping it would widen
// the rule to every port (Windows) or narrow it to TCP only (iptables).
func protocolsFor(rule *Rule) []string {
	if rule.Protocol == "tcp" || rule.Protocol == "udp" {
		return []string{rule.Protocol}
	}
	if rule.LocalPort > 0 || rule.RemotePort > 0 {
		return []string{"tcp", "udp"}
	}
	return []string{""}
}

// Seq returns the push sequence number. Read it before fetching the desired
// set and pass it to Reconcile, which then leaves alone every rule a push
// touched in the meantime.
func (m *Manager) Seq() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seq
}

// notePush records that a push touched id; m.mu must be held.
func (m *Manager) notePush(id string) {
	m.seq++
	m.pushed[id] = m.seq
}

// Apply applies one pushed rule; a disabled rule is removed. The push is
// recorded before the outcome is known, so even a failed push still wins
// over an older reconcile.
func (m *Manager) Apply(rule *Rule, enabled bool) Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !ruleIDPattern.MatchString(rule.ID) {
		return Result{RuleID: rule.ID, Status: StatusFailed, Reason: fmt.Sprintf("invalid rule id %q", rule.ID)}
	}
	m.notePush(rule.ID)
	if !enabled {
		return m.result(rule.ID, m.removeLocked(rule.ID), true)
	}
	return m.result(rule.ID, m.applyLocked(rule), false)
}

// AddRule applies rule as an enabled push.
func (m *Manager) AddRule(rule *Rule) error {
	return m.Apply(rule, true).Err()
}

// UpdateRule applies rule as an enabled push; Apply replaces an existing
// rule with the same ID.
func (m *Manager) UpdateRule(rule *Rule) error {
	return m.Apply(rule, true).Err()
}

// RemoveRule removes the rule with ruleID, recording it as a push.
func (m *Manager) RemoveRule(ruleID string) error {
	if !ruleIDPattern.MatchString(ruleID) {
		return fmt.Errorf("invalid rule id %q", ruleID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.notePush(ruleID)
	return m.removeLocked(ruleID)
}

// Err converts a failed result back into an error; a refusal stays a
// *RefusedError so callers can tell it apart.
func (r Result) Err() error {
	if r.Status != StatusFailed {
		return nil
	}
	if r.Refused {
		return &RefusedError{Reason: r.Reason}
	}
	return errors.New(r.Reason)
}

// result turns an operation's error into a Result and marks whether it
// differs from what was last reported for the rule.
func (m *Manager) result(id string, err error, removal bool) Result {
	r := Result{RuleID: id, Status: StatusApplied}
	if removal {
		r.Status = StatusRemoved
	}
	if err != nil {
		r.Status = StatusFailed
		var ref *RefusedError
		if errors.As(err, &ref) {
			r.Refused = true
			r.Reason = ref.Reason
		} else {
			r.Reason = err.Error()
		}
	}
	r.Changed = m.reported[id] != r.Status+"|"+r.Reason
	return r
}

// MarkReported records that a result reached the platform.
func (m *Manager) MarkReported(r Result) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reported[r.RuleID] = r.Status + "|" + r.Reason
}

// applyLocked validates, guards and applies one rule; m.mu must be held.
// Validation runs first because it canonicalises the addresses the guard
// then reasons about. An unchanged rule makes no backend call.
func (m *Manager) applyLocked(rule *Rule) error {
	if err := ValidateRule(rule); err != nil {
		return err
	}
	if err := m.guard.Check(rule); err != nil {
		// A rule that became dangerous (an edit, or one applied by an older
		// agent before this guard existed) must not stay enforced.
		if rmErr := m.removeLocked(rule.ID); rmErr != nil {
			log.Printf("Firewall: could not remove refused rule %s: %v", rule.ID, rmErr)
		}
		return err
	}
	if err := m.initLocked(); err != nil {
		return err
	}
	if cur, ok := m.rules[rule.ID]; ok && cur.sameEffect(rule) {
		cur.Source = rule.Source
		return nil
	}
	if _, ok := m.rules[rule.ID]; ok {
		if err := m.backend.UpdateRule(rule); err != nil {
			return err
		}
	} else if err := m.backend.AddRule(rule); err != nil {
		return err
	}
	m.rules[rule.ID] = rule
	return nil
}

// removeLocked removes one rule; m.mu must be held. The in-memory entry is
// dropped only once the backend succeeded, so a failed removal is retried by
// the next reconcile.
func (m *Manager) removeLocked(ruleID string) error {
	if err := m.backend.RemoveRule(ruleID); err != nil {
		return err
	}
	delete(m.rules, ruleID)
	return nil
}

// Reconcile makes the backend enforce exactly the desired set: enabled rules
// are applied, disabled ones removed and, when removeStale is set, every rule
// this agent created that the platform no longer lists is removed. Rules a
// push touched after pushSeq are left alone because the push is newer than
// the fetched set.
func (m *Manager) Reconcile(desired []Desired, removeStale bool, pushSeq uint64) ([]Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.initLocked(); err != nil {
		return nil, err
	}

	var results []Result
	keep := make(map[string]bool, len(desired))
	for _, d := range desired {
		if d.Rule == nil {
			continue
		}
		id := d.Rule.ID
		if !ruleIDPattern.MatchString(id) {
			results = append(results, Result{RuleID: id, Status: StatusFailed, Reason: fmt.Sprintf("invalid rule id %q", id), Changed: true})
			continue
		}
		if m.pushed[id] > pushSeq {
			keep[id] = true
			continue
		}
		if !d.Enabled {
			results = append(results, m.result(id, m.removeLocked(id), true))
			continue
		}
		keep[id] = true
		results = append(results, m.result(id, m.applyLocked(d.Rule), false))
	}

	if !removeStale {
		return results, nil
	}

	// Candidates for removal are the rules this process applied plus every
	// tagged rule the backend still holds, which covers rules left by an
	// earlier agent process.
	owned := make(map[string]bool, len(m.rules))
	for id := range m.rules {
		owned[id] = true
	}
	listed, listErr := m.backend.ListRules()
	for _, r := range listed {
		owned[r.ID] = true
	}
	for id := range owned {
		if keep[id] || m.pushed[id] > pushSeq {
			continue
		}
		if !ruleIDPattern.MatchString(id) {
			continue
		}
		// Rules the platform disabled were already removed above.
		alreadyRemoved := false
		for _, r := range results {
			if r.RuleID == id && r.Status == StatusRemoved {
				alreadyRemoved = true
				break
			}
		}
		if alreadyRemoved {
			continue
		}
		results = append(results, m.result(id, m.removeLocked(id), true))
	}
	if listErr != nil {
		return results, fmt.Errorf("listing applied rules: %w", listErr)
	}
	return results, nil
}

// GetRules returns the rules this process has applied.
func (m *Manager) GetRules() []*Rule {
	m.mu.Lock()
	defer m.mu.Unlock()

	rules := make([]*Rule, 0, len(m.rules))
	for _, r := range m.rules {
		rules = append(rules, r)
	}
	return rules
}

// DeduplicateRules removes identical repeats of agent-tagged rules, which
// older agent versions could leave behind.
func (m *Manager) DeduplicateRules() (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.backend.DeduplicateRules()
}

// Cleanup removes every rule the agent owns, including the chain or anchor.
func (m *Manager) Cleanup() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.backend.Cleanup(); err != nil {
		return err
	}

	m.rules = make(map[string]*Rule)
	return nil
}

// ============================================================================
// NOOP BACKEND (fallback)
// ============================================================================

// NoopBackend is the backend for platforms without a supported firewall. It
// records rules in memory so the Manager's bookkeeping and reports still
// work, but enforces nothing. Tests use it as an in-memory firewall.
type NoopBackend struct {
	rules map[string]*Rule
}

// NewNoopBackend creates a noop backend
func NewNoopBackend() *NoopBackend {
	return &NoopBackend{
		rules: make(map[string]*Rule),
	}
}

func (n *NoopBackend) Init() error                    { return nil }
func (n *NoopBackend) AddRule(rule *Rule) error       { n.rules[rule.ID] = rule; return nil }
func (n *NoopBackend) RemoveRule(ruleID string) error { delete(n.rules, ruleID); return nil }
func (n *NoopBackend) UpdateRule(rule *Rule) error    { n.rules[rule.ID] = rule; return nil }
func (n *NoopBackend) ListRules() ([]*Rule, error) {
	rules := make([]*Rule, 0, len(n.rules))
	for _, r := range n.rules {
		rules = append(rules, r)
	}
	return rules, nil
}
func (n *NoopBackend) Cleanup() error                 { n.rules = make(map[string]*Rule); return nil }
func (n *NoopBackend) DeduplicateRules() (int, error) { return 0, nil }
