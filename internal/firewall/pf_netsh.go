package firewall

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ============================================================================
// PFCTL BACKEND (macOS)
// ============================================================================

// pfAnchorName follows the reverse-domain convention macOS uses for its own
// anchors (com.apple). pf evaluates an anchor only when the main ruleset
// refers to it.
const pfAnchorName = "com.tarpit-pro"

// PfctlBackend implements firewall rules via pf on macOS. The anchor is ours
// alone and is reloaded whole, so a reload with the desired set also drops
// anything stale left by a previous agent process.
type PfctlBackend struct {
	run         runner
	initialized bool
	rules       map[string]*Rule
}

// NewPfctlBackend creates a new pf backend
func NewPfctlBackend() *PfctlBackend {
	return &PfctlBackend{run: execRunner{}, rules: make(map[string]*Rule)}
}

// Init enables pf if it is not running and loads the anchor with the rules
// held in memory.
func (p *PfctlBackend) Init() error {
	if p.initialized {
		return nil
	}
	if err := p.run.Run("", "pfctl", "-s", "info"); err != nil {
		_ = p.run.Run("", "pfctl", "-e")
	}
	p.initialized = true
	return p.reloadRules()
}

// AddRule adds or replaces rule and reloads the anchor. If pf rejects the
// new ruleset the previous version of the rule is put back in memory, so the
// next reload does not retry the rejected text.
func (p *PfctlBackend) AddRule(rule *Rule) error {
	prev, had := p.rules[rule.ID]
	p.rules[rule.ID] = rule
	if err := p.reloadRules(); err != nil {
		if had {
			p.rules[rule.ID] = prev
		} else {
			delete(p.rules, rule.ID)
		}
		return err
	}
	return nil
}

// RemoveRule drops the rule and reloads the anchor, restoring it in memory if
// the reload fails.
func (p *PfctlBackend) RemoveRule(ruleID string) error {
	prev, had := p.rules[ruleID]
	if !had {
		return nil
	}
	delete(p.rules, ruleID)
	if err := p.reloadRules(); err != nil {
		p.rules[ruleID] = prev
		return err
	}
	return nil
}

// UpdateRule is AddRule: the anchor is rebuilt whole either way.
func (p *PfctlBackend) UpdateRule(rule *Rule) error {
	return p.AddRule(rule)
}

// ListRules returns the rules held in memory. Because every reload replaces
// the anchor, rules from an earlier process disappear at the first reload,
// so memory is an accurate view after Init.
func (p *PfctlBackend) ListRules() ([]*Rule, error) {
	rules := make([]*Rule, 0, len(p.rules))
	for _, r := range p.rules {
		rules = append(rules, r)
	}
	return rules, nil
}

// DeduplicateRules is a no-op for pf (map-based, no duplicates possible)
func (p *PfctlBackend) DeduplicateRules() (int, error) { return 0, nil }

// Cleanup empties the anchor.
func (p *PfctlBackend) Cleanup() error {
	p.rules = make(map[string]*Rule)
	return p.reloadRules()
}

// reloadRules loads the whole anchor from stdin in one pfctl call, so pf
// switches from the old set to the new one atomically. A load error is
// returned because pf rejects the entire ruleset on one bad line, so nothing
// new would be enforced. Rules are emitted sorted by ID, which makes the
// text, and with "quick" the first-match order, deterministic.
func (p *PfctlBackend) reloadRules() error {
	ids := make([]string, 0, len(p.rules))
	for id := range p.rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var ruleLines []string
	for _, id := range ids {
		if pfRule := p.buildPfRule(p.rules[id]); pfRule != "" {
			ruleLines = append(ruleLines, pfRule)
		}
	}
	rulesText := strings.Join(ruleLines, "\n")
	if rulesText == "" {
		rulesText = "# No rules"
	}
	return p.run.Run(rulesText+"\n", "pfctl", "-a", pfAnchorName, "-f", "-")
}

// buildPfRule renders one rule as pf text, or "" for a rule that fails
// validation. Validation is repeated here because this text is parsed by pf,
// where any unchecked field could inject syntax.
func (p *PfctlBackend) buildPfRule(rule *Rule) string {
	if ValidateRule(rule) != nil {
		return ""
	}
	// pf syntax: pass/block quick [proto] from <src> [port] to <dst> [port]
	var parts []string
	switch rule.Action {
	case "allow":
		parts = append(parts, "pass")
	case "block":
		parts = append(parts, "block")
	default:
		return ""
	}
	parts = append(parts, "quick")

	// pf rejects a port without a protocol, which would fail the whole anchor.
	if protos := protocolsFor(rule); len(protos) == 2 {
		parts = append(parts, "proto", "{", "tcp", "udp", "}")
	} else if protos[0] != "" {
		parts = append(parts, "proto", protos[0])
	}

	src := "any"
	if rule.SourceIP != "" {
		src = rule.SourceIP
	}
	parts = append(parts, "from", src)
	if rule.RemotePort > 0 {
		parts = append(parts, "port", strconv.Itoa(rule.RemotePort))
	}
	dst := "any"
	if rule.DestinationIP != "" {
		dst = rule.DestinationIP
	}
	parts = append(parts, "to", dst)
	if rule.LocalPort > 0 {
		parts = append(parts, "port", strconv.Itoa(rule.LocalPort))
	}
	parts = append(parts, "label", fmt.Sprintf("\"tarpit-fw:%s\"", rule.ID))
	return strings.Join(parts, " ")
}

// ============================================================================
// NETSH BACKEND (Windows)
// ============================================================================

// netshRulePrefix marks dashboard rules. It differs from the ban rules'
// "TarPitPro-Block-" prefix so the two sets never match each other's
// listings.
const netshRulePrefix = "TarPit-Pro-"

// netshNamePattern recovers rule IDs from "netsh show rule" output.
var netshNamePattern = regexp.MustCompile(`TarPit-Pro-([A-Za-z0-9_-]{1,64})`)

// NetshBackend implements firewall rules via netsh advfirewall on Windows.
// netsh rules survive reboots and agent restarts, so ListRules asks Windows
// rather than trusting memory.
type NetshBackend struct {
	run         runner
	initialized bool
	rules       map[string]*Rule
}

// NewNetshBackend creates a new netsh backend
func NewNetshBackend() *NetshBackend {
	return &NetshBackend{run: execRunner{}, rules: make(map[string]*Rule)}
}

// Init has nothing to prepare: Windows Firewall needs no chain or anchor.
func (n *NetshBackend) Init() error {
	n.initialized = true
	return nil
}

// AddRule replaces any rule of the same name, so a restart never stacks
// duplicates (netsh allows them), then adds one rule per protocol.
func (n *NetshBackend) AddRule(rule *Rule) error {
	all := n.buildNetshArgs(rule)
	if all == nil {
		return fmt.Errorf("invalid rule configuration")
	}
	n.deleteByName(rule.ID)
	for _, args := range all {
		if err := n.run.Run("", "netsh", args...); err != nil {
			n.deleteByName(rule.ID)
			delete(n.rules, rule.ID)
			return fmt.Errorf("failed to add rule %s: %w", rule.ID, err)
		}
	}
	n.rules[rule.ID] = rule
	return nil
}

// deleteByName removes every rule with our name for id. netsh errors when no
// rule matches, which is the normal case for a new rule, so that is ignored.
func (n *NetshBackend) deleteByName(id string) error {
	return n.run.Run("", "netsh", "advfirewall", "firewall", "delete", "rule", "name="+netshRulePrefix+id)
}

// RemoveRule deletes every rule named for ruleID. A failed delete is an
// error only if the rule is still present afterwards, because netsh also
// fails when there was nothing to delete.
func (n *NetshBackend) RemoveRule(ruleID string) error {
	if err := n.deleteByName(ruleID); err != nil {
		if present, lerr := n.present(ruleID); lerr == nil && present {
			return err
		}
	}
	delete(n.rules, ruleID)
	return nil
}

// present reports whether Windows holds a rule for id.
func (n *NetshBackend) present(id string) (bool, error) {
	rules, err := n.ListRules()
	if err != nil {
		return false, err
	}
	for _, r := range rules {
		if r.ID == id {
			return true, nil
		}
	}
	return false, nil
}

// UpdateRule is AddRule, which already deletes before adding.
func (n *NetshBackend) UpdateRule(rule *Rule) error {
	return n.AddRule(rule)
}

// ListRules returns every inbound rule carrying our name prefix.
func (n *NetshBackend) ListRules() ([]*Rule, error) {
	out, err := n.run.Output("netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=in")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var rules []*Rule
	for _, m := range netshNamePattern.FindAllStringSubmatch(string(out), -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			rules = append(rules, &Rule{ID: m[1]})
		}
	}
	return rules, nil
}

// DeduplicateRules is a no-op: AddRule deletes by name before adding.
func (n *NetshBackend) DeduplicateRules() (int, error) { return 0, nil }

// Cleanup deletes every rule carrying the prefix, both those Windows lists
// and those this process remembers.
func (n *NetshBackend) Cleanup() error {
	rules, _ := n.ListRules()
	for _, r := range rules {
		n.deleteByName(r.ID)
	}
	for id := range n.rules {
		n.deleteByName(id)
	}
	n.rules = make(map[string]*Rule)
	return nil
}

// buildNetshArgs returns one netsh argument list per protocol. A port rule
// with protocol "all" becomes a TCP and a UDP rule: netsh ignores ports on
// protocol=any, which would turn "block port X" into "block all inbound".
func (n *NetshBackend) buildNetshArgs(rule *Rule) [][]string {
	if ValidateRule(rule) != nil {
		return nil
	}
	action := "action=block"
	if rule.Action == "allow" {
		action = "action=allow"
	}
	desc := "TarPit.pro managed rule"
	if rule.Comment != "" {
		desc = rule.Comment
	}
	var out [][]string
	for _, proto := range protocolsFor(rule) {
		if proto == "" {
			proto = "any"
		}
		args := []string{"advfirewall", "firewall", "add", "rule",
			"name=" + netshRulePrefix + rule.ID,
			"dir=in",
			action,
			"protocol=" + proto,
		}
		if rule.SourceIP != "" {
			args = append(args, "remoteip="+rule.SourceIP)
		}
		if rule.DestinationIP != "" {
			args = append(args, "localip="+rule.DestinationIP)
		}
		if proto != "any" {
			if rule.LocalPort > 0 {
				args = append(args, "localport="+strconv.Itoa(rule.LocalPort))
			}
			if rule.RemotePort > 0 {
				args = append(args, "remoteport="+strconv.Itoa(rule.RemotePort))
			}
		}
		args = append(args, "description="+desc)
		out = append(out, args)
	}
	return out
}
