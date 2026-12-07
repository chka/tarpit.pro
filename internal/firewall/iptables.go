package firewall

import (
	"bufio"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
)

// IPTABLES BACKEND (Linux)

// markerPattern finds the rule ID in a rule's "tarpit-fw:<id>" comment. The
// comment is the only link between an iptables rule and the dashboard rule
// it implements, since iptables has no rule names.
var markerPattern = regexp.MustCompile(`tarpit-fw:([A-Za-z0-9_-]{1,64})`)

// establishedSpec keeps replies on connections that already exist out of the
// rule set, so no rule can cut the agent's own stream or an open SSH session.
// RETURN, not ACCEPT, hands those packets back to INPUT, so the
// administrator's own rules still see them; the agent's chain neither
// accepts nor drops them.
var establishedSpec = []string{
	"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED",
	"-m", "comment", "--comment", "tarpit-fw-established",
	"-j", "RETURN",
}

// ipFamily is the per-family state: ready records that the chain and the
// jump exist, so later calls skip the checks.
type ipFamily struct {
	name  string
	bin   string
	ready bool
}

// IptablesBackend implements firewall rules via iptables and ip6tables. Both
// families get the same chain so a rule without an address (every port
// rule) is enforced for IPv6 as well; an IPv6-only rule goes to ip6tables.
type IptablesBackend struct {
	run  runner
	fams []*ipFamily // [0] IPv4, [1] IPv6
}

// NewIptablesBackend creates a new iptables backend. It always uses the
// system default "iptables" command. Mixing the nf_tables and legacy variants
// for the same chain leads to split state: each binary sees only its own
// copy, so idempotency checks miss the other's rules and duplicates pile up.
func NewIptablesBackend() *IptablesBackend {
	return newIptablesBackend(execRunner{})
}

func newIptablesBackend(r runner) *IptablesBackend {
	return &IptablesBackend{
		run: r,
		fams: []*ipFamily{
			{name: "IPv4", bin: "iptables"},
			{name: "IPv6", bin: "ip6tables"},
		},
	}
}

// Init creates the TARPIT-PRO-FW chain in both families. IPv4 failing is
// fatal; IPv6 failing is retried and reported on every rule that needs it.
func (i *IptablesBackend) Init() error {
	if err := i.ensure(i.fams[0]); err != nil {
		return err
	}
	if err := i.ensure(i.fams[1]); err != nil {
		log.Printf("Firewall: IPv6 chain unavailable, IPv6 rules will fail: %v", err)
	}
	return nil
}

// ensure creates the chain, its established-connection bypass at position 1
// and the jump from INPUT, checking each first so repeated calls change
// nothing. The jump goes to INPUT position 2, behind the ban chain's jump at
// position 1; on an empty INPUT, where position 2 does not exist, it goes to
// position 1.
func (i *IptablesBackend) ensure(f *ipFamily) error {
	if f.ready {
		return nil
	}
	if err := i.run.Run("", f.bin, "-n", "-L", chainName); err != nil {
		if err := i.run.Run("", f.bin, "-N", chainName); err != nil {
			return fmt.Errorf("failed to create chain %s: %w", chainName, err)
		}
	}
	if err := i.run.Run("", f.bin, append([]string{"-C", chainName}, establishedSpec...)...); err != nil {
		if err := i.run.Run("", f.bin, append([]string{"-I", chainName, "1"}, establishedSpec...)...); err != nil {
			log.Printf("Firewall: %s could not add the established-connection bypass: %v", f.name, err)
		}
	}
	if err := i.run.Run("", f.bin, "-C", "INPUT", "-j", chainName); err != nil {
		// After the ban chain but before other rules
		if err := i.run.Run("", f.bin, "-I", "INPUT", "2", "-j", chainName); err != nil {
			if err := i.run.Run("", f.bin, "-I", "INPUT", "1", "-j", chainName); err != nil {
				return fmt.Errorf("failed to add chain to INPUT: %w", err)
			}
		}
	}
	f.ready = true
	return nil
}

// AddRule makes the chain hold exactly this rule's specs in the families it
// belongs to, and nothing for it in the other family. It is idempotent, so
// a restarted agent re-applying its set does not duplicate anything, and a
// rule edited while the agent was offline is replaced rather than kept.
func (i *IptablesBackend) AddRule(rule *Rule) error {
	fam, err := addrFamily(rule)
	if err != nil {
		return err
	}
	specs := i.specs(rule)
	var applied, failed []string
	for idx, f := range i.fams {
		want := fam == 0 || (fam == 4 && idx == 0) || (fam == 6 && idx == 1)
		if err := i.ensure(f); err != nil {
			if want {
				failed = append(failed, fmt.Sprintf("%s: %v", f.name, err))
			}
			continue
		}
		if !want {
			if err := i.removeMarker(f, rule.ID); err != nil {
				failed = append(failed, fmt.Sprintf("%s: %v", f.name, err))
			}
			continue
		}
		if err := i.syncFamily(f, rule.ID, specs); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", f.name, err))
			continue
		}
		applied = append(applied, f.name)
	}
	if len(failed) == 0 {
		return nil
	}
	if len(applied) > 0 {
		return fmt.Errorf("applied for %s only; %s", strings.Join(applied, ", "), strings.Join(failed, "; "))
	}
	return fmt.Errorf("%s", strings.Join(failed, "; "))
}

// syncFamily makes one family's chain hold exactly specs for id. When the
// tagged line count matches and "-C" confirms each spec, nothing is touched.
// Otherwise every line for id is deleted and the specs are appended afresh,
// which also repairs a rule edited by hand or by an older agent. The rewrite
// briefly leaves the rule absent; for a block rule that is a short gap, for
// an allow rule a short window in which later rules decide.
func (i *IptablesBackend) syncFamily(f *ipFamily, id string, specs [][]string) error {
	lines, err := i.chainRules(f)
	if err != nil {
		return err
	}
	count := 0
	for _, l := range lines {
		if lineRuleID(l) == id {
			count++
		}
	}
	if count == len(specs) {
		exact := true
		for _, s := range specs {
			if i.run.Run("", f.bin, append([]string{"-C", chainName}, s...)...) != nil {
				exact = false
				break
			}
		}
		if exact {
			return nil
		}
	}
	if err := i.removeMarker(f, id); err != nil {
		return err
	}
	for _, s := range specs {
		if err := i.run.Run("", f.bin, append([]string{"-A", chainName}, s...)...); err != nil {
			return fmt.Errorf("failed to add rule %s: %w", id, err)
		}
	}
	return nil
}

// chainRules returns the chain's rule lines in order, from -S, which
// reliably includes comments across iptables versions.
func (i *IptablesBackend) chainRules(f *ipFamily) ([]string, error) {
	out, err := i.run.Output(f.bin, "-S", chainName)
	if err != nil {
		return nil, err
	}
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		if l := sc.Text(); strings.HasPrefix(l, "-A ") {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

// lineRuleID returns the rule ID tagged in an "iptables -S" line, or "" for
// lines the agent did not write (such as the established bypass).
func lineRuleID(line string) string {
	if m := markerPattern.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return ""
}

// removeMarker deletes every rule tagged with id, by its position in -S
// output (1-based among -A lines, which is iptables' rule number). Deleting
// by number rather than by spec also removes copies whose spec no longer
// matches the rule's current fields. The chain is re-read after each delete
// because numbers shift; the cap guards against a chain that keeps changing.
func (i *IptablesBackend) removeMarker(f *ipFamily, id string) error {
	for attempt := 0; attempt < 100; attempt++ {
		lines, err := i.chainRules(f)
		if err != nil {
			return err
		}
		num := 0
		for n, l := range lines {
			if lineRuleID(l) == id {
				num = n + 1
				break
			}
		}
		if num == 0 {
			return nil
		}
		if err := i.run.Run("", f.bin, "-D", chainName, strconv.Itoa(num)); err != nil {
			return fmt.Errorf("failed to remove rule %s: %w", id, err)
		}
	}
	return fmt.Errorf("rule %s still present after repeated removal", id)
}

// RemoveRule removes the rule from both families. It is idempotent: a rule
// that is not there is already removed.
func (i *IptablesBackend) RemoveRule(ruleID string) error {
	var errs []string
	for _, f := range i.fams {
		if !f.ready {
			if err := i.ensure(f); err != nil {
				continue // the chain does not exist, so neither does the rule
			}
		}
		if err := i.removeMarker(f, ruleID); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", f.name, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// UpdateRule replaces the rule; AddRule already does exactly that.
func (i *IptablesBackend) UpdateRule(rule *Rule) error {
	return i.AddRule(rule)
}

// ListRules returns the IDs of every tagged rule in either family's chain,
// including rules left by a previous agent process.
func (i *IptablesBackend) ListRules() ([]*Rule, error) {
	seen := map[string]bool{}
	var rules []*Rule
	var errs []string
	for _, f := range i.fams {
		if !f.ready {
			continue
		}
		lines, err := i.chainRules(f)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", f.name, err))
			continue
		}
		for _, l := range lines {
			if id := lineRuleID(l); id != "" && !seen[id] {
				seen[id] = true
				rules = append(rules, &Rule{ID: id})
			}
		}
	}
	if len(errs) > 0 {
		return rules, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return rules, nil
}

// DeduplicateRules removes byte-identical repeats of tagged rules, one per
// pass, re-reading the chain each time because rule numbers shift.
func (i *IptablesBackend) DeduplicateRules() (int, error) {
	if err := i.Init(); err != nil {
		return 0, err
	}
	removed := 0
	for _, f := range i.fams {
		if !f.ready {
			continue
		}
		for attempt := 0; attempt < 1000; attempt++ {
			lines, err := i.chainRules(f)
			if err != nil {
				return removed, err
			}
			seen := map[string]bool{}
			dup := 0
			for n, l := range lines {
				if lineRuleID(l) == "" {
					continue
				}
				if seen[l] {
					dup = n + 1
					break
				}
				seen[l] = true
			}
			if dup == 0 {
				break
			}
			if err := i.run.Run("", f.bin, "-D", chainName, strconv.Itoa(dup)); err != nil {
				return removed, err
			}
			removed++
		}
	}
	return removed, nil
}

// Cleanup removes the jump from INPUT, then flushes and deletes the chain,
// in that order because iptables refuses to delete a chain that is still
// referenced or not empty.
func (i *IptablesBackend) Cleanup() error {
	for _, f := range i.fams {
		_ = i.run.Run("", f.bin, "-D", "INPUT", "-j", chainName)
		_ = i.run.Run("", f.bin, "-F", chainName)
		_ = i.run.Run("", f.bin, "-X", chainName)
		f.ready = false
	}
	return nil
}

// specs builds one argument list per protocol the rule covers. Every value
// has passed ValidateRule, so nothing here can carry an injected option.
func (i *IptablesBackend) specs(rule *Rule) [][]string {
	comment := "tarpit-fw:" + rule.ID
	if rule.Comment != "" {
		comment += " " + rule.Comment
	}
	target := "DROP"
	if rule.Action == "allow" {
		target = "ACCEPT"
	}
	var out [][]string
	for _, proto := range protocolsFor(rule) {
		var args []string
		if proto != "" {
			args = append(args, "-p", proto)
		}
		if rule.SourceIP != "" {
			args = append(args, "-s", rule.SourceIP)
		}
		if rule.DestinationIP != "" {
			args = append(args, "-d", rule.DestinationIP)
		}
		if rule.LocalPort > 0 {
			args = append(args, "--dport", strconv.Itoa(rule.LocalPort))
		}
		if rule.RemotePort > 0 {
			args = append(args, "--sport", strconv.Itoa(rule.RemotePort))
		}
		args = append(args, "-m", "comment", "--comment", comment, "-j", target)
		out = append(out, args)
	}
	return out
}
