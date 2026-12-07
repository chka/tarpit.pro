package firewall

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
)

// fakeIptables simulates the parts of iptables/ip6tables the backend uses:
// one TARPIT-PRO-FW chain and the INPUT jump per binary.
type fakeIptables struct {
	chains  map[string][][]string // bin -> rule specs in order
	input   map[string]bool
	fail    map[string]bool // bin -> every command fails
	calls   []string
	created map[string]bool
}

func newFakeIptables() *fakeIptables {
	return &fakeIptables{chains: map[string][][]string{}, input: map[string]bool{}, fail: map[string]bool{}, created: map[string]bool{}}
}

func eq(a, b []string) bool { return strings.Join(a, "\x00") == strings.Join(b, "\x00") }

func (f *fakeIptables) Run(stdin, bin string, args ...string) error {
	f.calls = append(f.calls, bin+" "+strings.Join(args, " "))
	if f.fail[bin] {
		return fmt.Errorf("%s: not available", bin)
	}
	switch {
	case args[0] == "-n" && args[1] == "-L":
		if !f.created[bin] {
			return errors.New("no chain")
		}
	case args[0] == "-N":
		f.created[bin] = true
	case args[0] == "-C" && args[1] == "INPUT":
		if !f.input[bin] {
			return errors.New("no jump")
		}
	case args[0] == "-I" && args[1] == "INPUT":
		f.input[bin] = true
	case args[0] == "-C":
		for _, r := range f.chains[bin] {
			if eq(r, args[2:]) {
				return nil
			}
		}
		return errors.New("no match")
	case args[0] == "-I":
		f.chains[bin] = append([][]string{args[3:]}, f.chains[bin]...)
	case args[0] == "-A":
		f.chains[bin] = append(f.chains[bin], args[2:])
	case args[0] == "-D":
		n, _ := strconv.Atoi(args[2])
		r := f.chains[bin]
		f.chains[bin] = append(append([][]string{}, r[:n-1]...), r[n:]...)
	}
	return nil
}

func (f *fakeIptables) Output(bin string, args ...string) ([]byte, error) {
	if f.fail[bin] {
		return nil, fmt.Errorf("%s: not available", bin)
	}
	var b strings.Builder
	b.WriteString("-N " + chainName + "\n")
	for _, r := range f.chains[bin] {
		parts := make([]string, len(r))
		for i, a := range r {
			if strings.Contains(a, " ") {
				a = `"` + a + `"`
			}
			parts[i] = a
		}
		b.WriteString("-A " + chainName + " " + strings.Join(parts, " ") + "\n")
	}
	return []byte(b.String()), nil
}

func (f *fakeIptables) tagged(bin, id string) int {
	n := 0
	for _, r := range f.chains[bin] {
		for _, a := range r {
			if a == "tarpit-fw:"+id || strings.HasPrefix(a, "tarpit-fw:"+id+" ") {
				n++
			}
		}
	}
	return n
}

func hasArgs(spec []string, want ...string) bool {
	j := strings.Join(spec, " ")
	return strings.Contains(j, strings.Join(want, " "))
}

func testGuard() *Guard {
	return &Guard{
		Infrastructure: func() []string { return []string{"5.75.164.45", "138.201.251.39"} },
		ControlFlows: func() []Flow {
			return []Flow{{Protocol: "tcp", Local: net.ParseIP("203.0.113.10"), LocalPort: 51000, Remote: net.ParseIP("5.75.164.45"), RemotePort: 443}}
		},
		ManagementPorts: func() []int { return []int{22} },
	}
}

// C1: the agent refuses lockout and match-everything rules on its own.
func TestGuardRefusesDangerousRules(t *testing.T) {
	g := testGuard()
	cases := []struct {
		name   string
		rule   Rule
		refuse bool
	}{
		{"no criteria block", Rule{Action: "block", Protocol: "all"}, true},
		{"no criteria allow", Rule{Action: "allow"}, true},
		{"v4 any", Rule{Action: "block", SourceIP: "0.0.0.0/0", LocalPort: 3306}, true},
		{"v6 any allow", Rule{Action: "allow", SourceIP: "::/0"}, true},
		{"very broad v4", Rule{Action: "block", SourceIP: "64.0.0.0/4", LocalPort: 8080}, true},
		{"very broad v6", Rule{Action: "block", SourceIP: "2000::/8", LocalPort: 8080}, true},
		{"control connection", Rule{Action: "block", SourceIP: "5.75.0.0/16"}, true},
		{"infrastructure API", Rule{Action: "block", SourceIP: "138.201.251.39"}, true},
		{"ephemeral port from all", Rule{Action: "block", Protocol: "tcp", LocalPort: 40000}, true},
		{"ssh from all", Rule{Action: "block", Protocol: "tcp", LocalPort: 22}, true},
		{"ssh from broad", Rule{Action: "block", SourceIP: "10.0.0.0/8", LocalPort: 22}, true},
		{"ssh from one attacker", Rule{Action: "block", SourceIP: "198.51.100.7", LocalPort: 22}, false},
		{"mysql from all", Rule{Action: "block", Protocol: "all", LocalPort: 3306}, false},
		{"attacker everything", Rule{Action: "block", SourceIP: "198.51.100.0/24"}, false},
		{"udp to infra", Rule{Action: "block", Protocol: "udp", SourceIP: "138.201.251.39", LocalPort: 53}, false},
		{"narrow allow", Rule{Action: "allow", SourceIP: "10.1.2.3"}, false},
	}
	for _, c := range cases {
		r := c.rule
		r.ID = "r1"
		err := g.Check(&r)
		var ref *RefusedError
		if got := errors.As(err, &ref); got != c.refuse {
			t.Errorf("%s: refused=%v (%v), want %v", c.name, got, err, c.refuse)
		}
	}
}

func TestRefusedEditRemovesEnforcedRule(t *testing.T) {
	fake := newFakeIptables()
	m := NewManagerWithBackend(newIptablesBackend(fake))
	m.SetGuard(testGuard())
	if err := m.AddRule(&Rule{ID: "r1", Action: "block", SourceIP: "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	res := m.Apply(&Rule{ID: "r1", Action: "block", Protocol: "all"}, true)
	if res.Status != StatusFailed || !res.Refused || res.Reason == "" {
		t.Fatalf("result = %+v", res)
	}
	if fake.tagged("iptables", "r1") != 0 || fake.tagged("ip6tables", "r1") != 0 {
		t.Fatal("refused rule left enforced")
	}
}

// H5 + H8 on Linux: family-less port rules go to both families, as TCP and UDP.
func TestIptablesBothFamiliesAndProtocols(t *testing.T) {
	fake := newFakeIptables()
	b := newIptablesBackend(fake)
	if err := b.Init(); err != nil {
		t.Fatal(err)
	}
	r := &Rule{ID: "p1", Action: "block", Protocol: "all", LocalPort: 3306}
	if err := b.AddRule(r); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if fake.tagged(bin, "p1") != 2 {
			t.Fatalf("%s has %d specs for p1, want tcp+udp", bin, fake.tagged(bin, "p1"))
		}
		if !hasArgs(fake.chains[bin][0], "--ctstate", "ESTABLISHED,RELATED") {
			t.Fatalf("%s: established bypass is not rule 1: %v", bin, fake.chains[bin])
		}
		if !fake.input[bin] {
			t.Fatalf("%s: chain not hooked into INPUT", bin)
		}
	}
	if !hasArgs(fake.chains["iptables"][1], "-p", "tcp") || !hasArgs(fake.chains["iptables"][2], "-p", "udp") {
		t.Fatalf("specs = %v", fake.chains["iptables"])
	}

	// Idempotent: re-applying (as after an agent restart) adds nothing.
	n := len(fake.chains["iptables"])
	if err := newIptablesBackend(fake).AddRule(r); err != nil || len(fake.chains["iptables"]) != n {
		t.Fatalf("re-apply changed chain: %v %v", err, fake.chains["iptables"])
	}

	// IPv6 address: ip6tables only; moving to IPv4 removes the IPv6 copy.
	if err := b.AddRule(&Rule{ID: "v", Action: "block", SourceIP: "2001:db8::/48"}); err != nil {
		t.Fatal(err)
	}
	if fake.tagged("ip6tables", "v") != 1 || fake.tagged("iptables", "v") != 0 {
		t.Fatal("IPv6 rule not in ip6tables only")
	}
	if err := b.AddRule(&Rule{ID: "v", Action: "block", SourceIP: "198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}
	if fake.tagged("ip6tables", "v") != 0 || fake.tagged("iptables", "v") != 1 {
		t.Fatal("family change left the old copy")
	}
}

func TestIptablesIPv6FailureReported(t *testing.T) {
	fake := newFakeIptables()
	fake.fail["ip6tables"] = true
	b := newIptablesBackend(fake)
	if err := b.Init(); err != nil {
		t.Fatal(err)
	}
	err := b.AddRule(&Rule{ID: "p1", Action: "block", Protocol: "tcp", LocalPort: 3306})
	if err == nil || !strings.Contains(err.Error(), "applied for IPv4 only") {
		t.Fatalf("err = %v", err)
	}
	if err := b.AddRule(&Rule{ID: "v6", Action: "block", SourceIP: "2001:db8::1"}); err == nil {
		t.Fatal("IPv6 rule without ip6tables reported success")
	}
}

func TestIptablesEditedOfflineIsReplaced(t *testing.T) {
	fake := newFakeIptables()
	if err := newIptablesBackend(fake).AddRule(&Rule{ID: "e", Action: "block", SourceIP: "198.51.100.1"}); err != nil {
		t.Fatal(err)
	}
	// A new process (agent restart) applies the edited version of the rule.
	if err := newIptablesBackend(fake).AddRule(&Rule{ID: "e", Action: "block", SourceIP: "198.51.100.2"}); err != nil {
		t.Fatal(err)
	}
	if fake.tagged("iptables", "e") != 1 || !hasArgs(fake.chains["iptables"][1], "-s", "198.51.100.2") {
		t.Fatalf("chain = %v", fake.chains["iptables"])
	}
}

// H2: reconcile removes stale and disabled rules it owns, never others.
func TestReconcileRemovesStaleAndDisabled(t *testing.T) {
	fake := newFakeIptables()
	old := newIptablesBackend(fake)
	for _, id := range []string{"keep", "gone", "off"} {
		if err := old.AddRule(&Rule{ID: id, Action: "block", SourceIP: "198.51.100.9", LocalPort: 25}); err != nil {
			t.Fatal(err)
		}
	}
	customer := []string{"-s", "192.0.2.1", "-j", "ACCEPT"}
	fake.chains["iptables"] = append(fake.chains["iptables"], customer)

	m := NewManagerWithBackend(newIptablesBackend(fake))
	desired := []Desired{
		{Rule: &Rule{ID: "keep", Action: "block", SourceIP: "198.51.100.9", LocalPort: 25}, Enabled: true},
		{Rule: &Rule{ID: "off", Action: "block", SourceIP: "198.51.100.9", LocalPort: 25}, Enabled: false},
		{Rule: &Rule{ID: "new", Action: "allow", SourceIP: "10.1.2.3", LocalPort: 22}, Enabled: true},
	}
	results, err := m.Reconcile(desired, true, m.Seq())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range results {
		got[r.RuleID] = r.Status
	}
	want := map[string]string{"keep": StatusApplied, "off": StatusRemoved, "new": StatusApplied, "gone": StatusRemoved}
	for id, st := range want {
		if got[id] != st {
			t.Errorf("%s: %q, want %q (all %v)", id, got[id], st, got)
		}
	}
	if fake.tagged("iptables", "gone") != 0 || fake.tagged("iptables", "off") != 0 || fake.tagged("iptables", "keep") != 2 {
		t.Fatalf("chain = %v", fake.chains["iptables"])
	}
	found := false
	for _, r := range fake.chains["iptables"] {
		if eq(r, customer) {
			found = true
		}
	}
	if !found {
		t.Fatal("customer rule was removed")
	}

	// Unchanged second pass reports nothing new once results were reported.
	for _, r := range results {
		m.MarkReported(r)
	}
	again, _ := m.Reconcile(desired, true, m.Seq())
	for _, r := range again {
		if r.Changed {
			t.Errorf("unchanged rule %s reported as changed", r.RuleID)
		}
	}
}

func TestReconcileWithoutServerIDKeepsRules(t *testing.T) {
	b := NewNoopBackend()
	b.rules["server-scoped"] = &Rule{ID: "server-scoped"}
	m := NewManagerWithBackend(b)
	if _, err := m.Reconcile(nil, false, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.rules["server-scoped"]; !ok {
		t.Fatal("rule removed although the fetched set was partial")
	}
}

// L8: a removal pushed while the fetch was in flight is not undone.
func TestReconcileDoesNotUndoNewerPush(t *testing.T) {
	b := NewNoopBackend()
	m := NewManagerWithBackend(b)
	seq := m.Seq()
	if err := m.RemoveRule("r1"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reconcile([]Desired{{Rule: &Rule{ID: "r1", Action: "block", SourceIP: "198.51.100.1"}, Enabled: true}}, true, seq); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.rules["r1"]; ok {
		t.Fatal("stale fetch re-added a rule removed by a newer push")
	}
}

func TestApplyDisabledRemoves(t *testing.T) {
	b := NewNoopBackend()
	m := NewManagerWithBackend(b)
	m.AddRule(&Rule{ID: "a", Action: "allow", SourceIP: "10.1.2.3"})
	res := m.Apply(&Rule{ID: "a", Action: "allow", SourceIP: "10.1.2.3"}, false)
	if res.Status != StatusRemoved {
		t.Fatalf("result = %+v", res)
	}
	if _, ok := b.rules["a"]; ok {
		t.Fatal("disabled rule still applied")
	}
}

type fakeNetsh struct {
	calls [][]string
	shown string
}

func (f *fakeNetsh) Run(stdin, name string, args ...string) error {
	f.calls = append(f.calls, args)
	return nil
}
func (f *fakeNetsh) Output(name string, args ...string) ([]byte, error) {
	return []byte(f.shown), nil
}

// H8: protocol "all" with a port becomes a TCP and a UDP rule on that port.
func TestNetshSplitsAllProtocolPortRule(t *testing.T) {
	f := &fakeNetsh{}
	n := &NetshBackend{run: f, rules: map[string]*Rule{}}
	if err := n.AddRule(&Rule{ID: "w1", Action: "block", Protocol: "all", LocalPort: 445}); err != nil {
		t.Fatal(err)
	}
	var adds [][]string
	for _, c := range f.calls {
		if c[2] == "add" {
			adds = append(adds, c)
		}
	}
	if len(adds) != 2 {
		t.Fatalf("adds = %v", adds)
	}
	for i, proto := range []string{"tcp", "udp"} {
		j := strings.Join(adds[i], " ")
		if !strings.Contains(j, "protocol="+proto) || !strings.Contains(j, "localport=445") || strings.Contains(j, "protocol=any") {
			t.Fatalf("add %d = %s", i, j)
		}
	}
	if f.calls[0][2] != "delete" {
		t.Fatal("existing same-name rules not replaced before add")
	}
}

func TestWindowsRDPBlockRefused(t *testing.T) {
	g := &Guard{ManagementPorts: func() []int { return []int{3389} }}
	err := g.Check(&Rule{ID: "w", Action: "block", Protocol: "all", LocalPort: 3389})
	var ref *RefusedError
	if !errors.As(err, &ref) {
		t.Fatalf("RDP block from everyone not refused: %v", err)
	}
	if parseRDPPort("    PortNumber    REG_DWORD    0xd3e\n") != 3390 {
		t.Fatal("RDP port not parsed")
	}
}

func TestNetshReconcileRemovesPersistedStaleRule(t *testing.T) {
	f := &fakeNetsh{shown: "Rule Name:                            TarPit-Pro-stale\n----\nRule Name:   Customer-RDP\n"}
	m := NewManagerWithBackend(&NetshBackend{run: f, rules: map[string]*Rule{}})
	results, err := m.Reconcile(nil, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].RuleID != "stale" || results[0].Status != StatusRemoved {
		t.Fatalf("results = %+v", results)
	}
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), "Customer") {
			t.Fatal("touched a customer rule")
		}
	}
}

type failingPf struct{ fakeNetsh }

func (f *failingPf) Run(stdin, name string, args ...string) error {
	if len(args) > 0 && args[0] == "-a" {
		return errors.New("pfctl: syntax error")
	}
	return nil
}

func TestPfProtocolAndErrors(t *testing.T) {
	p := NewPfctlBackend()
	line := p.buildPfRule(&Rule{ID: "m", Action: "block", Protocol: "all", LocalPort: 3306})
	if !strings.Contains(line, "proto { tcp udp }") {
		t.Fatalf("pf rule = %s", line)
	}
	p = &PfctlBackend{run: &failingPf{}, rules: map[string]*Rule{}, initialized: true}
	if err := p.AddRule(&Rule{ID: "m", Action: "block", SourceIP: "198.51.100.1"}); err == nil {
		t.Fatal("pf load error swallowed")
	}
}

func TestParseSSHDPorts(t *testing.T) {
	got := parseSSHDPorts("# Port 99\nPort 2222\nListenAddress 0.0.0.0:2200\nPasswordAuthentication no\n")
	if len(got) != 2 || got[0] != 2222 || got[1] != 2200 {
		t.Fatalf("ports = %v", got)
	}
}
