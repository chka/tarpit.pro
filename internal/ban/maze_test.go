package ban

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeFW records every firewall command and answers from canned outputs keyed
// by the joined command line; keys listed in fail return an error.
type fakeFW struct {
	cmds    []string
	stdin   map[string]string
	outputs map[string]string
	fail    map[string]bool
	noIpset bool
}

func installFakeFW(t *testing.T) *fakeFW {
	t.Helper()
	f := &fakeFW{outputs: map[string]string{}, fail: map[string]bool{}, stdin: map[string]string{}}
	orig, origIn, origLook := fwExec, fwExecInput, fwLookPath
	fwExec = func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		f.cmds = append(f.cmds, line)
		if f.fail[line] {
			return nil, errors.New("exit status 1")
		}
		return []byte(f.outputs[line]), nil
	}
	fwExecInput = func(stdin, name string, args ...string) ([]byte, error) {
		f.stdin[name+" "+strings.Join(args, " ")] = stdin
		return fwExec(name, args...)
	}
	fwLookPath = func(file string) (string, error) {
		if file == "ipset" && f.noIpset {
			return "", errors.New("not found")
		}
		return "/usr/sbin/" + file, nil
	}
	t.Cleanup(func() { fwExec, fwExecInput, fwLookPath = orig, origIn, origLook })
	return f
}

func (f *fakeFW) ran(line string) bool {
	for _, c := range f.cmds {
		if c == line {
			return true
		}
	}
	return false
}

func (f *fakeFW) index(line string) int {
	for k, c := range f.cmds {
		if c == line {
			return k
		}
	}
	return -1
}

func (f *fakeFW) count(prefix string) int {
	n := 0
	for _, c := range f.cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func TestValidateMazePorts(t *testing.T) {
	if err := validateMazePorts(48080, 48443); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][2]int{{0, 48443}, {48080, 70000}, {80, 48443}, {48080, 443}, {48080, 48080}} {
		if validateMazePorts(p[0], p[1]) == nil {
			t.Errorf("ports %v accepted", p)
		}
	}
}

func TestNftEnableMazeCommands(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["nft -a list chain inet tarpit-pro input"] = `table inet tarpit-pro {
	chain input {
		type filter hook input priority -150; policy accept;
		ct status dnat tcp dport { 40000, 40001 } accept comment "TarPit.pro: maze" # handle 9
		ip saddr @banned drop comment "TarPit.pro: drop banned IPs" # handle 3
		ip6 saddr @banned6 drop comment "TarPit.pro: drop banned IPv6" # handle 4
	}
}`
	n := &NftablesBackend{initialized: true}
	if err := n.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"nft flush chain inet tarpit-pro maze",
		`nft add rule inet tarpit-pro maze ip saddr @banned tcp dport 80 redirect to :48080 comment "TarPit.pro: maze"`,
		`nft add rule inet tarpit-pro maze ip saddr @banned tcp dport 443 redirect to :48443 comment "TarPit.pro: maze"`,
		`nft add rule inet tarpit-pro maze ip6 saddr @banned6 tcp dport 80 redirect to :48080 comment "TarPit.pro: maze"`,
		`nft add rule inet tarpit-pro maze ip6 saddr @banned6 tcp dport 443 redirect to :48443 comment "TarPit.pro: maze"`,
		"nft delete rule inet tarpit-pro input handle 9",
		`nft insert rule inet tarpit-pro input ct status dnat tcp dport { 48080, 48443 } accept comment "TarPit.pro: maze"`,
	}
	for _, w := range want {
		if !f.ran(w) {
			t.Errorf("missing command %q\nran: %s", w, strings.Join(f.cmds, "\n"))
		}
	}
	if !strings.Contains(f.cmds[0], "type nat hook prerouting priority -100") {
		t.Errorf("first command should create the nat chain, got %q", f.cmds[0])
	}
	// The stale accept must go before the new one is inserted at the top.
	del, ins := -1, -1
	for k, c := range f.cmds {
		if strings.HasPrefix(c, "nft delete rule") {
			del = k
		}
		if strings.HasPrefix(c, "nft insert rule") {
			ins = k
		}
	}
	if del > ins {
		t.Error("accept inserted before the stale one was removed")
	}
	if f.count("nft delete rule") != 1 {
		t.Errorf("drop rules touched: %v", f.cmds)
	}
}

func TestNftEnableMazeFailsWithoutNat(t *testing.T) {
	f := installFakeFW(t)
	f.fail["nft flush chain inet tarpit-pro maze"] = true
	n := &NftablesBackend{initialized: true}
	if err := n.EnableMaze(48080, 48443); err == nil {
		t.Fatal("expected error when the nat chain cannot be created")
	}
	if f.count("nft insert rule") != 0 {
		t.Error("accept rule added although redirect failed")
	}
}

func TestNftDisableMaze(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["nft -a list chain inet tarpit-pro input"] =
		"ct status dnat tcp dport { 48080, 48443 } accept comment \"TarPit.pro: maze\" # handle 12\n"
	n := &NftablesBackend{initialized: true}
	if err := n.DisableMaze(); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"nft delete chain inet tarpit-pro maze", "nft delete rule inet tarpit-pro input handle 12"} {
		if !f.ran(w) {
			t.Errorf("missing %q", w)
		}
	}
}

func TestNftMazeHandles(t *testing.T) {
	got := nftMazeHandles(`ct status dnat tcp dport { 1, 2 } accept comment "TarPit.pro: maze" # handle 5
ip saddr @banned drop comment "TarPit.pro: drop banned IPs" # handle 3
ct status dnat accept comment "TarPit.pro: maze"
ct status dnat accept comment "TarPit.pro: maze" # handle 11`)
	if strings.Join(got, ",") != "5,11" {
		t.Fatalf("got %v", got)
	}
}

func newTestIptables() *IptablesBackend {
	return &IptablesBackend{
		iptablesCmd:  "iptables",
		ip6tablesCmd: "ip6tables",
		initialized:  map[string]bool{"iptables": true, "ip6tables": true},
	}
}

func TestIptablesDisableMaze(t *testing.T) {
	f := installFakeFW(t)
	calls := 0
	orig := fwExec
	fwExec = func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		// The hook was inserted twice by a buggy past run; the first two
		// deletes succeed, the third reports it gone.
		if line == "iptables -t nat -D PREROUTING -j TARPIT-PRO-MAZE" {
			calls++
			if calls > 2 {
				return nil, errors.New("gone")
			}
		}
		if line == "iptables -S TARPIT-PRO" {
			f.cmds = append(f.cmds, line)
			return []byte("-N TARPIT-PRO\n-A TARPIT-PRO -s 1.2.3.4/32 -j DROP\n" +
				"-A TARPIT-PRO -p tcp -m conntrack --ctstate DNAT -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j ACCEPT\n"), nil
		}
		return orig(name, args...)
	}
	i := newTestIptables()
	i.mazeHTTP, i.mazeHTTPS = 48080, 48443
	i.mazeOn = map[string]bool{"iptables": true, "ip6tables": true}
	if err := i.DisableMaze(); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Errorf("PREROUTING hook deletes = %d, want 3", calls)
	}
	for _, w := range []string{"iptables -t nat -F TARPIT-PRO-MAZE", "iptables -t nat -X TARPIT-PRO-MAZE",
		"iptables -D TARPIT-PRO 2", "ip6tables -t nat -X TARPIT-PRO-MAZE"} {
		if !f.ran(w) {
			t.Errorf("missing %q\nran:\n%s", w, strings.Join(f.cmds, "\n"))
		}
	}
	if f.ran("iptables -D TARPIT-PRO 1") {
		t.Error("ban DROP rule deleted")
	}
	// Sets go only after the chains that reference them.
	if !f.ran("ipset destroy tarpit-pro-maze4") || !f.ran("ipset destroy tarpit-pro-maze6") {
		t.Errorf("maze sets not destroyed:\n%s", strings.Join(f.cmds, "\n"))
	}
	if f.index("ipset destroy tarpit-pro-maze4") < f.index("ip6tables -t nat -X TARPIT-PRO-MAZE") {
		t.Error("set destroyed while a chain may still reference it")
	}
	if i.mazeOn != nil || i.mazeHTTP != 0 {
		t.Error("maze state not cleared")
	}
}

func TestParseIptablesRulesKeepsNumberingWithMazeAccept(t *testing.T) {
	rules := parseIptablesRules(`-N TARPIT-PRO
-A TARPIT-PRO -p tcp -m conntrack --ctstate DNAT -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j ACCEPT
-A TARPIT-PRO -s 203.0.113.5/32 -j DROP
`)
	if len(rules) != 2 || rules[0] != nil || rules[1].String() != "203.0.113.5" {
		t.Fatalf("got %v", rules)
	}
}

func TestIptablesEnableMazeUsesIpset(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["iptables -S TARPIT-PRO"] = `-N TARPIT-PRO
-A TARPIT-PRO -p tcp -m conntrack --ctstate DNAT -m multiport --dports 1,2 -m comment --comment tarpit-pro-maze -j ACCEPT
-A TARPIT-PRO -s 203.0.113.5/32 -m comment --comment "tarpit-pro:x" -j DROP
-A TARPIT-PRO -s 203.0.113.6/32 -j DROP
`
	f.outputs["ip6tables -S TARPIT-PRO"] = "-N TARPIT-PRO\n-A TARPIT-PRO -s 2001:db8::7/128 -j DROP\n"
	f.outputs["iptables -S INPUT"] = "-P INPUT DROP\n-A INPUT -j TARPIT-PRO\n-A INPUT -j ufw-before-input\n"
	f.outputs["ip6tables -S INPUT"] = "-P INPUT ACCEPT\n-A INPUT -j TARPIT-PRO\n"
	i := newTestIptables()
	if err := i.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}

	// Every existing ban lands in the sets through one restore call.
	if n := f.count("ipset -exist restore"); n != 1 {
		t.Fatalf("ipset restore ran %d times", n)
	}
	in := f.stdin["ipset -exist restore"]
	for _, w := range []string{
		"create tarpit-pro-maze4 hash:ip family inet maxelem 1048576\n",
		"create tarpit-pro-maze6 hash:ip family inet6 maxelem 1048576\n",
		"flush tarpit-pro-maze4\n",
		"add tarpit-pro-maze4 203.0.113.5\n",
		"add tarpit-pro-maze4 203.0.113.6\n",
		"add tarpit-pro-maze6 2001:db8::7\n",
	} {
		if !strings.Contains(in, w) {
			t.Errorf("restore input lacks %q:\n%s", w, in)
		}
	}
	if strings.Count(in, "\nadd ") != 3 {
		t.Errorf("restore input:\n%s", in)
	}
	if f.count("ipset -exist add") != 0 || f.count("ipset add") != 0 {
		t.Error("per-address ipset spawns during enable")
	}

	want := []string{
		"iptables -t nat -F TARPIT-PRO-MAZE",
		"iptables -t nat -A TARPIT-PRO-MAZE -p tcp --dport 80 -m set --match-set tarpit-pro-maze4 src -j REDIRECT --to-ports 48080",
		"iptables -t nat -A TARPIT-PRO-MAZE -p tcp --dport 443 -m set --match-set tarpit-pro-maze4 src -j REDIRECT --to-ports 48443",
		"ip6tables -t nat -A TARPIT-PRO-MAZE -p tcp --dport 80 -m set --match-set tarpit-pro-maze6 src -j REDIRECT --to-ports 48080",
		"ip6tables -t nat -A TARPIT-PRO-MAZE -p tcp --dport 443 -m set --match-set tarpit-pro-maze6 src -j REDIRECT --to-ports 48443",
		"iptables -D TARPIT-PRO 1",
		"iptables -I TARPIT-PRO 1 -p tcp -m conntrack --ctstate DNAT -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j ACCEPT",
		"ip6tables -I TARPIT-PRO 1 -p tcp -m conntrack --ctstate DNAT -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j ACCEPT",
	}
	for _, w := range want {
		if !f.ran(w) {
			t.Errorf("missing %q\nran:\n%s", w, strings.Join(f.cmds, "\n"))
		}
	}
	if f.count("iptables -t nat -A") != 3 || f.count("ip6tables -t nat -A") != 3 {
		t.Errorf("want the exemption RETURN plus two redirect rules per family:\n%s", strings.Join(f.cmds, "\n"))
	}
	// Our jump is already first in INPUT, so the DROP policy cannot pre-empt
	// the accept and nothing is moved.
	if f.count("iptables -I INPUT") != 0 || f.count("iptables -D INPUT") != 0 {
		t.Error("INPUT jump moved although already first")
	}
	if f.count("iptables -t nat -N") != 0 || f.count("iptables -t nat -I PREROUTING") != 0 {
		t.Error("existing nat chain or hook recreated")
	}
	// The ipset restore must come before the rules that reference the sets.
	if f.index("ipset -exist restore") > f.index("iptables -t nat -A TARPIT-PRO-MAZE -p tcp --dport 80 -m set --match-set tarpit-pro-maze4 src -j REDIRECT --to-ports 48080") {
		t.Error("redirect rule added before the set exists")
	}
}

func TestIptablesEnableMazeMovesJumpAheadOfDrop(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["iptables -S INPUT"] = `-P INPUT ACCEPT
-A INPUT -j f2b-sshd
-A INPUT -p tcp --dport 48080 -j DROP
-A INPUT -j TARPIT-PRO
`
	i := newTestIptables()
	if err := i.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	ins, del := f.index("iptables -I INPUT 1 -j TARPIT-PRO"), f.index("iptables -D INPUT 4")
	if ins < 0 || del < 0 || del < ins {
		t.Fatalf("jump not moved to the top (insert before delete):\n%s", strings.Join(f.cmds, "\n"))
	}
}

func TestIptablesEnableMazeWithoutIpset(t *testing.T) {
	f := installFakeFW(t)
	f.noIpset = true
	i := newTestIptables()
	for k := 0; k < 2; k++ {
		err := i.EnableMaze(48080, 48443)
		if !errors.Is(err, ErrMazeUnsupported) {
			t.Fatalf("want ErrMazeUnsupported, got %v", err)
		}
		if !strings.Contains(err.Error(), "ipset") {
			t.Errorf("error does not name ipset: %v", err)
		}
	}
	if i.mazeOn["iptables"] {
		t.Fatal("maze marked on")
	}
	// Phase 1 per-address rules are swept, and no redirect is built.
	if !f.ran("iptables -t nat -X TARPIT-PRO-MAZE") || !f.ran("ip6tables -t nat -X TARPIT-PRO-MAZE") {
		t.Errorf("old maze chain not removed:\n%s", strings.Join(f.cmds, "\n"))
	}
	if f.count("iptables -t nat -A") != 0 || f.count("ipset") != 0 || f.count("iptables -I TARPIT-PRO") != 0 {
		t.Errorf("maze built without ipset:\n%s", strings.Join(f.cmds, "\n"))
	}
}

func TestIptablesEnableMazeCreatesChainAndHook(t *testing.T) {
	f := installFakeFW(t)
	f.fail["iptables -t nat -n -L TARPIT-PRO-MAZE"] = true
	f.fail["iptables -t nat -C PREROUTING -j TARPIT-PRO-MAZE"] = true
	i := newTestIptables()
	if err := i.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"iptables -t nat -N TARPIT-PRO-MAZE", "iptables -t nat -I PREROUTING 1 -j TARPIT-PRO-MAZE"} {
		if !f.ran(w) {
			t.Errorf("missing %q", w)
		}
	}
}

func TestIptablesIPv6NatMissingIsNotFatal(t *testing.T) {
	f := installFakeFW(t)
	f.fail["ip6tables -t nat -n -L TARPIT-PRO-MAZE"] = true
	f.fail["ip6tables -t nat -N TARPIT-PRO-MAZE"] = true
	i := newTestIptables()
	if err := i.EnableMaze(48080, 48443); err != nil {
		t.Fatalf("IPv6 nat failure should only be logged: %v", err)
	}
	if !i.mazeOn["iptables"] || i.mazeOn["ip6tables"] {
		t.Fatalf("mazeOn = %v", i.mazeOn)
	}
	f.cmds = nil
	i.mazeOnBan("ip6tables", net.ParseIP("2001:db8::9"))
	i.mazeOnUnban("ip6tables", net.ParseIP("2001:db8::9"))
	if len(f.cmds) != 0 {
		t.Fatalf("IPv6 maze commands ran with IPv6 maze off: %v", f.cmds)
	}
}

func TestIptablesEnableMazeIPv4FailureIsFatal(t *testing.T) {
	f := installFakeFW(t)
	f.fail["iptables -t nat -n -L TARPIT-PRO-MAZE"] = true
	f.fail["iptables -t nat -N TARPIT-PRO-MAZE"] = true
	i := newTestIptables()
	if err := i.EnableMaze(48080, 48443); err == nil {
		t.Fatal("expected error")
	}
	if i.mazeOn["iptables"] {
		t.Fatal("maze marked on after failure")
	}
}

func TestIptablesEnableMazeRestoreFailureIsFatal(t *testing.T) {
	f := installFakeFW(t)
	f.fail["ipset -exist restore"] = true
	i := newTestIptables()
	if err := i.EnableMaze(48080, 48443); err == nil {
		t.Fatal("expected error")
	}
	if f.count("iptables -t nat -A") != 0 {
		t.Error("redirect added although the sets could not be loaded")
	}
}

func TestIptablesMazeBanUnbanUseSet(t *testing.T) {
	f := installFakeFW(t)
	i := newTestIptables()
	v4, v6 := net.ParseIP("198.51.100.4"), net.ParseIP("2001:db8::4")

	i.mazeOnBan("iptables", v4)
	i.mazeOnUnban("iptables", v4)
	if len(f.cmds) != 0 {
		t.Fatalf("commands ran with maze off: %v", f.cmds)
	}

	i.mazeOn = map[string]bool{"iptables": true, "ip6tables": true}
	i.mazeOnBan("iptables", v4)
	i.mazeOnBan("ip6tables", v6)
	i.mazeOnUnban("iptables", v4)
	want := []string{
		"ipset -exist add tarpit-pro-maze4 198.51.100.4",
		"ipset -exist add tarpit-pro-maze6 2001:db8::4",
		"ipset -exist del tarpit-pro-maze4 198.51.100.4",
	}
	if strings.Join(f.cmds, "|") != strings.Join(want, "|") {
		t.Fatalf("one ipset call per ban or unban expected, got %v", f.cmds)
	}
}

type mazeBackend struct {
	recordingBackend
	enabled [][2]int
	disable int
	failOn  bool
}

func (b *mazeBackend) EnableMaze(h, s int) error {
	b.enabled = append(b.enabled, [2]int{h, s})
	if b.failOn {
		return errors.New("nat unavailable")
	}
	return nil
}
func (b *mazeBackend) DisableMaze() error { b.disable++; return nil }

func TestManagerEnableMaze(t *testing.T) {
	installFakeFW(t)
	b := &mazeBackend{}
	m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
	if err := m.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	if err := m.EnableMaze(80, 48443); err == nil {
		t.Fatal("port 80 accepted")
	}
	if err := m.DisableMaze(); err != nil {
		t.Fatal(err)
	}
	if len(b.enabled) != 1 || b.enabled[0] != [2]int{48080, 48443} || b.disable != 1 {
		t.Fatalf("enabled %v disabled %d", b.enabled, b.disable)
	}
}

func TestManagerEnableMazeUnsupportedBackend(t *testing.T) {
	f := installFakeFW(t)
	for _, b := range []Backend{&recordingBackend{}, &Fail2banBackend{}, &PfctlBackend{}, &WindowsFirewallBackend{}, &NoopBackend{}} {
		m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
		for k := 0; k < 2; k++ {
			err := m.EnableMaze(48080, 48443)
			if !errors.Is(err, ErrMazeUnsupported) {
				t.Fatalf("%T: want ErrMazeUnsupported, got %v", b, err)
			}
			if !strings.Contains(err.Error(), m.BackendName()) {
				t.Errorf("%T: error does not name the backend: %v", b, err)
			}
		}
		if err := m.DisableMaze(); err != nil {
			t.Fatalf("%T: disable should be a no-op, got %v", b, err)
		}
		if _, ok := b.(MazeRedirector); ok {
			t.Errorf("%T claims maze support", b)
		}
	}
	if len(f.cmds) != 0 {
		t.Errorf("firewall touched on unsupported backends: %v", f.cmds)
	}
}

func TestManagerMazeOpensAndClosesUfw(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["ufw status"] = "Status: active\n\nTo Action From\n"
	b := &mazeBackend{}
	m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
	if err := m.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"ufw allow proto tcp to any port 48080 comment tarpit-pro maze",
		"ufw allow proto tcp to any port 48443 comment tarpit-pro maze",
	} {
		if !f.ran(w) {
			t.Errorf("missing %q\nran:\n%s", w, strings.Join(f.cmds, "\n"))
		}
	}
	if f.count("firewall-cmd --add-port") != 0 {
		t.Error("firewalld touched while not running")
	}

	// Port change: the old HTTP port closes, the unchanged one stays.
	f.cmds = nil
	if err := m.EnableMaze(48081, 48443); err != nil {
		t.Fatal(err)
	}
	if !f.ran("ufw delete allow proto tcp to any port 48080") || !f.ran("ufw allow proto tcp to any port 48081 comment tarpit-pro maze") {
		t.Errorf("port change not applied:\n%s", strings.Join(f.cmds, "\n"))
	}
	if f.count("ufw allow proto tcp to any port 48443") != 0 || f.count("ufw delete allow proto tcp to any port 48443") != 0 {
		t.Errorf("unchanged port touched:\n%s", strings.Join(f.cmds, "\n"))
	}

	f.cmds = nil
	if err := m.DisableMaze(); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"ufw delete allow proto tcp to any port 48081", "ufw delete allow proto tcp to any port 48443"} {
		if !f.ran(w) {
			t.Errorf("missing %q\nran:\n%s", w, strings.Join(f.cmds, "\n"))
		}
	}
	if f.count("ufw delete allow proto tcp to any port 48080") != 0 {
		t.Error("already closed port closed again")
	}
}

func TestManagerMazeLeavesOperatorUfwRule(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["ufw status"] = "Status: active\n"
	f.outputs["ufw allow proto tcp to any port 48080 comment tarpit-pro maze"] = "Skipping adding existing rule\nSkipping adding existing rule (v6)\n"
	m := &Manager{backend: &mazeBackend{}, cache: NewCache(), duration: time.Hour}
	if err := m.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	if err := m.DisableMaze(); err != nil {
		t.Fatal(err)
	}
	if f.ran("ufw delete allow proto tcp to any port 48080") {
		t.Error("removed a ufw rule the agent did not add")
	}
	if !f.ran("ufw delete allow proto tcp to any port 48443") {
		t.Error("own rule not removed")
	}
}

func TestManagerMazeSweepsStaleUfwRules(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["ufw status"] = "Status: active\n"
	f.outputs["ufw status numbered"] = `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 40000/tcp                  ALLOW IN    Anywhere                   # tarpit-pro maze
[ 3] 48080/tcp                  ALLOW IN    Anywhere                   # tarpit-pro maze
[ 4] 40000/tcp (v6)             ALLOW IN    Anywhere (v6)              # tarpit-pro maze
[ 5] 40000/tcp (v6)             ALLOW IN    Anywhere (v6)              # someone else
`
	m := &Manager{backend: &mazeBackend{}, cache: NewCache(), duration: time.Hour}
	if err := m.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	// A restart with new ports: the rules left for 40000 go, highest first;
	// the current port and other rules stay.
	if f.index("ufw --force delete 4") < 0 || f.index("ufw --force delete 2") < f.index("ufw --force delete 4") {
		t.Fatalf("stale rules not swept highest first:\n%s", strings.Join(f.cmds, "\n"))
	}
	for _, n := range []string{"1", "3", "5"} {
		if f.ran("ufw --force delete " + n) {
			t.Errorf("rule %s deleted", n)
		}
	}
}

func TestManagerMazeFirewalldRuntimeOnly(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["firewall-cmd --state"] = "running\n"
	f.outputs["firewall-cmd --query-port=48080/tcp"] = "no\n"
	f.fail["firewall-cmd --query-port=48080/tcp"] = true
	f.outputs["firewall-cmd --query-port=48443/tcp"] = "yes\n"
	m := &Manager{backend: &mazeBackend{}, cache: NewCache(), duration: time.Hour}
	if err := m.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	if !f.ran("firewall-cmd --add-port=48080/tcp") || f.ran("firewall-cmd --add-port=48443/tcp") {
		t.Fatalf("add-port:\n%s", strings.Join(f.cmds, "\n"))
	}
	for _, c := range f.cmds {
		if strings.Contains(c, "--permanent") {
			t.Errorf("permanent firewalld change: %s", c)
		}
	}
	if err := m.DisableMaze(); err != nil {
		t.Fatal(err)
	}
	if !f.ran("firewall-cmd --remove-port=48080/tcp") || f.ran("firewall-cmd --remove-port=48443/tcp") {
		t.Fatalf("remove-port:\n%s", strings.Join(f.cmds, "\n"))
	}
}

func TestManagerMazeBackendFailureClosesHostPorts(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["ufw status"] = "Status: active\n"
	b := &mazeBackend{failOn: true}
	m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
	if err := m.EnableMaze(48080, 48443); err == nil {
		t.Fatal("expected error")
	}
	if !f.ran("ufw delete allow proto tcp to any port 48080") || !f.ran("ufw delete allow proto tcp to any port 48443") {
		t.Errorf("host ports left open:\n%s", strings.Join(f.cmds, "\n"))
	}
	if b.disable != 1 {
		t.Errorf("partial redirect not removed (disable=%d)", b.disable)
	}
}

func TestManagerMazeUfwFailureAbortsEnable(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["ufw status"] = "Status: active\n"
	f.fail["ufw allow proto tcp to any port 48443 comment tarpit-pro maze"] = true
	b := &mazeBackend{}
	m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
	if err := m.EnableMaze(48080, 48443); err == nil {
		t.Fatal("expected error")
	}
	if len(b.enabled) != 0 {
		t.Error("redirect enabled although the host firewall would drop it")
	}
	if !f.ran("ufw delete allow proto tcp to any port 48080") {
		t.Error("port opened before the failure left open")
	}
}

func TestParseMazeExempt(t *testing.T) {
	got := parseMazeExempt([]string{
		"104.16.0.0/13", "104.16.5.0/24", "104.16.5.7", " 198.51.100.9 ", "198.51.100.9/32",
		"2400:cb00::/32", "2400:cb00:1::/48", "2001:db8::1", "::ffff:203.0.113.4",
		"not-an-ip", "0.0.0.0/0", "::/0", "10.0.0.0/33", "",
	})
	if strings.Join(got.v4, ",") != "104.16.0.0/13,198.51.100.9/32,203.0.113.4/32" {
		t.Errorf("v4 = %v", got.v4)
	}
	if strings.Join(got.v6, ",") != "2400:cb00::/32,2001:db8::1/128" {
		t.Errorf("v6 = %v", got.v6)
	}
}

func cdnRanges(n int) []string {
	out := make([]string, 0, n)
	for k := 0; k < n; k++ {
		out = append(out, net.IPv4(byte(20+k/250), byte(k%250), 0, 0).String()+"/16")
	}
	return out
}

func TestNftMazeExemptSetsAndOrder(t *testing.T) {
	f := installFakeFW(t)
	n := &NftablesBackend{initialized: true}
	m := &Manager{backend: n, cache: NewCache(), duration: time.Hour}
	// Stored while off, applied by EnableMaze.
	if err := m.SetMazeExempt([]string{"104.16.0.0/13", "2400:cb00::/32", "bogus"}); err != nil {
		t.Fatal(err)
	}
	if f.count("nft") != 0 {
		t.Fatalf("firewall touched while the maze is off: %v", f.cmds)
	}
	if err := m.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	script := f.stdin["nft -f -"]
	for _, w := range []string{
		"add set inet tarpit-pro maze_exempt4 { type ipv4_addr; flags interval; }\n",
		"add set inet tarpit-pro maze_exempt6 { type ipv6_addr; flags interval; }\n",
		"flush set inet tarpit-pro maze_exempt4\n",
		"add element inet tarpit-pro maze_exempt4 { 104.16.0.0/13 }\n",
		"add element inet tarpit-pro maze_exempt6 { 2400:cb00::/32 }\n",
	} {
		if !strings.Contains(script, w) {
			t.Errorf("nft script lacks %q:\n%s", w, script)
		}
	}
	ret4 := f.index(`nft add rule inet tarpit-pro maze ip saddr @maze_exempt4 return comment "TarPit.pro: maze"`)
	ret6 := f.index(`nft add rule inet tarpit-pro maze ip6 saddr @maze_exempt6 return comment "TarPit.pro: maze"`)
	red := f.index(`nft add rule inet tarpit-pro maze ip saddr @banned tcp dport 80 redirect to :48080 comment "TarPit.pro: maze"`)
	load, flush := f.index("nft -f -"), f.index("nft flush chain inet tarpit-pro maze")
	if ret4 < 0 || ret6 < 0 || red < 0 || ret4 > red || ret6 > red {
		t.Fatalf("exemption returns must precede redirects:\n%s", strings.Join(f.cmds, "\n"))
	}
	if load < 0 || load > flush {
		t.Error("exemption sets loaded after the chain was rebuilt")
	}

	// A live update is one atomic nft transaction whatever the list size.
	f.cmds = nil
	if err := m.SetMazeExempt(cdnRanges(1500)); err != nil {
		t.Fatal(err)
	}
	if len(f.cmds) != 1 || f.cmds[0] != "nft -f -" {
		t.Fatalf("live update ran %v", f.cmds)
	}
	script = f.stdin["nft -f -"]
	if strings.Count(script, "add element") != 1 || strings.Count(script, "/16") != 1500 ||
		strings.Index(script, "flush set inet tarpit-pro maze_exempt4") > strings.Index(script, "add element inet tarpit-pro maze_exempt4") {
		t.Errorf("update script:\n%.400s", script)
	}
	if strings.Contains(script, "maze_exempt6 {  }") || strings.Contains(script, "add element inet tarpit-pro maze_exempt6") {
		t.Error("empty element list emitted")
	}

	f.fail["nft -f -"] = true
	if err := m.SetMazeExempt([]string{"1.2.3.4"}); err == nil {
		t.Error("load failure not reported")
	}
	delete(f.fail, "nft -f -")

	f.cmds = nil
	if err := m.DisableMaze(); err != nil {
		t.Fatal(err)
	}
	ch, s4, s6 := f.index("nft delete chain inet tarpit-pro maze"), f.index("nft delete set inet tarpit-pro maze_exempt4"), f.index("nft delete set inet tarpit-pro maze_exempt6")
	if ch < 0 || s4 < ch || s6 < ch {
		t.Errorf("sets must be deleted after the chain:\n%s", strings.Join(f.cmds, "\n"))
	}
	f.cmds = nil
	if err := m.SetMazeExempt([]string{"1.2.3.4"}); err != nil || len(f.cmds) != 0 {
		t.Errorf("update with the maze off touched the firewall: %v %v", err, f.cmds)
	}
}

func TestIptablesMazeExemptSets(t *testing.T) {
	f := installFakeFW(t)
	i := newTestIptables()
	m := &Manager{backend: i, cache: NewCache(), duration: time.Hour}
	if err := m.SetMazeExempt([]string{"104.16.0.0/13", "2400:cb00::/32"}); err != nil {
		t.Fatal(err)
	}
	if len(f.cmds) != 0 {
		t.Fatalf("firewall touched while the maze is off: %v", f.cmds)
	}
	if err := m.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	if n := f.count("ipset -exist restore"); n != 1 {
		t.Fatalf("ipset restore ran %d times on enable", n)
	}
	in := f.stdin["ipset -exist restore"]
	for _, w := range []string{
		"create tarpit-pro-mazex4 hash:net family inet\n",
		"create tarpit-pro-mazex6 hash:net family inet6\n",
		"flush tarpit-pro-mazex4t\n",
		"add tarpit-pro-mazex4t 104.16.0.0/13\n",
		"add tarpit-pro-mazex6t 2400:cb00::/32\n",
		"swap tarpit-pro-mazex4t tarpit-pro-mazex4\n",
		"destroy tarpit-pro-mazex6t\n",
	} {
		if !strings.Contains(in, w) {
			t.Errorf("restore input lacks %q:\n%s", w, in)
		}
	}
	if strings.Index(in, "add tarpit-pro-mazex4t") > strings.Index(in, "swap tarpit-pro-mazex4t") {
		t.Error("swap before the scratch set is filled")
	}
	for _, fam := range []struct{ bin, x, s string }{{"iptables", "tarpit-pro-mazex4", "tarpit-pro-maze4"}, {"ip6tables", "tarpit-pro-mazex6", "tarpit-pro-maze6"}} {
		ret := f.index(fam.bin + " -t nat -A TARPIT-PRO-MAZE -m set --match-set " + fam.x + " src -j RETURN")
		red := f.index(fam.bin + " -t nat -A TARPIT-PRO-MAZE -p tcp --dport 80 -m set --match-set " + fam.s + " src -j REDIRECT --to-ports 48080")
		if ret < 0 || red < 0 || ret > red {
			t.Errorf("%s: RETURN must precede the redirects:\n%s", fam.bin, strings.Join(f.cmds, "\n"))
		}
	}

	f.cmds = nil
	if err := m.SetMazeExempt(cdnRanges(1500)); err != nil {
		t.Fatal(err)
	}
	if len(f.cmds) != 1 || f.cmds[0] != "ipset -exist restore" {
		t.Fatalf("live update ran %v", f.cmds)
	}
	if strings.Count(f.stdin["ipset -exist restore"], "add tarpit-pro-mazex4t ") != 1500 {
		t.Error("update did not carry every range")
	}

	f.cmds = nil
	if err := m.DisableMaze(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"tarpit-pro-mazex4", "tarpit-pro-mazex6"} {
		if k := f.index("ipset destroy " + s); k < 0 || k < f.index("ip6tables -t nat -X TARPIT-PRO-MAZE") {
			t.Errorf("%s not destroyed after the chains:\n%s", s, strings.Join(f.cmds, "\n"))
		}
	}
}

func TestSetMazeExemptUnsupportedBackend(t *testing.T) {
	f := installFakeFW(t)
	for _, b := range []Backend{&recordingBackend{}, &Fail2banBackend{}, &PfctlBackend{}, &NoopBackend{}, &mazeBackend{}} {
		m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
		if err := m.SetMazeExempt([]string{"104.16.0.0/13"}); err != nil {
			t.Errorf("%T: %v", b, err)
		}
	}
	if len(f.cmds) != 0 {
		t.Errorf("firewall touched: %v", f.cmds)
	}
}

func TestNftMazeTearsDownIptablesLeftovers(t *testing.T) {
	for _, enable := range []bool{true, false} {
		f := installFakeFW(t)
		f.fail["ip6tables -t nat -n -L TARPIT-PRO-MAZE"] = true
		f.fail["iptables-legacy -t nat -n -L TARPIT-PRO-MAZE"] = true
		f.fail["ip6tables-legacy -t nat -n -L TARPIT-PRO-MAZE"] = true
		f.fail["iptables -t nat -D PREROUTING -j TARPIT-PRO-MAZE"] = true
		f.outputs["ipset list -n"] = "f2b-sshd\ntarpit-pro-maze4\ntarpit-pro-mazex6\n"
		orig := fwLookPath
		fwLookPath = func(file string) (string, error) {
			if strings.HasSuffix(file, "-legacy") {
				return "", errors.New("not found")
			}
			return orig(file)
		}
		n := &NftablesBackend{initialized: true}
		var err error
		if enable {
			err = n.EnableMaze(48080, 48443)
		} else {
			err = n.DisableMaze()
		}
		fwLookPath = orig
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{"iptables -t nat -X TARPIT-PRO-MAZE", "ipset destroy tarpit-pro-maze4", "ipset destroy tarpit-pro-mazex6"} {
			if !f.ran(w) {
				t.Errorf("enable=%v: missing %q\nran:\n%s", enable, w, strings.Join(f.cmds, "\n"))
			}
		}
		if f.ran("ipset destroy f2b-sshd") || f.ran("ip6tables -t nat -X TARPIT-PRO-MAZE") || f.count("iptables-legacy") != 0 {
			t.Errorf("enable=%v: touched something not ours:\n%s", enable, strings.Join(f.cmds, "\n"))
		}
	}
}

func TestNftMazeLeftoverTeardownFailureIsNotFatal(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["ipset list -n"] = "tarpit-pro-maze4\n"
	f.fail["ipset destroy tarpit-pro-maze4"] = true
	f.fail["iptables -t nat -X TARPIT-PRO-MAZE"] = true
	n := &NftablesBackend{initialized: true}
	if err := n.EnableMaze(48080, 48443); err != nil {
		t.Fatalf("leftover cleanup failure must not fail enable: %v", err)
	}
}

func TestIptablesMazeTearsDownNftLeftovers(t *testing.T) {
	for _, enable := range []bool{true, false} {
		f := installFakeFW(t)
		f.outputs["nft -a list chain inet tarpit-pro input"] =
			"ct status dnat tcp dport { 48080, 48443 } accept comment \"TarPit.pro: maze\" # handle 21\n" +
				"ip saddr @banned drop comment \"TarPit.pro: drop banned IPs\" # handle 3\n"
		i := newTestIptables()
		var err error
		if enable {
			err = i.EnableMaze(48080, 48443)
		} else {
			err = i.DisableMaze()
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{
			"nft delete chain inet tarpit-pro maze",
			"nft delete set inet tarpit-pro maze_exempt4",
			"nft delete set inet tarpit-pro maze_exempt6",
			"nft delete rule inet tarpit-pro input handle 21",
		} {
			if !f.ran(w) {
				t.Errorf("enable=%v: missing %q\nran:\n%s", enable, w, strings.Join(f.cmds, "\n"))
			}
		}
		if f.ran("nft delete rule inet tarpit-pro input handle 3") || f.count("nft delete table") != 0 || f.count("nft delete set inet tarpit-pro banned") != 0 {
			t.Errorf("enable=%v: nft ban objects touched", enable)
		}
	}
	// Without nft nothing is attempted.
	f := installFakeFW(t)
	orig := fwLookPath
	fwLookPath = func(file string) (string, error) {
		if file == "nft" {
			return "", errors.New("not found")
		}
		return orig(file)
	}
	defer func() { fwLookPath = orig }()
	if err := newTestIptables().DisableMaze(); err != nil {
		t.Fatal(err)
	}
	if f.count("nft") != 0 {
		t.Errorf("nft run although missing: %v", f.cmds)
	}
}

type cleanupMazeBackend struct {
	mazeBackend
	cleaned int
}

func (b *cleanupMazeBackend) Cleanup() error { b.cleaned++; return nil }

func TestManagerCleanupRemovesUfwMazeRules(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["ufw status"] = "Status: active\n"
	f.outputs["ufw status numbered"] = `Status: active

[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 40000/tcp                  ALLOW IN    Anywhere                   # tarpit-pro maze
[ 3] 40000/tcp (v6)             ALLOW IN    Anywhere (v6)              # tarpit-pro maze
`
	f.outputs["firewall-cmd --state"] = "running\n"
	f.fail["firewall-cmd --query-port=48080/tcp"] = true
	f.fail["firewall-cmd --query-port=48443/tcp"] = true
	b := &cleanupMazeBackend{}
	m := &Manager{backend: b, cache: NewCache(), duration: time.Hour}
	if err := m.EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	f.cmds = nil
	if err := m.Cleanup(); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"ufw delete allow proto tcp to any port 48080",
		"ufw delete allow proto tcp to any port 48443",
		"ufw --force delete 3",
		"ufw --force delete 2",
		"firewall-cmd --remove-port=48080/tcp",
		"firewall-cmd --remove-port=48443/tcp",
	} {
		if !f.ran(w) {
			t.Errorf("missing %q\nran:\n%s", w, strings.Join(f.cmds, "\n"))
		}
	}
	if f.ran("ufw --force delete 1") {
		t.Error("operator rule deleted")
	}
	if b.disable != 1 || b.cleaned != 1 {
		t.Errorf("disable=%d cleaned=%d", b.disable, b.cleaned)
	}
}

func TestManagerCleanupRemovesInactiveUfwMazeRules(t *testing.T) {
	f := installFakeFW(t)
	f.outputs["ufw status"] = "Status: inactive\n"
	f.outputs["ufw show added"] = `Added user rules (see 'ufw status' for running firewall):
ufw allow 22/tcp
ufw allow proto tcp to any port 40000 comment 'tarpit-pro maze'
ufw allow proto tcp to any port 40001 comment 'something else'
ufw allow proto tcp to any port 40002 comment 'tarpit-pro maze'
`
	m := &Manager{backend: &mazeBackend{}, cache: NewCache(), duration: time.Hour}
	if err := m.Cleanup(); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"ufw delete allow proto tcp to any port 40000", "ufw delete allow proto tcp to any port 40002"} {
		if !f.ran(w) {
			t.Errorf("missing %q\nran:\n%s", w, strings.Join(f.cmds, "\n"))
		}
	}
	if f.ran("ufw delete allow proto tcp to any port 40001") || f.ran("ufw delete allow 22/tcp") {
		t.Error("rule not ours deleted")
	}
}

// The maze ports are open to all in ufw, so our own chain must drop whoever
// was not redirected, with the accept for redirected traffic above that drop.
func TestMazePortsClosedToDirectConnections(t *testing.T) {
	f := installFakeFW(t)
	if err := (&NftablesBackend{initialized: true}).EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	if err := newTestIptables().EnableMaze(48080, 48443); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]string{
		{`nft insert rule inet tarpit-pro input tcp dport { 48080, 48443 } drop comment "TarPit.pro: maze"`,
			`nft insert rule inet tarpit-pro input ct status dnat tcp dport { 48080, 48443 } accept comment "TarPit.pro: maze"`},
		{"iptables -I TARPIT-PRO 1 -p tcp -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j DROP",
			"iptables -I TARPIT-PRO 1 -p tcp -m conntrack --ctstate DNAT -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j ACCEPT"},
		{"ip6tables -I TARPIT-PRO 1 -p tcp -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j DROP",
			"ip6tables -I TARPIT-PRO 1 -p tcp -m conntrack --ctstate DNAT -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j ACCEPT"},
	} {
		drop, accept := f.index(r[0]), f.index(r[1])
		if drop < 0 || accept < drop {
			t.Errorf("drop at %d, accept at %d for %q", drop, accept, r[0])
		}
	}
}

func TestIptablesMazeDropIsRemovedAndNotABan(t *testing.T) {
	f := installFakeFW(t)
	listing := `-N TARPIT-PRO
-A TARPIT-PRO -p tcp -m conntrack --ctstate DNAT -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j ACCEPT
-A TARPIT-PRO -p tcp -m multiport --dports 48080,48443 -m comment --comment tarpit-pro-maze -j DROP
-A TARPIT-PRO -s 203.0.113.5/32 -m comment --comment "tarpit-pro:x" -j DROP
`
	f.outputs["iptables -S TARPIT-PRO"] = listing
	if err := newTestIptables().deleteMazeRules("iptables"); err != nil {
		t.Fatal(err)
	}
	if f.index("iptables -D TARPIT-PRO 2") < 0 || f.index("iptables -D TARPIT-PRO 1") < f.index("iptables -D TARPIT-PRO 2") || f.count("iptables -D") != 2 {
		t.Errorf("deletes: %v", f.cmds)
	}
	rules := parseIptablesRules(listing)
	if len(rules) != 3 || rules[0] != nil || rules[1] != nil || rules[2].String() != "203.0.113.5" {
		t.Errorf("bans parsed as %v", rules)
	}
}
