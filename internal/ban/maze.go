package ban

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// MazeRedirector is implemented by backends that can send banned sources
// connecting to TCP 80/443 to the agent's maze listeners instead of dropping
// them.
type MazeRedirector interface {
	EnableMaze(httpPort, httpsPort int) error
	DisableMaze() error
}

// ErrMazeUnsupported is returned by EnableMaze when the ban backend cannot
// redirect banned sources, so the agent never reports the maze as on.
var ErrMazeUnsupported = errors.New("maze redirect not supported")

const (
	nftMazeChain     = "maze"
	nftMazeComment   = "TarPit.pro: maze"
	iptMazeChain     = "TARPIT-PRO-MAZE"
	iptMazeComment   = "tarpit-pro-maze"
	ipsetMaze4       = "tarpit-pro-maze4"
	ipsetMaze6       = "tarpit-pro-maze6"
	mazeMaxDeletions = 32
	ufwMazeComment   = "tarpit-pro maze"
	nftMazeExempt4   = "maze_exempt4"
	nftMazeExempt6   = "maze_exempt6"
	ipsetMazeX4      = "tarpit-pro-mazex4"
	ipsetMazeX6      = "tarpit-pro-mazex6"
	// Swap sources: the live exemption sets are replaced atomically so an
	// exempt address is never redirected while the list is reloaded.
	ipsetMazeX4Tmp = "tarpit-pro-mazex4t"
	ipsetMazeX6Tmp = "tarpit-pro-mazex6t"
)

// hash:ip grows on demand, so a generous ceiling costs nothing until used
// and keeps a large ban list from failing the restore.
const ipsetMazeMaxElem = 1 << 20

// fwExec runs a firewall command and returns its stdout. Every maze code path
// goes through it so tests can record the commands instead of touching the
// host firewall.
var fwExec = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).Output()
}

// fwExecInput is fwExec with stdin, for `ipset restore`.
var fwExecInput = func(stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.Output()
}

var fwLookPath = exec.LookPath

func fwErr(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}

func validateMazePorts(httpPort, httpsPort int) error {
	for _, p := range []int{httpPort, httpsPort} {
		if p < 1 || p > 65535 {
			return fmt.Errorf("maze port %d out of range", p)
		}
		// Redirecting 80 to 80 would loop banned sources back into the
		// customer's own web server.
		if p == 80 || p == 443 {
			return fmt.Errorf("maze port %d collides with the redirected web ports", p)
		}
	}
	if httpPort == httpsPort {
		return fmt.Errorf("maze HTTP and HTTPS ports must differ (both %d)", httpPort)
	}
	return nil
}

// mazeHostPorts are the maze ports this agent opened in a host firewall, so
// disable removes exactly those and leaves the operator's own rules alone.
type mazeHostPorts struct {
	ufw       []int
	firewalld []int
}

// EnableMaze turns on the firewall redirect. Backends without redirect
// support return an error wrapping ErrMazeUnsupported. Safe to call again
// with the same or new ports.
func (m *Manager) EnableMaze(httpPort, httpsPort int) error {
	if err := validateMazePorts(httpPort, httpsPort); err != nil {
		return err
	}
	r, ok := m.backend.(MazeRedirector)
	if !ok {
		m.mazeUnsupported.Do(func() {
			log.Printf("Maze redirect not supported by the %s ban backend; banned IPs stay dropped", m.BackendName())
		})
		return fmt.Errorf("%s ban backend: %w", m.BackendName(), ErrMazeUnsupported)
	}
	m.mazeMu.Lock()
	defer m.mazeMu.Unlock()

	// Host firewall first: a redirect into a port ufw or firewalld drops
	// would black-hole banned sources while the agent claims the maze is on.
	if err := m.openMazeHostPorts([]int{httpPort, httpsPort}); err != nil {
		m.closeMazeHostPorts()
		return err
	}
	m.mu.Lock()
	if e, ok := m.backend.(mazeExempter); ok {
		e.storeMazeExempt(m.mazeExempt)
	}
	err := r.EnableMaze(httpPort, httpsPort)
	if err != nil {
		// A half-built redirect must not outlive the host ports it needs.
		_ = r.DisableMaze()
	}
	m.mu.Unlock()
	if err != nil {
		m.closeMazeHostPorts()
		return err
	}
	return nil
}

// DisableMaze removes the redirect, including rules left by an earlier run,
// so banned sources are dropped again on every port.
func (m *Manager) DisableMaze() error {
	r, ok := m.backend.(MazeRedirector)
	if !ok {
		return nil
	}
	m.mazeMu.Lock()
	defer m.mazeMu.Unlock()
	m.mu.Lock()
	err := r.DisableMaze()
	m.mu.Unlock()
	m.closeMazeHostPorts()
	return err
}

// mazeExemptList holds normalised, non-nested CIDRs per family. Nested
// entries are dropped because an nft interval set rejects overlapping
// elements, and two CIDRs either nest or are disjoint.
type mazeExemptList struct {
	v4, v6 []string
}

// mazeExempter is implemented by backends that can keep sources out of the
// maze redirect. storeMazeExempt only records the list for the next
// EnableMaze; applyMazeExempt reloads it if the maze is on.
type mazeExempter interface {
	storeMazeExempt(mazeExemptList)
	applyMazeExempt() error
}

// SetMazeExempt sets the sources that are never redirected into the maze even
// while banned: CDN edges and proxies whose ban is withheld elsewhere, which
// fleet bans or an old cache may still carry. Entries are IPv4 or IPv6 CIDRs
// or single addresses; invalid ones are skipped. The list survives
// DisableMaze and is applied by every later EnableMaze.
func (m *Manager) SetMazeExempt(cidrs []string) error {
	list := parseMazeExempt(cidrs)
	m.mazeMu.Lock()
	defer m.mazeMu.Unlock()
	m.mazeExempt = list
	e, ok := m.backend.(mazeExempter)
	if !ok {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e.storeMazeExempt(list)
	return e.applyMazeExempt()
}

func parseMazeExempt(cidrs []string) mazeExemptList {
	var v4, v6 []*net.IPNet
	var bad []string
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var n *net.IPNet
		if strings.Contains(s, "/") {
			if _, parsed, err := net.ParseCIDR(s); err == nil {
				n = parsed
			}
		} else if ip := net.ParseIP(s); ip != nil {
			if v := ip.To4(); v != nil {
				n = &net.IPNet{IP: v, Mask: net.CIDRMask(32, 32)}
			} else {
				n = &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
			}
		}
		// A /0 would exempt everyone, and ipset hash:net cannot hold it.
		if n == nil {
			bad = append(bad, s)
			continue
		}
		if ones, _ := n.Mask.Size(); ones == 0 {
			bad = append(bad, s)
			continue
		}
		if v := n.IP.To4(); v != nil && len(n.Mask) == net.IPv4len {
			n.IP = v
			v4 = append(v4, n)
		} else {
			v6 = append(v6, n)
		}
	}
	if len(bad) > 0 {
		shown := bad
		if len(shown) > 5 {
			shown = shown[:5]
		}
		log.Printf("Maze exemption: skipped %d invalid entries (%s)", len(bad), strings.Join(shown, ", "))
	}
	return mazeExemptList{v4: collapseNets(v4), v6: collapseNets(v6)}
}

func collapseNets(nets []*net.IPNet) []string {
	sort.SliceStable(nets, func(a, b int) bool {
		oa, _ := nets[a].Mask.Size()
		ob, _ := nets[b].Mask.Size()
		return oa < ob
	})
	var kept []*net.IPNet
	var out []string
outer:
	for _, n := range nets {
		for _, k := range kept {
			if k.Contains(n.IP) {
				continue outer
			}
		}
		kept = append(kept, n)
		out = append(out, n.String())
	}
	return out
}

// Cleanup removes everything the agent put in the firewall, for uninstall:
// the maze redirect and exemption sets, the maze ports opened in ufw or
// firewalld (including commented ufw rules an earlier run left), and the
// ban rules themselves.
func (m *Manager) Cleanup() error {
	m.mazeMu.Lock()
	defer m.mazeMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	var firstErr error
	if r, ok := m.backend.(MazeRedirector); ok {
		if err := r.DisableMaze(); err != nil {
			firstErr = err
		}
	}
	m.closeMazeHostPorts()
	// ufw keeps rules in its config while disabled, and they come back on
	// the next `ufw enable`; `status numbered` lists nothing then.
	if !ufwActive() {
		ufwRemoveAddedMazeRules()
	}
	if c, ok := m.backend.(interface{ Cleanup() error }); ok {
		if err := c.Cleanup(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func ufwRemoveAddedMazeRules() {
	if _, err := fwLookPath("ufw"); err != nil {
		return
	}
	out, err := fwExec("ufw", "show", "added")
	if err != nil {
		return
	}
	for _, rule := range ufwAddedMazeRules(string(out)) {
		if _, err := fwExec("ufw", append([]string{"delete"}, rule...)...); err != nil {
			log.Printf("Maze: ufw delete %s failed: %v", strings.Join(rule, " "), fwErr(err))
			continue
		}
		log.Printf("Maze: removed ufw rule %s", strings.Join(rule, " "))
	}
}

// ufwAddedMazeRules returns the rule specs, without the leading "ufw" and the
// comment, of maze rules in a `ufw show added` listing.
func ufwAddedMazeRules(listing string) [][]string {
	var rules [][]string
	sc := bufio.NewScanner(strings.NewReader(listing))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "ufw ") {
			continue
		}
		i := strings.Index(line, " comment ")
		if i < 0 {
			continue
		}
		if strings.Trim(strings.TrimSpace(line[i+len(" comment "):]), `'"`) != ufwMazeComment {
			continue
		}
		if spec := strings.Fields(line[len("ufw "):i]); len(spec) > 0 {
			rules = append(rules, spec)
		}
	}
	return rules
}

func ufwActive() bool {
	out, err := fwExec("ufw", "status")
	return err == nil && strings.Contains(string(out), "Status: active")
}

func firewalldRunning() bool {
	out, err := fwExec("firewall-cmd", "--state")
	return err == nil && strings.TrimSpace(string(out)) == "running"
}

func containsPort(ports []int, p int) bool {
	for _, q := range ports {
		if q == p {
			return true
		}
	}
	return false
}

// openMazeHostPorts makes the host firewall admit the maze ports and closes
// ones this agent opened for an earlier port pair. Ports the operator had
// already opened are left out of m.mazeOpened so disable never removes them.
func (m *Manager) openMazeHostPorts(ports []int) error {
	prev := m.mazeOpened
	m.mazeOpened = mazeHostPorts{}
	for _, p := range prev.ufw {
		if containsPort(ports, p) {
			m.mazeOpened.ufw = append(m.mazeOpened.ufw, p)
		} else {
			ufwClosePort(p)
		}
	}
	for _, p := range prev.firewalld {
		if containsPort(ports, p) {
			m.mazeOpened.firewalld = append(m.mazeOpened.firewalld, p)
		} else {
			firewalldClosePort(p)
		}
	}

	if ufwActive() {
		ufwSweep(ports)
		for _, p := range ports {
			if containsPort(m.mazeOpened.ufw, p) {
				continue
			}
			out, err := fwExec("ufw", "allow", "proto", "tcp", "to", "any", "port", strconv.Itoa(p), "comment", ufwMazeComment)
			if err != nil {
				return fmt.Errorf("maze: ufw allow %d/tcp failed: %w", p, fwErr(err))
			}
			// Our own rule from an earlier run also reports "Skipping";
			// ufwSweep finds that one by its comment on disable.
			if strings.Contains(string(out), "Skipping") {
				log.Printf("Maze: ufw already allows TCP %d", p)
				continue
			}
			m.mazeOpened.ufw = append(m.mazeOpened.ufw, p)
			log.Printf("Maze: opened TCP %d in ufw", p)
		}
	}

	if firewalldRunning() {
		for _, p := range ports {
			if containsPort(m.mazeOpened.firewalld, p) {
				continue
			}
			spec := strconv.Itoa(p) + "/tcp"
			if out, err := fwExec("firewall-cmd", "--query-port="+spec); err == nil && strings.TrimSpace(string(out)) == "yes" {
				log.Printf("Maze: firewalld already allows TCP %d", p)
				continue
			}
			// Runtime only: a firewalld reload or reboot drops it, so a
			// crashed agent cannot leave the port open for good.
			if _, err := fwExec("firewall-cmd", "--add-port="+spec); err != nil {
				return fmt.Errorf("maze: firewalld add-port %s failed: %w", spec, fwErr(err))
			}
			m.mazeOpened.firewalld = append(m.mazeOpened.firewalld, p)
			log.Printf("Maze: opened TCP %d in firewalld (runtime)", p)
		}
	}
	return nil
}

func (m *Manager) closeMazeHostPorts() {
	for _, p := range m.mazeOpened.ufw {
		ufwClosePort(p)
	}
	for _, p := range m.mazeOpened.firewalld {
		firewalldClosePort(p)
	}
	m.mazeOpened = mazeHostPorts{}
	if ufwActive() {
		ufwSweep(nil)
	}
}

func ufwClosePort(p int) {
	if _, err := fwExec("ufw", "delete", "allow", "proto", "tcp", "to", "any", "port", strconv.Itoa(p)); err != nil {
		log.Printf("Maze: ufw delete allow %d/tcp failed: %v", p, fwErr(err))
		return
	}
	log.Printf("Maze: closed TCP %d in ufw", p)
}

func firewalldClosePort(p int) {
	if _, err := fwExec("firewall-cmd", "--remove-port="+strconv.Itoa(p)+"/tcp"); err != nil {
		log.Printf("Maze: firewalld remove-port %d/tcp failed: %v", p, fwErr(err))
		return
	}
	log.Printf("Maze: closed TCP %d in firewalld", p)
}

var ufwNumberedRule = regexp.MustCompile(`^\[\s*(\d+)\]\s+(\d+)/tcp\b`)

// ufwSweep deletes ufw rules carrying the maze comment for ports not in
// keep. ufw rules persist across reboots, so this is what removes rules an
// earlier agent run opened before it crashed or was restarted with new ports.
func ufwSweep(keep []int) {
	out, err := fwExec("ufw", "status", "numbered")
	if err != nil {
		return
	}
	nums := ufwMazeRuleNumbers(string(out), keep)
	for k := len(nums) - 1; k >= 0; k-- {
		if _, err := fwExec("ufw", "--force", "delete", strconv.Itoa(nums[k])); err != nil {
			log.Printf("Maze: ufw delete rule %d failed: %v", nums[k], fwErr(err))
			return
		}
		log.Printf("Maze: removed stale ufw rule %d", nums[k])
	}
}

func ufwMazeRuleNumbers(listing string, keep []int) []int {
	var nums []int
	sc := bufio.NewScanner(strings.NewReader(listing))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasSuffix(line, "# "+ufwMazeComment) {
			continue
		}
		mt := ufwNumberedRule.FindStringSubmatch(line)
		if mt == nil {
			continue
		}
		port, _ := strconv.Atoi(mt[2])
		if containsPort(keep, port) {
			continue
		}
		n, _ := strconv.Atoi(mt[1])
		nums = append(nums, n)
	}
	return nums
}

// --- nftables ---

// EnableMaze installs a nat prerouting chain that redirects members of the
// ban sets to the maze, and an accept for that redirected traffic ahead of the
// drop rules. The set membership drives it, so bans and unbans need no extra
// work and native set timeouts keep both in step.
func (n *NftablesBackend) EnableMaze(httpPort, httpsPort int) error {
	if err := validateMazePorts(httpPort, httpsPort); err != nil {
		return err
	}
	if err := n.Init(); err != nil {
		return err
	}

	// Numeric -100 rather than "dstnat" because older nft releases lack the
	// symbolic priority names.
	_, _ = fwExec("nft", "add", "chain", "inet", nftTableName, nftMazeChain,
		"{ type nat hook prerouting priority -100; policy accept; }")
	// The exemption sets are loaded before any redirect exists, so an exempt
	// source is never redirected while the chain is rebuilt.
	if err := n.loadMazeExempt(); err != nil {
		return err
	}
	// Flushing makes a restart or a port change replace the rules instead of
	// stacking duplicates.
	if _, err := fwExec("nft", "flush", "chain", "inet", nftTableName, nftMazeChain); err != nil {
		return fmt.Errorf("maze: nat chain unavailable (kernel without inet nat?): %w", err)
	}
	for _, r := range append(nftMazeExemptRules(), nftMazeRedirectRules(httpPort, httpsPort)...) {
		args := append([]string{"add", "rule", "inet", nftTableName, nftMazeChain}, r...)
		if _, err := fwExec("nft", args...); err != nil {
			return fmt.Errorf("maze: failed to add redirect rule: %w", err)
		}
	}

	if err := n.deleteMazeRules(); err != nil {
		return err
	}
	// The ports are open to everyone in ufw or firewalld, so only redirected
	// (banned) traffic may use them. Each insert goes to the top: the drop
	// first, then the accept above it.
	if _, err := fwExec("nft", "insert", "rule", "inet", nftTableName, nftChainName,
		"tcp", "dport", fmt.Sprintf("{ %d, %d }", httpPort, httpsPort),
		"drop", "comment", "\""+nftMazeComment+"\""); err != nil {
		return fmt.Errorf("maze: failed to close the ports to direct connections: %w", err)
	}
	if _, err := fwExec("nft", "insert", "rule", "inet", nftTableName, nftChainName,
		"ct", "status", "dnat", "tcp", "dport", fmt.Sprintf("{ %d, %d }", httpPort, httpsPort),
		"accept", "comment", "\""+nftMazeComment+"\""); err != nil {
		return fmt.Errorf("maze: failed to add accept rule: %w", err)
	}
	n.mazeActive = true
	teardownIptablesMaze()
	return nil
}

func (n *NftablesBackend) storeMazeExempt(l mazeExemptList) { n.mazeExempt = l }

func (n *NftablesBackend) applyMazeExempt() error {
	if !n.mazeActive {
		return nil
	}
	return n.loadMazeExempt()
}

// loadMazeExempt replaces both exemption sets in one `nft -f` transaction,
// which the kernel applies atomically, so ~1500 CDN ranges cost one process
// and the sets are never seen half-loaded.
func (n *NftablesBackend) loadMazeExempt() error {
	if _, err := fwExecInput(nftMazeExemptScript(n.mazeExempt), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("maze: failed to load exemption sets: %w", fwErr(err))
	}
	return nil
}

func nftMazeExemptScript(l mazeExemptList) string {
	var b strings.Builder
	for _, s := range []struct {
		name, typ string
		elems     []string
	}{{nftMazeExempt4, "ipv4_addr", l.v4}, {nftMazeExempt6, "ipv6_addr", l.v6}} {
		fmt.Fprintf(&b, "add set inet %s %s { type %s; flags interval; }\n", nftTableName, s.name, s.typ)
		fmt.Fprintf(&b, "flush set inet %s %s\n", nftTableName, s.name)
		if len(s.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", nftTableName, s.name, strings.Join(s.elems, ", "))
		}
	}
	return b.String()
}

func nftMazeExemptRules() [][]string {
	return [][]string{
		{"ip", "saddr", "@" + nftMazeExempt4, "return", "comment", "\"" + nftMazeComment + "\""},
		{"ip6", "saddr", "@" + nftMazeExempt6, "return", "comment", "\"" + nftMazeComment + "\""},
	}
}

func nftMazeRedirectRules(httpPort, httpsPort int) [][]string {
	var rules [][]string
	for _, fam := range []struct{ proto, set string }{{"ip", nftSetName}, {"ip6", nftSet6Name}} {
		for _, p := range [][2]int{{80, httpPort}, {443, httpsPort}} {
			rules = append(rules, []string{fam.proto, "saddr", "@" + fam.set, "tcp", "dport", strconv.Itoa(p[0]),
				"redirect", "to", ":" + strconv.Itoa(p[1]), "comment", "\"" + nftMazeComment + "\""})
		}
	}
	return rules
}

// DisableMaze removes the nat chain and the accept rule. Missing objects are
// not an error: this also runs on hosts that never had the maze.
func (n *NftablesBackend) DisableMaze() error {
	n.mazeActive = false
	removeNftMazeObjects()
	err := n.deleteMazeRules()
	teardownIptablesMaze()
	return err
}

// removeNftMazeObjects deletes the nat chain before the exemption sets
// because nft refuses to delete a set a rule still references.
func removeNftMazeObjects() {
	_, _ = fwExec("nft", "flush", "chain", "inet", nftTableName, nftMazeChain)
	_, _ = fwExec("nft", "delete", "chain", "inet", nftTableName, nftMazeChain)
	_, _ = fwExec("nft", "delete", "set", "inet", nftTableName, nftMazeExempt4)
	_, _ = fwExec("nft", "delete", "set", "inet", nftTableName, nftMazeExempt6)
}

// teardownIptablesMaze removes what an iptables-backend run left before the
// agent was restarted on nftables; its redirect would otherwise keep sending
// banned sources to the maze ports regardless of what nftables says.
// Best-effort: every step tolerates missing binaries and objects.
func teardownIptablesMaze() {
	old := &IptablesBackend{}
	for _, bin := range []string{"iptables", "ip6tables", "iptables-legacy", "ip6tables-legacy"} {
		if _, err := fwLookPath(bin); err != nil {
			continue
		}
		if _, err := fwExec(bin, "-t", "nat", "-n", "-L", iptMazeChain); err == nil {
			old.removeMazeChain(bin)
			log.Printf("Maze: removed leftover %s maze chain (%s)", iptMazeChain, bin)
		}
		if err := old.deleteMazeRules(bin); err != nil {
			log.Printf("Maze: leftover iptables accept rule not removed (%s): %v", bin, err)
		}
	}
	if _, err := fwLookPath("ipset"); err != nil {
		return
	}
	out, err := fwExec("ipset", "list", "-n")
	if err != nil {
		return
	}
	for _, name := range strings.Fields(string(out)) {
		if !strings.HasPrefix(name, ipsetMaze4[:len("tarpit-pro-maze")]) {
			continue
		}
		if _, err := fwExec("ipset", "destroy", name); err != nil {
			log.Printf("Maze: leftover ipset %s not removed: %v", name, fwErr(err))
			continue
		}
		log.Printf("Maze: removed leftover ipset %s", name)
	}
}

// teardownNftMaze removes what an nftables-backend run left before the agent
// was restarted on iptables. The ban table itself is left alone.
func teardownNftMaze() {
	if _, err := fwLookPath("nft"); err != nil {
		return
	}
	if _, err := fwExec("nft", "list", "chain", "inet", nftTableName, nftMazeChain); err == nil {
		log.Printf("Maze: removing leftover nftables maze chain")
	}
	removeNftMazeObjects()
	if err := (&NftablesBackend{}).deleteMazeRules(); err != nil {
		log.Printf("Maze: leftover nftables accept rule not removed: %v", err)
	}
}

func (n *NftablesBackend) deleteMazeRules() error {
	out, err := fwExec("nft", "-a", "list", "chain", "inet", nftTableName, nftChainName)
	if err != nil {
		return nil
	}
	for _, h := range nftMazeHandles(string(out)) {
		if _, err := fwExec("nft", "delete", "rule", "inet", nftTableName, nftChainName, "handle", h); err != nil {
			return fmt.Errorf("maze: failed to delete stale accept rule %s: %w", h, err)
		}
	}
	return nil
}

// nftMazeHandles returns the handles of maze rules in an `nft -a list chain`
// listing.
func nftMazeHandles(listing string) []string {
	var handles []string
	sc := bufio.NewScanner(strings.NewReader(listing))
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "\""+nftMazeComment+"\"") {
			continue
		}
		i := strings.LastIndex(line, "# handle ")
		if i < 0 {
			continue
		}
		h := strings.TrimSpace(line[i+len("# handle "):])
		if _, err := strconv.Atoi(h); err == nil {
			handles = append(handles, h)
		}
	}
	return handles
}

// --- iptables ---

func (i *IptablesBackend) mazeSetFor(bin string) string {
	if bin == i.ip6tablesCmd {
		return ipsetMaze6
	}
	return ipsetMaze4
}

func (i *IptablesBackend) mazeExemptSetFor(bin string) string {
	if bin == i.ip6tablesCmd {
		return ipsetMazeX6
	}
	return ipsetMazeX4
}

// EnableMaze matches banned sources through ipset, so the nat table holds
// two redirects per family whatever the ban count and a ban or unban costs
// one `ipset` call. Without ipset the maze is unsupported here: per-address
// nat rules are evaluated linearly and cost process spawns per ban under the
// manager lock. IPv6 failures are logged rather than fatal because some
// hosts ship without ip6tables nat.
func (i *IptablesBackend) EnableMaze(httpPort, httpsPort int) error {
	if err := validateMazePorts(httpPort, httpsPort); err != nil {
		return err
	}
	if _, err := fwLookPath("ipset"); err != nil {
		i.mazeNoIpset.Do(func() {
			log.Printf("Maze redirect needs ipset with the iptables ban backend; install ipset to enable it. Banned IPs stay dropped")
		})
		// Rules from an earlier build or run must not keep redirecting.
		_ = i.DisableMaze()
		return fmt.Errorf("iptables ban backend without ipset: %w", ErrMazeUnsupported)
	}
	i.mazeHTTP, i.mazeHTTPS = httpPort, httpsPort
	i.mazeOn = map[string]bool{}
	if err := i.populateMazeSets(); err != nil {
		return err
	}
	if err := i.enableMazeFamily(i.iptablesCmd); err != nil {
		return err
	}
	i.mazeOn[i.iptablesCmd] = true
	teardownNftMaze()
	if err := i.enableMazeFamily(i.ip6tablesCmd); err != nil {
		log.Printf("Maze redirect for IPv6 unavailable: %v", err)
		return nil
	}
	i.mazeOn[i.ip6tablesCmd] = true
	return nil
}

func (i *IptablesBackend) storeMazeExempt(l mazeExemptList) { i.mazeExempt = l }

func (i *IptablesBackend) applyMazeExempt() error {
	if !i.mazeOn[i.iptablesCmd] {
		return nil
	}
	if _, err := fwExecInput(ipsetMazeExemptScript(i.mazeExempt), "ipset", "-exist", "restore"); err != nil {
		return fmt.Errorf("maze: failed to load exemption sets: %w", fwErr(err))
	}
	return nil
}

// ipsetMazeExemptScript fills a scratch set and swaps it with the live one,
// so the RETURN rule never sees a half-loaded list.
func ipsetMazeExemptScript(l mazeExemptList) string {
	var b strings.Builder
	for _, s := range []struct {
		live, tmp, family string
		elems             []string
	}{{ipsetMazeX4, ipsetMazeX4Tmp, "inet", l.v4}, {ipsetMazeX6, ipsetMazeX6Tmp, "inet6", l.v6}} {
		fmt.Fprintf(&b, "create %s hash:net family %s\n", s.live, s.family)
		fmt.Fprintf(&b, "create %s hash:net family %s\n", s.tmp, s.family)
		fmt.Fprintf(&b, "flush %s\n", s.tmp)
		for _, e := range s.elems {
			fmt.Fprintf(&b, "add %s %s\n", s.tmp, e)
		}
		fmt.Fprintf(&b, "swap %s %s\n", s.tmp, s.live)
		fmt.Fprintf(&b, "destroy %s\n", s.tmp)
	}
	return b.String()
}

// populateMazeSets creates both sets and loads every banned address in one
// `ipset restore`, so enabling on a host with thousands of bans is a single
// process rather than one per address.
func (i *IptablesBackend) populateMazeSets() error {
	var b strings.Builder
	fmt.Fprintf(&b, "create %s hash:ip family inet maxelem %d\n", ipsetMaze4, ipsetMazeMaxElem)
	fmt.Fprintf(&b, "create %s hash:ip family inet6 maxelem %d\n", ipsetMaze6, ipsetMazeMaxElem)
	fmt.Fprintf(&b, "flush %s\nflush %s\n", ipsetMaze4, ipsetMaze6)
	for _, bin := range []string{i.iptablesCmd, i.ip6tablesCmd} {
		out, err := fwExec(bin, "-S", chainName)
		if err != nil {
			continue
		}
		for _, ip := range parseIptablesRules(string(out)) {
			if ip == nil {
				continue
			}
			set := ipsetMaze6
			if ip.To4() != nil {
				set = ipsetMaze4
			}
			fmt.Fprintf(&b, "add %s %s\n", set, ip)
		}
	}
	b.WriteString(ipsetMazeExemptScript(i.mazeExempt))
	if _, err := fwExecInput(b.String(), "ipset", "-exist", "restore"); err != nil {
		return fmt.Errorf("maze: ipset restore failed: %w", fwErr(err))
	}
	return nil
}

func (i *IptablesBackend) enableMazeFamily(bin string) error {
	if err := i.Init(bin); err != nil {
		return err
	}
	if err := i.ensureInputJumpFirst(bin); err != nil {
		return err
	}
	if _, err := fwExec(bin, "-t", "nat", "-n", "-L", iptMazeChain); err != nil {
		if _, err := fwExec(bin, "-t", "nat", "-N", iptMazeChain); err != nil {
			return fmt.Errorf("maze: failed to create nat chain (%s): %w", bin, err)
		}
	}
	if _, err := fwExec(bin, "-t", "nat", "-C", "PREROUTING", "-j", iptMazeChain); err != nil {
		if _, err := fwExec(bin, "-t", "nat", "-I", "PREROUTING", "1", "-j", iptMazeChain); err != nil {
			return fmt.Errorf("maze: failed to hook PREROUTING (%s): %w", bin, err)
		}
	}
	// Flushing replaces the per-address redirects of the first maze build
	// and any earlier port pair with the two set-matching rules.
	if _, err := fwExec(bin, "-t", "nat", "-F", iptMazeChain); err != nil {
		return fmt.Errorf("maze: failed to flush nat chain (%s): %w", bin, err)
	}
	// The exemption RETURN must precede the redirects: first match wins.
	if _, err := fwExec(bin, "-t", "nat", "-A", iptMazeChain,
		"-m", "set", "--match-set", i.mazeExemptSetFor(bin), "src", "-j", "RETURN"); err != nil {
		return fmt.Errorf("maze: failed to add exemption rule (%s): %w", bin, fwErr(err))
	}
	set := i.mazeSetFor(bin)
	for _, p := range [][2]int{{80, i.mazeHTTP}, {443, i.mazeHTTPS}} {
		if _, err := fwExec(bin, "-t", "nat", "-A", iptMazeChain, "-p", "tcp", "--dport", strconv.Itoa(p[0]),
			"-m", "set", "--match-set", set, "src",
			"-j", "REDIRECT", "--to-ports", strconv.Itoa(p[1])); err != nil {
			return fmt.Errorf("maze: failed to add redirect rule (%s): %w", bin, fwErr(err))
		}
	}

	if err := i.deleteMazeRules(bin); err != nil {
		return err
	}
	// The ports are open to everyone in ufw or firewalld, so only redirected
	// (banned) traffic may use them: the drop goes in first, the accept above it.
	if _, err := fwExec(bin, "-I", chainName, "1", "-p", "tcp",
		"-m", "multiport", "--dports", fmt.Sprintf("%d,%d", i.mazeHTTP, i.mazeHTTPS),
		"-m", "comment", "--comment", iptMazeComment, "-j", "DROP"); err != nil {
		return fmt.Errorf("maze: failed to close the ports to direct connections (%s): %w", bin, err)
	}
	if _, err := fwExec(bin, "-I", chainName, "1", "-p", "tcp",
		"-m", "conntrack", "--ctstate", "DNAT",
		"-m", "multiport", "--dports", fmt.Sprintf("%d,%d", i.mazeHTTP, i.mazeHTTPS),
		"-m", "comment", "--comment", iptMazeComment, "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("maze: failed to add accept rule (%s): %w", bin, err)
	}
	return nil
}

// ensureInputJumpFirst puts the INPUT jump into TARPIT-PRO back at rule 1.
// The maze ACCEPT sits at the top of TARPIT-PRO, and ACCEPT ends filter INPUT
// traversal, so it wins over a DROP or REJECT policy (applied only once
// INPUT runs out of rules) and over any drop rule later in INPUT. It loses
// only to a drop ahead of our jump, which a tool that inserts at INPUT 1
// after our Init (fail2ban, firewalld, csf, a ufw reload) can create, so the
// jump is moved back to the top. Host firewalls in another table or the
// other iptables flavour (ufw on iptables-nft while this backend uses
// iptables-legacy) are evaluated independently; Manager opens the maze
// ports there.
func (i *IptablesBackend) ensureInputJumpFirst(bin string) error {
	out, err := fwExec(bin, "-S", "INPUT")
	if err != nil {
		return nil
	}
	pos := 0
	n := 0
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "-A" {
			continue
		}
		n++
		if len(fields) == 4 && fields[2] == "-j" && fields[3] == chainName {
			pos = n
			break
		}
	}
	if pos == 1 {
		return nil
	}
	// Insert before delete so banned addresses are never let through.
	if _, err := fwExec(bin, "-I", "INPUT", "1", "-j", chainName); err != nil {
		return fmt.Errorf("maze: failed to move %s to the top of INPUT (%s): %w", chainName, bin, err)
	}
	if pos > 0 {
		if _, err := fwExec(bin, "-D", "INPUT", strconv.Itoa(pos+1)); err != nil {
			log.Printf("maze: failed to remove the old INPUT jump %d (%s): %v", pos+1, bin, err)
		}
		log.Printf("Maze: moved the %s jump to the top of INPUT (%s); it was rule %d", chainName, bin, pos)
	}
	return nil
}

// mazeOnBan is called by Ban once the DROP rule is in place.
func (i *IptablesBackend) mazeOnBan(bin string, ip net.IP) {
	if !i.mazeOn[bin] {
		return
	}
	if _, err := fwExec("ipset", "-exist", "add", i.mazeSetFor(bin), ip.String()); err != nil {
		log.Printf("maze: failed to add %s to %s: %v", ip, i.mazeSetFor(bin), fwErr(err))
	}
}

// mazeOnUnban drops ip from the maze set. While the maze is off there is
// nothing to remove: EnableMaze rebuilds the set from the ban chain.
func (i *IptablesBackend) mazeOnUnban(bin string, ip net.IP) {
	if !i.mazeOn[bin] {
		return
	}
	if _, err := fwExec("ipset", "-exist", "del", i.mazeSetFor(bin), ip.String()); err != nil {
		log.Printf("maze: failed to remove %s from %s: %v", ip, i.mazeSetFor(bin), fwErr(err))
	}
}

func (i *IptablesBackend) deleteMazeRules(bin string) error {
	out, err := fwExec(bin, "-S", chainName)
	if err != nil {
		return nil
	}
	nums := matchingRuleNumbers(string(out), isMazeRule)
	if len(nums) > mazeMaxDeletions {
		nums = nums[:mazeMaxDeletions]
	}
	for k := len(nums) - 1; k >= 0; k-- {
		if _, err := fwExec(bin, "-D", chainName, strconv.Itoa(nums[k])); err != nil {
			return fmt.Errorf("maze: failed to delete accept rule (%s): %w", bin, err)
		}
	}
	return nil
}

func isMazeRule(fields []string) bool {
	dnat, accept := false, false
	for j := 0; j < len(fields)-1; j++ {
		switch fields[j] {
		case "--comment":
			if strings.Trim(fields[j+1], `"`) == iptMazeComment {
				return true
			}
		case "--ctstate":
			dnat = fields[j+1] == "DNAT"
		case "-j":
			accept = fields[j+1] == "ACCEPT"
		}
	}
	return dnat && accept
}

// DisableMaze unhooks and deletes the nat chain, removes the accept rule for
// both families and destroys the sets. Missing objects are ignored, so it
// also clears what an earlier run or build left.
func (i *IptablesBackend) DisableMaze() error {
	i.mazeHTTP, i.mazeHTTPS, i.mazeOn = 0, 0, nil
	var firstErr error
	for _, bin := range []string{i.iptablesCmd, i.ip6tablesCmd} {
		i.removeMazeChain(bin)
		if err := i.deleteMazeRules(bin); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	i.destroyMazeSets()
	teardownNftMaze()
	return firstErr
}

func (i *IptablesBackend) removeMazeChain(bin string) {
	for k := 0; k < mazeMaxDeletions; k++ {
		if _, err := fwExec(bin, "-t", "nat", "-D", "PREROUTING", "-j", iptMazeChain); err != nil {
			break
		}
	}
	_, _ = fwExec(bin, "-t", "nat", "-F", iptMazeChain)
	_, _ = fwExec(bin, "-t", "nat", "-X", iptMazeChain)
}

// destroyMazeSets must run after removeMazeChain: the kernel refuses to
// destroy a set a rule still references.
func (i *IptablesBackend) destroyMazeSets() {
	if _, err := fwLookPath("ipset"); err != nil {
		return
	}
	for _, s := range []string{ipsetMaze4, ipsetMaze6, ipsetMazeX4, ipsetMazeX6, ipsetMazeX4Tmp, ipsetMazeX6Tmp} {
		_, _ = fwExec("ipset", "destroy", s)
	}
}

// matchingRuleNumbers returns the 1-based rule numbers of the `-A` lines in
// an `iptables -S <chain>` listing that match.
func matchingRuleNumbers(listing string, match func(fields []string) bool) []int {
	var nums []int
	n := 0
	sc := bufio.NewScanner(strings.NewReader(listing))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "-A" {
			continue
		}
		n++
		if match(fields) {
			nums = append(nums, n)
		}
	}
	return nums
}
