// Package firewall applies the firewall rules an operator defines in the
// TarPit.pro dashboard to the local host.
//
// # Scope
//
// This package is separate from package ban on purpose. Bans are many,
// short-lived, single-address drops decided by the agent itself. Firewall
// rules are few, long-lived, operator-authored policies: allow or block
// traffic matching a protocol, a source and destination address or network
// and a local and remote port. They are written by a person, may be wide, and
// a wrong one can lock that person out of the server. The two therefore live
// in separate chains (TARPIT-PRO for bans, TARPIT-PRO-FW for rules) and are
// managed by separate code with separate safety checks.
//
// # Rule scope: fleet-wide and per server
//
// A rule in the dashboard applies either to every server in a fleet or to a
// single server. The agent does not need to know which: it asks the platform
// for its full desired set with GET /v1/agent/firewall/rules, passing the
// server ID it was given at registration, and the platform returns the
// fleet-wide rules plus the rules for that server. Each entry carries an
// enabled flag, so a rule switched off in the dashboard arrives as an
// instruction to remove it rather than simply disappearing.
//
// Rules reach the agent by two routes. A change in the dashboard is pushed
// at once over the agent's live connection and applied with Manager.Apply.
// Independently, the agent fetches the full set at startup and every few
// minutes and hands it to Manager.Reconcile, which repairs anything a missed
// push, a reboot or a manual edit left out of step.
//
// # Reconciliation
//
// Reconcile makes the host enforce exactly the desired set. Enabled rules
// are applied, disabled ones removed and, when removeStale is true, every
// rule the agent previously created that the platform no longer lists is
// removed too. "Previously created" is read from the firewall itself (rule
// comments, rule names or the pf anchor), not only from memory, so rules
// left by an earlier agent process are found after a restart.
//
// removeStale is false when the agent does not yet know its server ID. In
// that case the platform can only return the fleet-wide rules, and treating
// every other rule as stale would strip the server's own rules.
//
// A push and a reconcile can race: the agent may fetch the desired set, then
// receive a push that changes one rule, then reconcile with the now outdated
// set. Every push increments a sequence number and records it against the
// rule ID. The caller reads the sequence number before fetching and passes
// it to Reconcile, which leaves alone any rule pushed after that point. The
// newer push wins.
//
// Every outcome (applied, removed or failed, with a reason) is returned as a
// Result for reporting back to the dashboard. The Manager remembers the last
// outcome reported per rule, so periodic reconciles report only what
// changed.
//
// # Validation and the self-lockout guard
//
// Before any rule reaches a backend it passes two checks.
//
// ValidateRule is syntactic. It accepts only known actions and protocols,
// canonical addresses or networks, ports in range and a rule ID drawn from
// a small alphabet, and strips control characters from the comment. This
// matters most on macOS, where rules are loaded as pf rule text and a
// newline in any field would inject arbitrary rules, but it is applied on
// every platform.
//
// The Guard is semantic. It refuses a rule that would:
//
//   - match all traffic (no source, destination or port) or name a /0
//     network;
//   - block a source wider than /8 for IPv4 or /32 for IPv6, which is almost
//     always a typing mistake and, applied fleet-wide, would take every server
//     offline at once;
//   - block the agent's live control connections, or the replies from
//     TarPit.pro's API and receiver servers on HTTPS;
//   - block the operator's management port (SSH, or RDP on Windows) from a
//     source wider than /16 (IPv4) or /48 (IPv6).
//
// Signing the push does not make these checks unnecessary: a correctly
// signed rule that cuts the agent off is still fatal, because the rule that
// would undo it can no longer be delivered. A rule that becomes refused,
// for example after an edit, is also removed if it is currently enforced.
// Refusals are reported as a RefusedError so the dashboard can show the
// reason.
//
// # Backends and rule ordering
//
// Linux uses iptables and ip6tables. The agent owns the chain TARPIT-PRO-FW
// in both families and jumps to it from position 2 of INPUT, behind the
// iptables ban chain's jump at position 1, so bans are evaluated first. With
// the nftables ban backend the bans sit in their own table, where a drop is
// final whatever other tables accept, so in neither case can an allow rule
// here admit a banned source. The first rule in the chain returns early for packets of
// established connections, so no rule can sever the agent's own stream or an
// open SSH session. Rules are appended in the order they are first applied,
// and within the chain the first match wins; an allow rule jumps to ACCEPT
// and ends INPUT processing for the packet. Each iptables rule carries a
// "tarpit-fw:<id>" comment, which is how the agent finds, replaces and
// removes it later.
//
// macOS uses pf. All rules live in the anchor "com.tarpit-pro", which is
// rebuilt in full on every change and loaded in one pfctl call, so pf sees
// the whole set or nothing. Every rule is "quick", so the first match wins,
// and rules are emitted in rule ID order. pf evaluates an anchor only when
// the main ruleset refers to it.
//
// Windows uses netsh advfirewall. Each rule becomes one inbound rule per
// protocol named "TarPit-Pro-<id>". Windows Firewall does not use ordering:
// a matching block rule takes precedence over a matching allow rule.
//
// Order therefore means different things on different platforms, and the
// dashboard should not rely on an allow rule overriding an overlapping block
// rule.
//
// # Protocols and ports
//
// A rule with protocol "all" and a port is expanded into a TCP rule and a
// UDP rule. A port has no meaning without a protocol, and no firewall handles
// the omission as intended: pf rejects the whole ruleset, and netsh silently
// ignores the port, which would turn "block port X" into "block all inbound
// traffic".
//
// # Ownership
//
// Every backend touches only rules it tagged itself: the TARPIT-PRO-FW chain
// and its comments, the com.tarpit-pro anchor or netsh rules with the
// TarPit-Pro- prefix. Rules an administrator created by other means are never
// listed, changed or removed.
package firewall
