// Package ban turns a decision to ban an address into a firewall entry on
// the local host, keeps a record of every ban it made and guarantees that
// certain addresses are never banned at all.
//
// # Overview
//
// The honeypot listeners decide that a source is hostile; this package makes
// that decision take effect. It is organised in three layers.
//
//   - The Manager is the only entry point the rest of the agent uses. It
//     validates and normalises the address, consults the protection rules,
//     calls the firewall backend and records the ban in the cache.
//   - A Backend is a thin adapter around one operating system firewall. It
//     knows how to add, remove, test and list single-address drop rules and
//     nothing else. Backends never decide whether a ban is allowed.
//   - The Cache is an in-memory table of bans with their reason and expiry
//     time, persisted to bans.json in the agent's data directory.
//
// Keeping policy in the Manager and mechanism in the Backends means the
// protection rules are written once and apply identically on every
// platform.
//
// # Firewall backends
//
// The backend is chosen when the Manager is created, from runtime.GOOS and
// the ban.backend setting in config.yaml.
//
// Linux, nftables (the default when the nft binary is present). The agent
// owns the table "inet tarpit-pro". It holds two sets, "banned" for IPv4 and
// "banned6" for IPv6, both declared with the timeout flag, and one base chain
// "input" hooked at filter priority -150. In nftables a drop verdict in any
// base chain is final, so no accept rule in another table (firewalld, ufw or
// an iptables-nft ruleset) can let a banned source back in; the priority,
// lower than the conventional filter priority 0, only makes the drop happen
// before those chains spend any work on the packet. A ban is a set element
// with its own timeout, so the kernel removes it on expiry without help from
// the agent.
//
// Linux, iptables. The agent owns the chain TARPIT-PRO in the filter table
// of both iptables and ip6tables and jumps to it from the first position of
// INPUT. Each ban is one "-s <addr> -j DROP" rule with a "tarpit-pro:" comment.
// iptables rules carry no timeout, so the Manager removes them itself when the
// cached ban expires. When the system iptables is the nf_tables variant and
// iptables-legacy is installed, the legacy binary is used for bans.
//
// Linux, fail2ban. The agent writes ban lines to a log file watched by a
// "tarpit-pro" jail and also asks fail2ban-client to ban directly. fail2ban
// applies its own bantime and lifts the ban itself.
//
// macOS, pf. Bans are addresses in the persistent table <tarpit_banned>
// inside the anchor "tarpit-pro", which contains a single "block drop in
// quick" rule referencing the table. pf tables carry no timeout either, so
// expiry is handled by the Manager.
//
// Windows, Windows Defender Firewall. Each ban is a pair of netsh advfirewall
// rules named "TarPitPro-Block-<addr>" (inbound) and
// "TarPitPro-Block-<addr>-out" (outbound). netsh is slow, roughly seconds
// per call, which is why rule removal and cache restore are run off the
// startup path.
//
// Any other platform gets the NoopBackend, which only logs.
//
// # Address validation
//
// NormalizeBanIP is applied to every address before it reaches a backend. It
// accepts exactly one unicast IPv4 or IPv6 address and rejects CIDR ranges,
// the unspecified address, multicast, broadcast and keywords. This matters
// because some firewall front ends interpret their address argument
// generously: netsh accepts "any", "localsubnet" and ranges, and pf accepts
// table names and networks. A malformed or hostile string must not become a
// rule that blocks a whole network. The canonical form also makes cache keys
// unique, so "::ffff:192.0.2.1" and "192.0.2.1" are the same ban.
//
// # Durations and expiry
//
// A ban without an explicit duration uses ban.duration from the configuration
// (24 hours by default). Two longer durations are named here because several
// callers share them: DurationThreatFeed (7 days) for addresses taken from
// the platform's threat feed and DurationPermanent (365 days) for bans the
// platform marks permanent. A "permanent" ban is therefore a one year ban,
// which keeps every entry finite and lets the table drain if an address is
// later reassigned to an innocent party.
//
// Expiry is driven by the cache. Once a minute the cache drops entries whose
// time has passed and hands their addresses to the Manager, which removes
// the corresponding firewall rule. Backends that expire entries natively
// (nftables, fail2ban) mark themselves with the unexported nativeExpiry
// interface and are skipped, because their entry is already gone.
//
// # The persisted cache and why it is flushed
//
// Firewall state does not survive a reboot on most systems (iptables, pf and
// nftables sets are kernel memory), and the agent may be restarted at any
// time for an upgrade. The cache in bans.json is what lets the agent put its
// bans back: on startup RestoreBans re-applies every unexpired entry with the
// time it has left, not a fresh full duration.
//
// The cache is written by atomic replace (write bans.json.tmp, then rename),
// so a crash or power loss leaves either the old file or the new one, never a
// truncated JSON document that would silently lose every ban. Writes happen
// at most once a minute when the cache is dirty, which keeps disk traffic low
// under an attack burst that adds hundreds of bans a second.
//
// That minute of delay is a problem at two moments. On shutdown, the bans
// made in the last minute would be lost, and the attackers they cover would
// be free to return after the restart. After an operator lifts a ban, the
// stale file would still contain it, and the next start would restore it.
// The agent therefore calls Flush at shutdown and after applying unban
// requests, forcing the write instead of waiting for the next tick.
//
// Entries whose expiry passed while the agent was down are reported by
// TakeExpiredOnLoad. Their rules may still sit in an iptables, pf or Windows
// firewall that survived the downtime, so the Manager removes them in the
// background and makes sure loadExistingBans does not adopt them again as
// fresh bans.
//
// # Protected addresses
//
// Some addresses must never be banned, whatever the honeypot observes:
//
//   - Loopback (127.0.0.0/8 and ::1). Local health checks and services
//     reached through a local reverse proxy originate there, and blocking
//     them breaks the host rather than an attacker.
//   - TarPit.pro's API and receiver servers. The agent receives its
//     configuration, fleet bans and signed commands from them. A ban on one of
//     them, whether caused by a spoofed probe, a misconfiguration or a bug,
//     would cut the agent off from the platform, and the unban could then
//     never be delivered. The list is fetched from the public endpoint
//     /v1/agent/infrastructure and cached in protected_ips.json; a small list
//     compiled into the binary covers the first start before that fetch has
//     ever succeeded.
//   - The operator's whitelist, installed with SetAllowlist. It combines the
//     server's local whitelist and the account's dashboard whitelist (see
//     package whitelist).
//
// The check runs inside the Manager on every path that can create a rule:
// local bans, fleet bans, flood bans and bans restored from the cache. The
// whitelist part applies once SetAllowlist has been called, which the agent
// does before restoring any ban. A protected address that already has a rule, for example
// one whitelisted after it was banned, has that rule removed rather than
// merely skipped. The Windows backend repeats the infrastructure check
// itself as a second line of defence, because a wrong netsh rule there is
// the slowest to diagnose and undo.
//
// # Bans from other servers in the fleet
//
// When one server bans an attacker it reports the ban to the platform, and
// the platform relays it to every other server in the same fleet. A relayed
// ban reaches this package by one of two routes, both outside it: a
// "fleet_ban" message on the agent's live connection to its receiver, or
// the periodic fetch of /v1/agent/fleet-bans, which catches up on anything
// missed while that connection was down. Either way the agent calls
// BanWithDuration with the remaining lifetime the platform reports, so a
// fleet ban expires at the same moment on every server. Fleet bans go
// through exactly the same protection checks as local ones; the receiving
// server's whitelist always wins over the sender's decision.
//
// # Observe and honey collector servers
//
// SetBansDisabled turns every ban path into a no-op. Observe servers use it
// because their firewall is under someone else's change control; honey
// collector servers use it because their purpose is to let attackers keep
// coming back. Both still report their ban decisions so the rest of the
// fleet is protected. The single exception is BanFlood: a collector still
// bans a source that floods it, and those bans are tagged with FloodReason
// so ClearAllButFloods and RestoreBans can keep them while dropping the rest.
//
// # Web tripwire bans
//
// A web tripwire family at the local level bans for 24 hours under a reason
// starting with LocalWebReasonPrefix. Such a ban is a day's probation, so a
// longer ban arriving for the same address (a fleet ban, a detection at the
// everywhere level) replaces it instead of being lost to it; every other
// existing ban keeps its expiry. Bans from an operator's deny rule carry the
// reason deny:<id>, and UnbanIfReason lifts a ban only when it still has
// exactly that reason and is not permanent, so removing a rule never lifts a
// ban something else made.
//
// # The web maze redirect
//
// EnableMaze makes banned addresses that connect to TCP 80 or 443 reach the
// agent's maze listeners (package webguard/maze) instead of being dropped;
// every other port stays dropped. It is supported on Linux by the nftables
// and iptables backends only, and other backends return ErrMazeUnsupported.
//
// nftables adds a nat prerouting chain "maze" to the agent's table that
// redirects members of the ban sets, plus an accept for that redirected
// traffic at the top of the input chain, ahead of the drop. Set membership
// drives it, so bans, unbans and native expiry need no extra work.
//
// iptables needs ipset: two hash:ip sets (tarpit-pro-maze4 and
// tarpit-pro-maze6) mirror the banned addresses, a chain TARPIT-PRO-MAZE in
// the nat table redirects their members, and an accept for the redirected
// ports sits at the top of TARPIT-PRO. Ban and Unban update the sets. Without
// ipset the maze is unsupported, because one nat rule per address would be
// evaluated linearly and cost a process per ban.
//
// Sources in SetMazeExempt (CDN edges and proxies) are never redirected; the
// exemption sets are replaced atomically, so an exempt address is never
// redirected while the list reloads. When ufw or firewalld is active, the
// maze ports are opened there too and closed again by DisableMaze, which
// removes only the openings the agent made. DisableMaze also removes what an
// earlier run left, including one made by the other backend.
// `tarpit-pro uninstall` calls DisableMaze, because with no agent left a
// redirect would send banned addresses to a port nothing answers on.
//
// # Concurrency
//
// Manager.mu serialises ban, unban and expiry so that a ban and an unban for
// the same address cannot interleave between the backend call and the cache
// update. The Cache has its own lock for its map and a second mutex, saveMu,
// that serialises writers of the shared temporary file. The CLI creates its
// own Manager in a separate process with no data directory: it changes the
// firewall directly but never writes bans.json, which belongs to the agent.
// The agent learns about CLI unbans through a queue file handled outside
// this package. Maze enable and disable are serialised by mazeMu instead of
// mu, so the slow ufw and firewalld calls never hold up bans.
package ban
