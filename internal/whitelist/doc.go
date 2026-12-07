// Package whitelist decides which source addresses the agent trusts: their
// connections are not recorded as attacks and they are never banned.
//
// # Sources of trust
//
// Three lists feed the decision, each held in its own Checker.
//
// The local whitelist belongs to one server. An operator edits it with
// "tarpit-pro whitelist add|remove", which writes whitelist.json in the
// configuration directory through Cache. The running agent notices the
// change (at once on Unix, where the CLI sends SIGHUP, and within a few
// seconds on Windows, where it polls) and reloads it. Because the file lives
// on the server, it works without an account and keeps working while the
// platform is unreachable.
//
// The platform whitelist belongs to the account and is edited in the
// dashboard. The agent fetches it when it connects and receives updates over
// its live connection; each update replaces the list in full.
//
// Receiver entries are added automatically by ReceiverWhitelist: the agent
// resolves the host names of the TarPit.pro API and receivers it talks to
// and whitelists the resulting addresses, so its own control traffic is
// never mistaken for an attack. The names are re-resolved periodically
// because the addresses behind a DNS name can change. Package ban protects
// the same servers independently through its own list, so a lapse here does
// not lead to a ban.
//
// Loopback is in every Checker from the start (DefaultWhitelistEntries).
//
// # Matching
//
// Each entry is an address or a CIDR network, held both as the original
// text (for display and removal) and as a parsed *net.IPNet (for matching).
// A bare address becomes a /32 or /128 network, so a single code path
// handles both. IsWhitelisted parses the candidate and tests it against each
// network with net.IPNet.Contains, which compares only the masked prefix and
// so handles any prefix length. IPv4 addresses written in their IPv4-mapped
// IPv6 form match IPv4 entries, because net.ParseIP and Contains both
// normalise that form. Matching is a linear scan; whitelists are short, and a
// scan of a few dozen networks costs far less than the connection it
// guards.
//
// Normalize gives the CLI one canonical spelling per entry, so "10.1.2.3/8"
// and "10.0.0.0/8" are recognised as the same network, and refuses /0, which
// would whitelist the whole Internet and silently disable banning.
//
// # Why the whitelist check precedes every ban
//
// A ban is cheap to make and expensive to be wrong about. The addresses an
// operator whitelists are typically their office, monitoring systems, a
// vulnerability scanner they run on purpose or a partner's network: sources
// that may well touch a honeypot port and look hostile. Banning one can cut
// the operator off from their own server, and with fleet propagation it
// would happen on every server in the fleet at once.
//
// The check is therefore made by the agent's ban manager itself on every
// path that can create a firewall rule (local detection, fleet bans from
// other servers, bans restored from disk), not by the individual callers.
// The receiving server's whitelist wins even over a ban decided elsewhere.
// When an address is added to the local whitelist after it was banned, the
// agent lifts the existing ban at once, so "tarpit-pro whitelist add" is also
// a way to recover from a wrong ban. Bans on addresses in the platform
// whitelist are lifted when the agent next restores its bans at startup.
//
// # Concurrency
//
// A Checker is read on every connection and replaced rarely, so it uses a
// read/write mutex. The on-disk Cache is read and written by two processes,
// the CLI and the agent. The CLI saves the whole file; the agent only reads
// it and keeps its previous list if a read fails (for example on a
// half-written file), retrying at the next poll.
package whitelist
