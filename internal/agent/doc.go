// Package agent ties the honeypot, the ban manager, local storage and the
// optional platform connection into one long-running process. The CLI
// (`tarpit-pro start`, or the system service) builds an Agent with New, runs
// Start until its context is cancelled and then calls Stop.
//
// # Construction
//
// New prepares everything that must exist before the first connection is
// accepted, in an order that matters for safety:
//
//  1. The host's internal and IPv6 addresses are detected for heartbeats, and
//     the platform clients (package cloud) and the command nonce cache are
//     created. Nothing is sent to the platform yet.
//  2. Local storage opens its SQLite database. A deactivated agent gets no
//     platform clients at all, so storage can only keep and prune.
//  3. The list of TarPit.pro infrastructure addresses is loaded from its cache
//     file (refreshed in the background) or, on first run, fetched from the
//     API before continuing. It is installed in the ban manager before any ban
//     can happen, so the agent can never firewall off the platform it reports
//     to. Loopback addresses are always protected even if the fetch fails.
//  4. The ban manager is created and given the two whitelists: the operator's
//     local list (`tarpit-pro whitelist add`, plus built-in defaults) and the
//     dashboard's list. Whitelisted addresses are never banned.
//  5. Unbans that the CLI queued while the agent was stopped are applied, and
//     only then are cached bans restored to the firewall, because firewall
//     rules do not survive a reboot. On Windows the restore runs in the
//     background since each rule takes seconds to add.
//  6. Any restored ban on an address that has since been whitelisted is
//     lifted.
//
// # Start
//
// Start first whitelists the addresses of the configured API and receivers,
// then, unless the agent is deactivated, registers with the platform. A 401 at
// this point (or on the first stream connection) stops the agent with a
// message to re-run `tarpit-pro init`; any other failure is logged and the
// agent carries on, because everything below works without the platform.
// A goroutine keeps retrying registration (30 seconds, doubling up to about 30
// minutes) until the platform has reported the server ID, since signed
// commands cannot be checked without it.
//
// The agent then opens the stream and starts its read loop, which also owns
// reconnection; pulls the dashboard whitelist, custom banners (Pro), the full
// fleet ban list, the threat feed and the firewall rule set; fetches the
// receiver list; and starts the background work:
//
//   - the storage sync loop (resend unacknowledged attacks every 30 seconds,
//     prune hourly);
//   - the payload uploader;
//   - the heartbeat loop (every 30 seconds without attack activity);
//   - fleet ban sync and firewall reconciliation every 5 minutes;
//   - threat feed sync every 6 hours;
//   - re-resolving receiver host names for the whitelist every hour;
//   - polling the local whitelist and unban queue every 10 seconds;
//   - the primary receiver recovery probe every 5 minutes;
//   - the web tripwire and its maze, when enabled (see below).
//
// Finally it opens the decoy ports and blocks until the context ends.
//
// # The attack pipeline
//
// Each finished honeypot session becomes one honeypot.Attack and is passed to
// handleAttack on the listener's goroutine:
//
//  1. Whitelisted sources are dropped entirely, including any payload files
//     the session spilled to disk. They are not stored or reported.
//     Credentials and payloads are then checked against the bait the web
//     maze handed out; a match records the address the bait was made for
//     in BaitFrom.
//  2. The attack is written to local storage and, if the stream is up, sent
//     at once. It stays marked unsynced until the platform acknowledges it.
//  3. Spilled payload files are queued for upload. The queue is a bounded
//     channel and the send never blocks; a full queue is caught by the
//     uploader's periodic sweep of the spill directory.
//  4. The source is banned unless the honeypot marked it unverifiable (a UDP
//     source that never answered a challenge could be spoofed, and banning a
//     spoofed address would let an attacker block anyone). In normal mode the
//     ban manager adds a firewall rule and the ban is reported over the stream
//     so the platform can propagate it to the rest of the fleet.
//
// Web tripwire detections take two other routes at step 4. One matched by an
// operator's deny rule is banned under the reason deny:<id>, after a check
// that the rule still exists and is not paused, which happens before the
// attack is stored so the record says whether it really banned. One from a
// family at the local level is banned on this server for 24 hours and not
// reported. Everything else bans as above.
//
// Two operating modes change step 4. An observe server never touches its own
// firewall but still reports, so the attacker is banned on the customer's
// other servers. A honey collector deliberately keeps attackers coming back
// to capture their full tooling: it clears existing bans at start, bans only
// sources that flood it (see flood.go), and reports each source to the fleet
// at most once per ban period (see banreports.go). Both modes also ignore
// fleet bans, fleet sync bans and the threat feed.
//
// # Local whitelist and unban queue
//
// The CLI changes a running agent through two files in the configuration
// directory rather than through a socket. `tarpit-pro whitelist` rewrites
// whitelist.json; `tarpit-pro bans unban` removes the firewall rule itself
// and appends the address to unban-requests, because only the agent can
// remove the ban from the cache it saves, which would otherwise restore the
// rule at the next start. On Unix the CLI then sends SIGHUP, and the start
// command reacts by calling ReloadWhitelist and ApplyUnbanRequests; on Windows,
// which has no SIGHUP, the 10 second poll does the same. ReloadWeb runs on
// the same signal and poll for `tarpit-pro web` changes. The whitelist is
// reloaded only when the file's modification time or size changed, and a
// reload lifts any ban on a newly whitelisted address. The unban queue is
// claimed by renaming it, so lines the CLI appends meanwhile go to a fresh
// file and wait for the next pass.
//
// # Platform commands
//
// Commands from the dashboard arrive through the stream (package cloud), which
// verifies the signature of every state-changing command before calling one
// of the on* methods here. Through them the platform can change the whitelist,
// apply fleet bans and unbans, clear all bans, add and remove firewall rules,
// change the decoy port set (which is also written to the configuration file),
// change custom banners, the tarpit delay and the payload capture cap, run
// synthetic test attacks (sent to the platform only, never stored or banned),
// re-issue the agent's secret, stop the agent and upgrade it. A config_update
// may also carry web tripwire settings (see below).
//
// Upgrade fetches the newest version from https://api.tarpit.pro and installs
// the official signed release from https://releases.tarpit.pro (package
// upgrade), replacing the running binary, then restarts the service:
// `systemctl restart tarpit-pro` on Linux, launchctl unload and load on macOS,
// and on Windows an error exit that the service manager's recovery action
// restarts. A binary you built yourself and connected to the platform with the
// official CA key embedded is therefore replaced by the official build when an
// upgrade is ordered. A development build (no CA key) refuses the command.
//
// Exit, sent when the server is deleted or unlinked in the dashboard, closes
// the stream and ends the process with status 0 half a second later.
//
// # Web tripwire
//
// web.go runs package webguard and package maze inside the agent. On Pro and
// standalone servers, and on honey collectors, the tripwire switches itself
// on in learning as soon as an access log is found, unless the operator ever
// ran `tarpit-pro web disable`; nothing is banned until a family is armed.
// Its detections go through handleAttack, so the whitelists, protection and
// fleet reports apply to them exactly as to decoy-port attacks. Settings
// live in the web section of config.yaml and family levels in the
// tripwire's state file. A change in families, exceptions
// or deny rules is adopted by the running guard; anything else restarts it.
// Settings from the dashboard arrive in a signed config_update and carry the
// revision they were based on, so they cannot undo a local change made
// since (web_status.go).
//
// The maze needs Linux and a server that changes its own firewall: observe
// servers and honey collectors never run it. It is started before the ban
// backend's redirect is installed, and the redirect is removed whenever the
// maze stops, on shutdown and on uninstall. CDN edges and proxies are kept
// out of the redirect (syncMazeExempt). When the maze is switched on but
// cannot run, the reason is logged and reported in web_status, so the
// dashboard can say why instead of showing a switch that does nothing.
//
// When linked, the agent sends a web_status summary when the state changes
// and every five minutes; when the dashboard asks, a web_preview counting
// what a proposed deny rule would have matched in the last seven days; and
// web_unbans, the addresses a deny rule's removal or pause lifted here, for
// the fleet to lift too. web_unbans are kept in webguard-unbans.json and
// resent until the platform acknowledges them, so a restart does not lose
// one.
//
// # Concurrency
//
// The agent is a set of independent goroutines (listeners, the stream read
// loop, the periodic loops above, the uploader) sharing a few objects. a.mu
// guards the identity fields and the sync cursors; totalBans is updated
// atomically; the whitelists, the ban manager, the firewall manager and the
// storage layer do their own locking. Stream commands are handled one at a
// time on the read loop, so slow work triggered by a command (firewall
// reconciliation after a fleet sync, test runs, upgrades) is moved to its own
// goroutine to keep the stream responsive.
//
// # Offline operation
//
// There are two ways to be offline. A deactivated agent (`tarpit-pro
// deactivate`) holds no credential: Start skips every platform step, attacks
// are only stored locally, spilled payload files are deleted at once and the
// local whitelist and unban queue still work. Such an agent still makes two
// kinds of outbound request, both in New: the infrastructure address fetch
// described above, and the address detection in package network, which asks
// public echo services (api.ipify.org, ifconfig.me, icanhazip.com, api.ip.sb)
// for the host's public address. The agent only keeps the internal and IPv6
// addresses from that detection, for heartbeats.
//
// A registered agent that cannot reach the platform keeps trapping, storing
// and banning exactly as before. Attacks accumulate as unsynced rows and are
// delivered when a connection returns (subject to the storage limits of 24
// hours and 50,000 rows); bans are local until then, and reports of bans made
// while the stream was down are not resent. The stream's reconnect loop and
// the failover logic in package cloud bring it back without intervention.
//
// # Shutdown
//
// When the context is cancelled the honeypot stops accepting, Start returns
// and the caller runs Stop: it stops the web tripwire and removes the maze
// redirect, closes the listeners and the stream, writes the
// ban cache (otherwise saved once a minute, so the last minute's bans and
// unbans would be lost) and closes storage, which makes one last attempt to
// deliver unsynced attacks before closing the database. The exit command
// bypasses this sequence (see above).
package agent
