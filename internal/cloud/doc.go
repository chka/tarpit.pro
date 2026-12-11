// Package cloud is the agent's optional connection to the TarPit.pro
// platform. Everything the agent does locally (trapping, recording, banning)
// works without it; this package adds central reporting, fleet-wide bans and
// remote management from the dashboard.
//
// # Endpoints and transport
//
// The agent talks to two kinds of endpoint, both over TLS only:
//
//   - the central API (the token's APIURL, normally https://api.tarpit.pro),
//     for registration, whitelists, fleet bans, the threat feed, firewall
//     rules, custom banners, payload uploads and the receiver list;
//   - a regional receiver (for example https://receiver-eu02.tarpit.pro), for
//     the persistent WebSocket stream and for the HTTP fallbacks of attack
//     batches and heartbeats. Receivers relay between agents and the platform's
//     message bus; they hold no authority of their own (see Commands below).
//
// Every HTTP client in the package is wrapped by newSecureTransport, which
// refuses any request, including a redirect target, whose scheme is not https
// or wss; the stream URL is checked the same way before dialling. The only
// escape is the environment variable TARPIT_ALLOW_INSECURE_URLS=1, meant for a
// development platform on a workstation. The one request that does not use
// the wrapper is the unauthenticated /health probe of the primary receiver
// in failover.go; it carries no credential.
//
// # Registration and authentication
//
// `tarpit-pro init` (package cli) exchanges a one-time registration code for a
// bearer secret, stored as described in package token. At every start the
// agent calls POST /v1/agent/register with that secret, sending its hostname,
// OS, architecture, OS version, agent version and firewall backend. The answer
// carries three identifiers: an agent ID, the server ID and the company ID.
// The server and company IDs are what signed commands must be addressed to;
// until the agent has them it refuses every state-changing command, so the
// agent package retries registration with backoff until they arrive.
//
// Authentication is a static bearer secret sent as "Authorization: Bearer"
// over TLS on every request and on the WebSocket upgrade. A 401 at start is
// fatal (ErrAuthFailed); later it only makes requests fail. The platform can
// replace the secret at any time with a signed token_rotate command: the new
// secret arrives sealed with AES-256-GCM under a key derived by HMAC-SHA256
// from the current secret, with the token ID and server ID as associated data
// (rotate.go). A receiver that relays the message therefore cannot read it,
// and a sealed secret meant for another server does not open here.
//
// # The stream
//
// Connect dials wss://<receiver>/v1/agent/stream. HTTP/1.1 is forced through
// ALPN because the WebSocket upgrade does not work over HTTP/2, which a TLS
// front end on port 443 may otherwise negotiate. A single inbound message is
// capped at 16 MiB (maxStreamMessageBytes): enough for a full fleet_sync, but
// a broken or hostile peer cannot make the agent, which runs as root, buffer
// without limit.
//
// Before the connection is used the receiver must authenticate itself. The
// agent sends 32 random bytes as a nonce; within 10 seconds the receiver must
// answer with a signature over "nonce|server_id|timestamp" by a key the CA
// certified for purpose "platform" (package signing). The nonce makes the
// answer fresh and the server ID stops it being relayed into another agent's
// session (checked once registration has told the agent its server ID).
// Because the answer is fresh, its timestamp is a trustworthy reading of the
// platform clock: the agent records the difference and uses it to judge
// command freshness, so a host with a drifting clock still works.
// Messages that arrive before the answer (at most 64) are held and handled
// only once the session is trusted. A receiver that fails the challenge is
// disconnected and counted as a failure, which moves the agent to another
// receiver. On a development build without the CA key the challenge cannot be
// checked; the agent logs that and proceeds.
//
// The read side expects traffic at least every 30 seconds. Receiver pings
// extend that deadline, since a WebSocket library answers pings
// automatically but does not otherwise treat them as activity. A missed
// deadline marks the stream disconnected and Listen reconnects: five attempts
// 0, 2, 4, 6 and 8 seconds apart, each failure reported to the failover
// manager, then exponential backoff from 1 second up to 5 minutes between
// rounds. After a successful reconnect a callback (at most one running at a
// time) re-fetches everything that may have changed while the stream was down.
//
// # Receiver failover
//
// FailoverManager walks a fixed sequence: the primary receiver from the
// configuration, then the secondary if one is configured, then a receiver
// chosen from a list, rotating through that list on further failures. The
// offline state is reached only when the list offers no alternative. The list
// starts as three built-in receivers (receiver-eu02, receiver-us-east and
// receiver-asia, all under tarpit.pro) and is replaced by GET
// /v1/agent/receivers once the API answers;
// entries that are not TLS URLs are dropped. Every 5 minutes the agent probes
// the primary's /health and, if it answers, switches back to it and closes the
// stream so the next connection goes to the primary. Leaving the offline state
// needs only one successful request.
//
// The built-in list matters if the agent is pointed at anything other than the
// TarPit.pro platform. Until the configured API has supplied its own list, a
// failure of the configured receiver moves the agent to one of the built-in
// tarpit.pro receivers. The bearer secret then goes there over TLS, in the
// WebSocket upgrade request (before the session challenge runs) and in the
// HTTP fallbacks. The challenge keeps attack data off an unverified stream, but
// the HTTP fallback for attack batches and heartbeats has no such check.
//
// # Commands
//
// Every command from the platform arrives on the stream. Message types fall
// into three groups:
//
//   - State-changing commands (signedCommandTypes): whitelist_update,
//     fleet_ban, fleet_sync, config_update, ports_update, banners_update,
//     firewall_rule_add, firewall_rule_modify, firewall_rule_remove,
//     firewall_deduplicate, unban, clear_all_bans, run_test, exit, upgrade,
//     token_rotate, attractor_install and attractor_remove. Each must carry a
//     signature by the central API's "command" key and is checked by
//     signing.CommandVerifier for CA chain, purpose, signature, type, target
//     server or company, a five minute freshness window and a single-use
//     nonce, before anything else happens. The handler then acts on the signed
//     payload, never on the copy the receiver relayed; only the receiver's
//     request_id, used to route the reply, is taken from the relayed copy. A
//     command that fails any check is answered with an error and ignored.
//   - Read-only requests (firewall_status_request, report_ports,
//     report_banners) only report state. They are accepted unsigned; if a
//     signature is present it must still verify.
//   - Session traffic (heartbeat_ack, attack_ack, the auth messages, revoked)
//     is unsigned. "revoked" closes the stream, after which the reconnect loop
//     tries again; it cannot change anything on the host.
//
// attractor_install and attractor_remove belong to features of the commercial
// build that this edition does not include. They are verified like any other
// signed command, but no handler is registered here, so the agent answers
// "handler not registered" and does nothing.
//
// Two commands deserve particular attention from anyone running this edition.
// "exit" stops the agent process. "upgrade" makes the agent download and
// install the latest official signed release from releases.tarpit.pro, which
// replaces the running binary, including a binary you built yourself, with the
// official commercial build. A development build cannot verify either command
// and refuses both; see package upgrade.
//
// # Attack delivery and acknowledgement
//
// Every attack is first written to the local SQLite store (package storage)
// and marked unsynced. If the stream is up it is sent at once as an "attack"
// message; the receiver answers with attack_ack listing the IDs the platform
// has stored, and only then are those rows marked synced. Every 30 seconds the
// storage package resends up to 100 unsynced attacks, over the stream when it
// is up and otherwise as an HTTP batch (POST /v1/agent/attacks on the active
// receiver, three attempts with failover). Batches are split so no request
// exceeds 4 MiB, below what a receiver will accept in one message. A batch
// that fails partway is resent whole; the platform ignores attack IDs it
// already holds, so delivery is at least once with duplicates removed
// centrally. Unacknowledged attacks are given up after 24 hours or beyond
// 50,000 rows, so an agent that is offline for a long time does not fill its
// disk.
//
// Large payloads and dropped files that a paid tier captured to disk are
// uploaded separately, one at a time, to POST /v1/agent/payloads/<attack>/<index>
// on the API with their SHA-256 in a header and a 10 minute timeout; the local
// file is deleted once the platform confirms it, or when the platform rejects
// it permanently.
//
// # Fleet-wide bans
//
// When the agent bans an address it sends a "ban" message. The platform
// decides which of the customer's other servers should also ban it and sends
// them a signed fleet_ban. Because a stream can be down when that happens,
// each agent also pulls GET /v1/agent/fleet-bans every 5 minutes, using the
// newest creation time it has seen as a cursor, and the global threat feed
// every 6 hours. Whitelisted addresses and the platform's own infrastructure
// are never banned, whatever the source of the ban (package ban).
//
// # Heartbeats
//
// The agent sends a heartbeat at start and then whenever 30 seconds pass
// without an attack being handled: uptime, total attacks, active and total
// bans, the number of open decoy ports and the host's internal IPv4 and IPv6
// address. It goes over the stream when that is
// up, and otherwise over HTTP to the receiver, but not while the agent is on a
// fallback receiver or offline, where it would only add load. A version report
// is sent once per connection.
//
// # Web tripwire messages
//
// The web tripwire (packages webguard and agent) adds three outbound message
// types, sent with SendWebMessage: web_status, a summary of the tripwire's
// state for the dashboard; web_preview, the answer to a dashboard question
// about a proposed deny rule (how many requests and addresses it would have
// matched in the last seven days, and how many of them browse like people);
// and
// web_unbans, the addresses a deny rule's removal or pause lifted, for the
// platform to lift on the rest of the fleet. Inbound, web settings arrive
// inside the signed config_update command; there is no unsigned way to
// change them.
//
// # What leaves the machine
//
// The agent sends only what the paragraphs above list: registration details,
// heartbeats, version reports, attack records, captured payload files, ban
// reports, rule and command outcomes, the web tripwire messages and, on
// request, the firewall status (banned addresses, rules this agent manages,
// open decoy ports, OS and internal IPv4 addresses). How much of each attack is sent depends on the
// tier: free sends the source address, target port, service, time and whether
// it was banned, and nothing of what the attacker sent; paid tiers add the
// captured payload and what was extracted from it (credentials, commands,
// exploit matches, dropped files). The honeypot only ever sees connections to
// its own decoy ports. The one exception is the web tripwire, which reads
// the access logs of the host's real web server when it is enabled: a
// request it flags becomes an attack record carrying that request's log line
// (at most 4 KiB), and web_status carries the log paths, request counts, the
// operator's exceptions and deny rules and the addresses it suspects of
// being proxies. Requests it does not flag are never reported. Connections
// and requests from whitelisted addresses are discarded before they are
// stored.
//
// What never leaves: the secret itself except as the bearer credential on TLS
// requests to the platform, the configuration and secret files and the command
// nonce cache. While cloud sync is disabled (`tarpit-pro deactivate`) no
// attack, ban or host data is sent at all; the one request such an agent still
// makes is an unauthenticated download of the platform's infrastructure
// address list, which keeps those addresses from ever being banned (packages
// agent and ban).
//
// Setting TARPIT_DEBUG=1 logs every request, response and stream message,
// including payloads, to the local log. Authorization and cookie headers are
// redacted; message bodies are not.
package cloud
