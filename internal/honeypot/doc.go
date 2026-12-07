// Package honeypot implements the network-facing half of the TarPit.pro agent:
// the decoy listeners, the tarpit, payload capture and the classification of
// whatever an attacker sends.
//
// # Purpose
//
// A production server exposes a small, known set of services. Every other port
// on its public address has no legitimate client. The agent binds a selection
// of those unused ports and presents each as a plausible service (SSH on 2222,
// Redis on 6379, MySQL on 3306 and so on). Nobody with a business reason knows
// the decoy is there, so a connection to it is itself the evidence. We call
// this property the customer filter: real users talk to real services and
// never touch a decoy, so the first connection to a decoy separates hostile
// traffic from customer traffic without any signature, threshold or learning
// period. Classification therefore decides how an event is described and
// reported, never whether the source is hostile.
//
// # Design
//
// The package has four parts.
//
// Listeners (listener.go). For every configured port the honeypot opens a
// TCP listener on 0.0.0.0 and a second one on [::]. Go opens a "tcp6" wildcard
// socket with IPV6_V6ONLY set, which is why both binds can succeed on the same
// port; without that the IPv6 socket would also accept IPv4-mapped traffic and
// the IPv4 bind would fail with EADDRINUSE. Either bind may fail on its own (a
// host with IPv6 disabled, or a real service already on the IPv4 side) and
// the port still counts as listening as long as one side succeeded. A port
// where both fail is recorded in FailedPortList with the operating system's
// error so the operator can see the conflict, typically a real daemon on the
// same port or, on Unix, a port below 1024 without the privilege to bind it.
//
// Ports switched to collector mode may also listen for UDP (see "Datagrams"
// below).
//
// Routing. Each accepted connection goes through two admission checks, a
// per-source cap and a global semaphore, and then to handleConnection. A port
// configured in collector mode is first offered to the Collector callback. The
// agent wires that callback to the protocol emulators in internal/service,
// which speak enough of a real protocol (SSH, Telnet, SMTP, HTTP and others)
// to make a bot reveal credentials, commands and download URLs. The
// commercial build registers additional device and application personas
// through the same service registry. If no emulator claims the port, the
// Collector returns nil without having read or written a byte, and the
// connection falls through to the default path: write a static banner for the
// port (banners.go), capture what the client sends and hold the socket open
// under the tarpit.
//
// Capture and tarpit (capture.go). The default path reads in two phases.
// First it reads freely until the client goes quiet for CaptureIdle, closes
// or hits the byte cap. Many loaders write a request in several segments with
// short pauses between them, so stopping at the first read would keep only a
// fragment. Then, with the tarpit enabled, it keeps the socket and reads one
// byte per TarpitDelay until the connection's hold deadline.
//
// The tarpit exists because automated scanning is cheap only while each probe
// is short. A scanner that budgets one connection slot per target, or that
// waits for a reply before moving on, loses that slot for as long as we hold
// the socket. Holding a few thousand sockets costs us very little; holding
// them costs a mass scanner its throughput, and costs a credential stuffer the
// time it would have spent on a real target. Slowing the attacker is a side
// benefit. The primary output is still the attack record and the ban.
//
// Classification (detector.go). The captured bytes become an Attack record in
// BuildAttackRecord. On paid tiers the payload is classified in three stages,
// from most to least specific: known exploit, malware, injection and scan
// patterns; port-specific protocol heuristics; and general content
// heuristics. Credentials, shell commands and named exploits are extracted on
// the same pass. The order matters because a payload often matches several
// categories (a Mirai loader contains both a busybox call and a wget pipe) and
// the record carries a single type, so the most informative label must be
// checked first.
//
// CVE matching (detector.go, cve_updater.go). On the Pro tier the payload is
// also matched against CVE signatures. The binary ships with none; signatures
// are regular expressions fetched from https://api.tarpit.pro by
// `tarpit-pro cve update` and cached in cve_signatures.json in the agent's
// configuration directory. They reach the detector only when a CVEUpdater
// loads that file (GetCVEUpdater) or fetches a fresh set, at which point
// SetCVESignatures compiles them once and swaps them in. Signatures
// that fail to compile are skipped rather than rejecting the whole set, so one
// bad pattern from the platform cannot disable CVE detection.
//
// # Attack flow
//
// Every admitted connection ends in exactly one call to emitAttack, which puts
// the record on a buffered channel. A source rejected for flooding produces
// one further record at the moment it first exceeds its cap; connections
// turned away because the global limit is full produce none. A single
// goroutine (handleAttacks) drains it and calls the AttackHandler installed by
// the agent. The agent then drops whitelisted sources, stores the record
// locally, queues it for sync to the cloud platform and asks the ban manager
// to block the source in the host firewall. The honeypot itself never touches
// the firewall; it only produces evidence. The WasBanned field is the
// producer's statement that the source is safe to ban: it is true for TCP,
// whose three-way handshake proves the source address, and false for a
// datagram source that never proved it owns its address.
//
// # Datagrams
//
// UDP has no handshake, so any source address can be forged at no cost. The
// honeypot only opens UDP on collector-mode ports whose persona speaks UDP
// (decided by the PacketCollector the agent installs). It splits datagrams by
// source address and port, runs one emulator session per source and emits one
// Attack per session, exactly like a TCP connection. A session whose source
// never answers the emulator's challenge is marked SourceUnverified and is
// recorded but never banned, so a spoofed packet cannot make the fleet block
// an innocent address.
//
// # Resource limits
//
// The agent runs on the customer's own server, beside the workloads it is
// protecting, so every resource an attacker can make it consume is bounded:
//
//   - connSem caps concurrent connections and UDP sessions at 1000. Beyond
//     that, new connections are closed at once rather than queued.
//   - maxConnsPerIP caps one source at 8 concurrent sockets, so a single host
//     cannot fill connSem and blind every other port. IPv6 sources are
//     grouped by /64 because one host normally controls a whole /64 and could
//     otherwise rotate addresses within it.
//   - maxConnDuration (2 minutes) bounds how long any connection holds a
//     slot. Without it the tarpit at default settings would hold a socket for
//     hours and the attack would be neither recorded nor banned until then.
//   - Payload memory is bounded per connection (CaptureMaxBytes, at most
//     MaxCaptureMaxBytes) and across connections (CaptureBudgetBytes). Each
//     connection gets a small floor for free; capacity above the floor is
//     reserved from the shared budget before it is allocated.
//   - The attack channel holds 1000 records. When the handler falls behind,
//     further records are dropped rather than blocking the accept loops.
//   - UDP is bounded per socket (maxUDPSources live sessions, udpQueue queued
//     datagrams per session, maxUDPSourceBytes per source).
//
// # Failure modes
//
//   - Port conflicts. A port already held by a real service fails to bind and
//     is reported, never stolen. The honeypot does not set SO_REUSEPORT, so
//     it cannot share a port with, or take traffic from, an existing daemon.
//   - Saturation. When connSem or the per-source cap is full, connections are
//     closed immediately. A flooding source still produces one record at the
//     moment it crosses the per-source cap, so it is banned without waiting
//     for its held sockets to finish. A source turned away only by the global
//     limit is not recorded for that connection; it will be recorded once a
//     slot frees and it connects again.
//   - Handler backlog. A full attack channel drops records. Statistics count
//     only records that were queued.
//   - Spill failures. When a large capture cannot be written to disk, the
//     in-memory prefix is still reported and the error is logged.
//   - Unclassified traffic. A payload that matches nothing is labelled "scan"
//     when shorter than 10 bytes and "probe" otherwise. It is still an attack
//     and is still banned; the label only affects reporting.
package honeypot
