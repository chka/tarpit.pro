# Architecture of the TarPit.pro agent

This document describes how the agent works and why it is built the way it is. It is an
overview: each package begins with a `doc.go` that covers its own design in more depth,
and the sections below point to them.

## 1. Problem

A server on the public internet is probed continuously. Scanners map which ports answer,
bruteforcers work through credential lists, worms and exploit kits fire known
vulnerabilities at whatever responds and access brokers collect the logins that work. A
conventional firewall sees all of this as individual packets to closed ports and drops
them. It keeps no memory of who knocked, so a source that has just shown itself to be
hostile on one port can still reach every port the server must leave open (the website,
mail and usually SSH), and probe them at its own pace.

Signature based detection on those open ports helps only against attacks someone has seen
before. It has nothing to match a vulnerability that was found yesterday.

## 2. Approach: the customer filter

Every server exposes a small, known set of services. All its other ports have no
legitimate client. The agent listens on a selection of those unused ports and presents
each one as a plausible service. Nobody with a business reason knows the decoy exists, so
a connection to it is the evidence: real users talk to real services and never touch a
decoy. We call this the customer filter.

The first connection to a decoy separates hostile traffic from customer traffic without a
signature, a threshold or a learning period. Everything else the agent does follows from
it:

1. **Hold** the source on the decoy for as long as it is willing to wait (the tarpit),
   which costs a mass scanner its throughput.
2. **Record** what it sends: credentials, commands, exploit payloads, download URLs and
   uploaded files.
3. **Ban** the address on the host firewall, so it can no longer reach the real services
   on this server.
4. **Propagate** the ban to the operator's other servers, when the agent is linked to the
   platform, so the source is blocked everywhere before it reaches them.

Classification and CVE matching decide how an event is described and reported. They never
decide whether the source is hostile; the connection already did.

## 3. Components

```
                 +-------------------------------------------------------+
  attacker ----->| honeypot: TCP/UDP listeners on decoy ports            |
                 |   |-> service: protocol emulators (SSH, SMB, RDP, ...) |
                 |   '-> banner + capture + tarpit (every other port)     |
                 +---------------------------+---------------------------+
                                             | honeypot.Attack
                 +---------------------------v---------------------------+
                 | agent: attack pipeline                                |
                 |   whitelist? -> storage (SQLite) -> ban -> report     |
                 +------+------------------+-------------------+---------+
                        |                  |                   |
             +----------v-----+   +--------v--------+  +-------v--------------+
             | ban: nftables, |   | storage: local  |  | cloud: signed stream |
             | iptables, pf,  |   | attack history, |  | to the platform      |
             | Windows FW     |   | sync state      |  | (optional)           |
             +----------------+   +-----------------+  +----------------------+
```

| Package | Responsibility | Read first |
|---|---|---|
| `honeypot` | Listeners, routing, banners, capture, tarpit, classification | `internal/honeypot/doc.go` |
| `service` | Protocol emulators, their registry, session limits and memory budget | `internal/service/doc.go` |
| `service/shell` | Records commands typed after a login | `internal/service/shell/shell.go` |
| `agent` | Construction order, background loops, the attack pipeline, shutdown | `internal/agent/doc.go` |
| `ban` | Firewall backends, the ban cache, expiry, protected addresses, the maze redirect | `internal/ban/doc.go` |
| `webguard` | The web tripwire: reads the real web server's access logs and flags requests no visitor makes | `internal/webguard/doc.go` |
| `webguard/maze` | The slow bait site banned addresses are redirected to on 80 and 443 | `internal/webguard/maze/doc.go` |
| `whitelist` | Local and platform whitelists | `internal/whitelist/doc.go` |
| `firewall` | Allow and deny rules managed from the dashboard | `internal/firewall/doc.go` |
| `storage` | SQLite attack store, retention, unsynced queue | `internal/storage/doc.go` |
| `cloud` | Registration, the stream, signed commands, attack delivery, fleet bans | `internal/cloud/doc.go` |
| `signing` | The Ed25519 mini-PKI, binary trailers, command verification | `internal/signing/doc.go` |
| `upgrade` | Verified in-place upgrades | `internal/upgrade/doc.go` |
| `token` | The agent credential and its rotation | `internal/token/doc.go` |
| `osservice` | systemd, launchd and the Windows Service Control Manager | `internal/osservice/doc.go` |
| `cli` | The command line and how it talks to the running agent | `internal/cli/doc.go` |
| `config` | File locations, defaults and port profiles | `internal/config/doc.go` |

## 4. Life of a connection

1. **Accept.** The honeypot binds every configured port on both `0.0.0.0` and `[::]`. Each
   accepted connection passes a per-source cap and a global semaphore before any byte is
   read.
2. **Route.** If an emulator is registered for the port, the connection goes to it. The
   emulator speaks enough of the protocol to get the client to the stage where it does
   something revealing: a login, a command, an upload or an exploit request. Otherwise the
   port sends a believable banner, captures what the client writes and then holds the
   socket open, reading one byte per tarpit interval.
3. **Record.** The session becomes one `honeypot.Attack`: source, port, persona, banner,
   the head of the transcript, and on tiers that keep payloads the credentials, commands,
   exploits and files.
4. **Filter.** A whitelisted source is dropped entirely, including any spilled payload
   files.
5. **Store.** The attack is written to SQLite and marked unsynced.
6. **Ban.** The ban manager normalises the address, refuses protected and whitelisted
   addresses and adds a drop rule through the backend for this operating system. A UDP
   source that never proved it can receive replies is recorded but not banned, because
   its address could be forged to get a third party blocked.
7. **Report.** When linked, the attack and the ban go to the platform over the stream. The
   platform decides which of the operator's other servers should also ban the source and
   sends each a signed `fleet_ban`.

### Web requests

Port 443 is usually the operator's own website, so no decoy can listen there. The web
tripwire (`internal/webguard`) applies the customer filter to the website from the side:
it follows the web server's access log and flags requests no visitor makes, such as a
`.env` file, a webshell, an exploit URL, a hidden trap link or a burst of missing pages.
Unlike a decoy connection these need judgement, because a real site may serve some of
those paths. So the tripwire learns which paths the site serves, never holds a CDN edge
or proxy responsible for its clients, and starts every family in learning. The operator
arms a family once it has run clean for a week and 100 requests, first on this server
only (a 24 hour ban, not reported) and then for the fleet. A flagged request becomes a
`honeypot.Attack` and enters the pipeline above at step 4. With the maze on, a banned address that returns on 80 or 443 is redirected by the
firewall to a slow bait site instead of being dropped.

## 5. Design principles

**Nothing an attacker sends is executed or fetched.** Emulators answer from fixed tables
and templates. A shell command is matched, not run; a URL is recorded, not dialled; an
uploaded file is held in memory as bytes and reported. This is the property that makes it
safe to run decoys on a production machine, and every emulator must preserve it.

**Every input is hostile.** Each byte an emulator parses was chosen by an adversary.
Sessions carry an idle timeout, a total lifetime and byte caps; each emulator has a
concurrency cap; a process-wide memory budget bounds what all sessions together may hold.
A handler runs under `recover`, so a parser bug ends one session, not the agent.

**No amplification.** Datagram replies may not exceed what the source has sent until it
has proved it can receive them, so a decoy cannot be used to reflect traffic at a forged
address.

**Policy once, mechanism per platform.** The ban manager decides whether an address may be
banned; backends only add and remove rules. Protection rules are therefore identical on
every operating system.

**The agent can never lock out its operator.** A standalone server refuses to start until
at least one address it is managed from is whitelisted, because a ban blocks every port
and an operator testing the decoys from their own computer is indistinguishable from an
attacker. Observe mode, which never touches the firewall, is exempt. A linked server can
always be unbanned from the dashboard, which reaches it through TarPit.pro addresses the
agent never bans.

**The agent can never lock out its own platform.** TarPit.pro's infrastructure addresses
are installed in the ban manager before the first ban can happen, and loopback is always
protected.

**Local first.** Trapping, recording and banning work without the platform. The agent can run with no account at all. The platform
adds central reporting, fleet bans and remote management; losing it degrades those and
nothing else.

**The platform is verified, not trusted by position.** Receivers relay messages between
agents and the platform and hold no authority of their own. Every state-changing command
is signed by a key the CA certified for that purpose, addressed to this server or
company, fresh within five minutes and single use. Commands are acted on from the signed
payload, never from the relayed copy.

## 6. The link to the platform

### What leaves the machine

While linked, the agent sends:

- at registration: host name, operating system and version, architecture, agent version
  and firewall backend
- per attack: the attack record described in section 4
- per ban: the banned address and reason
- heartbeats: uptime, attack and ban counters, the number of open decoy ports and the
  host's internal IPv4 and IPv6 addresses
- on request from a signed or read-only command: port, banner and firewall status
- with the web tripwire on: a status summary (log paths, request counts, family levels,
  exceptions, deny rules, suspected proxies), counts answering a deny rule preview, and the
  addresses a removed or paused deny rule unbanned

It does not send the contents of the host's own files, its real services' traffic or
anything about connections to ports the agent does not own. The web tripwire is the one
reader of a real service: it reads the web server's access log, and a request it flags is
reported with that request's log line. Requests it does not flag are never reported.

Independent of the link, the agent asks public address echo services for the host's
public IP and fetches the list of TarPit.pro infrastructure addresses it must never ban.

### What the platform can do

The signed command set is listed in `internal/cloud/doc.go`. In summary, the platform can
update whitelists, ban and unban addresses across the fleet, change the decoy ports and
custom banners, change the web tripwire's settings, manage firewall rules, rotate the agent's credential, start a test run,
stop the agent and order an upgrade.

An upgrade installs the latest official signed release. On a server running a binary you
built from this repository, that replaces your build with the official one. See
[BUILDING.md](BUILDING.md).

## 7. Trust and verification

The agent embeds one Ed25519 public key: the TarPit.pro CA. The CA key itself is kept
offline and signs expiring, purpose-bound certificates:

- **release** certificates sign agent binaries. A signed binary carries a trailer with the
  certificate, a signature over the binary and a signature binding its version, so an
  older signed release cannot be passed off as a newer one.
- **platform** certificates sign the answer to a random challenge the agent sends on every
  stream connection, which proves the receiver speaks for the platform.
- **command** certificates sign every state-changing command.

A build without the CA key still runs but cannot check any of these. It accepts any
receiver's identity, refuses every signed command and refuses upgrades. The Makefile
embeds the official key by default.

## 8. Operating modes

- **Normal:** trap, record, ban locally and report.
- **Observe** (`tarpit-pro start --observe`): never change this server's firewall, but
  report every attack so the source is banned on the operator's other servers. Useful
  where changing the firewall of a production server needs a change window.
- **Honey collector** (`--honeycollector`): keep attackers coming back to capture their
  full tooling; ban only sources that flood the decoys, report each source to the fleet at
  most once per ban period.
- **Standalone** (`tarpit-pro init --local`, or `tarpit-pro deactivate` on a linked
  server): no platform link. Trap, record and ban locally; the local tier keeps full
  payloads, credentials, commands and exploits, because none of it leaves the machine.

## 9. Known limitations of this edition

- The command recorder behind SSH, Telnet and ADB answers a handful of commands and
  reports the rest as not found. The commercial build emulates a full userland, which
  keeps automated attackers running long enough to hand over their payloads.
- CVE signatures are fetched and inspected with `tarpit-pro cve`; the running agent does
  not yet load them for live matching.
- The fail2ban backend is not functional; use nftables or iptables on Linux.
- On macOS the pf anchor is loaded but not referenced from the stock `/etc/pf.conf`, so pf
  bans may not take effect until the anchor is included there.
- Windows Firewall rule listing parses English `netsh` output.
- Live attack history is kept locally only as long as the retention allows; long-term
  history, dashboards and reports are platform features.
