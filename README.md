# TarPit.pro agent

This is the open-source edition of the TarPit.pro agent: a network decoy, tarpit and
automatic banning service that runs as a single binary on Linux, macOS and Windows.

It is published under the GNU Affero General Public License v3.0 so that anyone running it
on their servers can read exactly what it does, build it themselves and check it against
the binaries we ship.

## The idea in one paragraph

A visitor on port 443 might want your website and one on port 25 might be delivering mail.
Nobody legitimate connects to an FTP, Telnet or Remote Desktop service on a server that
never offered one. The agent listens on those unused ports and answers like the real
service would. The first connection to one of them tells us the source is a scanner, a bot
or an attacker, before it has found anything real. The agent records what it tries, holds
it in place for as long as it is willing to wait, and then bans the address on the host
firewall so the same source can no longer reach the services you do run.

A firewall drops that first packet and forgets it. This agent uses it.

## What this edition contains

| Area | In this repository |
|---|---|
| Listeners | TCP and UDP listeners on any set of ports, with three built-in profiles (10, 30 and 91 ports) |
| Protocol emulators | SSH, Telnet, FTP, SMB, RDP, MySQL, MSSQL, PostgreSQL, Redis, MongoDB, SMTP, POP3, IMAP, VNC, MQTT, SIP, IPMI, ADB, rsync, ActiveMQ, Java RMI, WebLogic T3, OpenSLP and HTTP |
| Banner fallback | A believable banner and a tarpit delay on every other configured port |
| Detection | Attack classification, captured credentials, commands and uploaded files, CVE signature lookup (`tarpit-pro cve`) |
| Banning | nftables or iptables on Linux, Windows Firewall, pf on macOS, with whitelists and expiry |
| Web tripwire | Reads nginx, Apache and Traefik (Coolify) access logs and bans requests no visitor makes (`.env`, `.git`, exploits, webshells, scanners, trap links), family by family after a learning period; a slow bait maze for banned addresses that return on 80 and 443 |
| Local storage | Attack history in SQLite (pure Go, no C toolchain needed) |
| Service install | systemd, launchd and the Windows Service Control Manager |
| Cloud link | The optional, signed connection to the TarPit.pro platform for dashboards and fleet bans |
| Upgrades | Ed25519-signed release verification with version binding |
| Installers | `scripts/install.sh` and `scripts/install.ps1`, the same scripts served by get.tarpit.pro |

### What only the commercial build adds

The binaries we distribute are built from the same core plus components we keep
proprietary:

- device and application personas (VPN gateways, firewalls, file transfer appliances,
  routers, cameras, industrial control protocols and others) that answer the exploit
  checks attackers run against specific products
- a full emulation of a Linux userland behind SSH and Telnet, which keeps automated
  attackers working long enough to hand over their payloads (this edition ships a small
  command recorder in its place, see `internal/service/shell`)
- attractors: decoy sites and services placed to draw attackers in

Detection and banning do not depend on any of these. A connection to a decoy port is
recorded and banned in this edition exactly as in the commercial one.

## Standalone or linked

The agent runs in one of two ways.

**Standalone, no account.** It traps, records and bans attackers on the server it runs
on. Attack history, captured credentials, commands and payloads stay in local storage and
are never sent anywhere.

```
sudo tarpit-pro init --local --whitelist 203.0.113.7
```

**Linked to a TarPit.pro account.** The same agent reports to the platform, which adds
bans across all your servers, the dashboard, reports, AI ban decisions and the threat
feed from every sensor we run.

```
sudo tarpit-pro init --code XXXX-XXXX-XXXX --whitelist 203.0.113.7
```

A standalone server is linked later with `tarpit-pro activate <code>`, and a linked one
becomes standalone again with `tarpit-pro deactivate`. What leaves the machine while it
is linked, and how every command from the platform is verified before the agent acts on
it, is described in [ARCHITECTURE.md](ARCHITECTURE.md).

## Quick start

A standalone server will not start until you have whitelisted the computers you manage
it from (home, office, VPN). It bans every address that touches a decoy port, and a banned
address cannot reach SSH or Remote Desktop either, so one test from your own computer
would otherwise lock you out. Pass them to `init` with `--whitelist` (comma separated) or
add them any time with `tarpit-pro whitelist add`.

From source (Go 1.24 or newer, no C compiler needed):

```
git clone https://github.com/chka/tarpit.pro.git
cd tarpit.pro
make build && sudo make install
sudo tarpit-pro init --local --whitelist 203.0.113.7,198.51.100.0/24
```

Or install the official signed release, built from this core plus the commercial
components. This edition follows its version numbers, and an upgrade replaces either with
the latest official release:

```
curl -fsSL https://get.tarpit.pro | sudo sh -s -- --local --whitelist 203.0.113.7
curl -fsSL https://get.tarpit.pro | sudo sh -s -- --code XXXX-XXXX-XXXX     # linked
```

A linked server does not need the whitelist to start: it can always be unbanned from the
dashboard, which reaches it through TarPit.pro addresses the agent never bans.

The [manual](MANUAL.md) covers every command and setting. Building for other platforms and
verifying a release are in [BUILDING.md](BUILDING.md).

## Everyday commands

```
tarpit-pro status                 # what is running and on which ports
tarpit-pro ports list             # monitored ports
tarpit-pro ports profile standard # minimal, standard or full
tarpit-pro ports add 3306         # add a decoy port
tarpit-pro bans list              # current bans
tarpit-pro bans unban 203.0.113.7 # lift a ban
tarpit-pro whitelist add 198.51.100.0/24
tarpit-pro attacks list -n 50     # recent attacks
tarpit-pro web status             # web tripwire: families, confidence, detections
tarpit-pro logs                   # agent log
tarpit-pro start --observe        # record everything, never touch this server's firewall
```

`tarpit-pro help` lists every command; `tarpit-pro <command> --help` explains each one.

## Repository layout

```
cmd/tarpit-pro/        entry point
internal/agent/        lifecycle: listeners, attack pipeline, bans, sync, shutdown
internal/honeypot/     listeners, routing to emulators, banners, tarpit, classification, CVEs
internal/service/      protocol emulators and their registry
internal/service/shell the command recorder behind SSH, Telnet and ADB
internal/ban/          firewall backends, ban cache, expiry, protected addresses, maze redirect
internal/webguard/     the web tripwire: access log rules, learning, exceptions, deny rules
internal/webguard/maze the slow bait site banned addresses are redirected to
internal/firewall/     global firewall rules and imports
internal/whitelist/    local and platform whitelists
internal/storage/      local SQLite attack store and sync state
internal/cloud/        signed connection to the TarPit.pro platform
internal/signing/      Ed25519 release and platform verification
internal/upgrade/      verified in-place upgrades
internal/token/        agent credential storage and rotation
internal/osservice/    systemd, launchd and Windows service integration
internal/cli/          the command line
internal/config/       configuration files, defaults and port profiles
scripts/               install.sh and install.ps1
```

Every package starts with a `doc.go` that explains its design before you read the code.
The [manual](MANUAL.md) is the operator's guide.

## Contributing

Pull requests are welcome. Run `make check` (gofmt, the full test suite and vet on Linux,
Windows and macOS) before sending one. New protocol emulators are the easiest place to
start: `internal/service/doc.go` walks through adding one.

By contributing you agree that your contribution is licensed under the AGPL-3.0.

## Security

Please report vulnerabilities to security@tarpit.pro and not in a public issue. See
[SECURITY.md](SECURITY.md).

## Licence

Copyright (C) 2026 Saasplex Limited, trading as Stratus5.

This program is free software: you can redistribute it and/or modify it under the terms
of the GNU Affero General Public License as published by the Free Software Foundation,
version 3. It is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.

"TarPit.pro" is a trademark of Saasplex Limited. The licence covers the code, not the
name: a modified version you distribute must not be presented as TarPit.pro.
