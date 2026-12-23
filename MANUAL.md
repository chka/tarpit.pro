# TarPit.pro agent manual

This manual covers the open-source edition of the TarPit.pro agent: how to install it, run
it, configure it and recover from mistakes. It is written for the people who operate it on
real servers, mostly standalone without a TarPit.pro account.

Building from source is described in [BUILDING.md](BUILDING.md). The design and the reasons
behind it are in [ARCHITECTURE.md](ARCHITECTURE.md).

## Contents

1. [How it works](#1-how-it-works)
2. [Requirements and platforms](#2-requirements-and-platforms)
3. [Install and first run](#3-install-and-first-run)
4. [Command reference](#4-command-reference)
5. [Configuration file](#5-configuration-file)
6. [Ports](#6-ports)
7. [Banning](#7-banning)
8. [Web tripwire](#8-web-tripwire)
9. [Attack data](#9-attack-data)
10. [Running as a service](#10-running-as-a-service)
11. [Linking, unlinking and upgrades](#11-linking-unlinking-and-upgrades)
12. [Security notes](#12-security-notes)
13. [Troubleshooting](#13-troubleshooting)
14. [Uninstall](#14-uninstall)
15. [FAQ](#15-faq)

> **Whitelist your own addresses first.** The agent bans every address that connects to a
> decoy port, yours included. A ban drops all traffic from that address: SSH and Remote
> Desktop as well. A standalone server therefore refuses to start until at least one
> non-loopback address is on its local whitelist (a linked server can always be unbanned
> from the dashboard, but whitelist yourself there too). Add the addresses you manage the server
> from (home, office, VPN, monitoring) before anything else:
>
> ```
> sudo tarpit-pro whitelist add 203.0.113.7,198.51.100.0/24
> ```
>
> or pass them to `init` with `--whitelist`. Observe mode is the only exception (see
> [7.8](#78-observe-mode)).

---

## 1. How it works

A server offers a small, known set of services. Every other port on its public address has
no legitimate client. The agent listens on a selection of those unused ports (the decoys)
and answers like the real service would. Nobody with a business reason knows a decoy is
there, so the first connection to one marks the source as hostile. We call this the
customer filter: real users talk to real services and never touch a decoy, so no
signature, threshold or learning period is needed.

For each connection to a decoy the agent:

1. sends a believable banner, or hands the connection to a protocol emulator on ports you
   switch to collector mode;
2. records what the client sends (payload, credentials, commands, files) up to the
   configured limits;
3. holds the socket open under the tarpit, reading one byte per tarpit delay, for at most
   two minutes;
4. stores the attack in a local SQLite database;
5. bans the source address on the host firewall.

The ban is applied when the connection ends, so with the default tarpit an attacker is
banned within two minutes of first connecting.

On Pro and standalone servers the web tripwire extends this to your real website: it reads
the access logs and treats requests no visitor makes (`.env`, `.git`, exploit URLs,
webshells) as attacks, see [8](#8-web-tripwire).

Linked to a TarPit.pro account, the agent also reports attacks and bans to the platform,
which propagates bans to your other servers and adds the dashboard, reports and remote
management. Standalone, nothing about the attacks leaves the machine.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design.

## 2. Requirements and platforms

| | |
|---|---|
| Operating systems | Linux, macOS, Windows |
| Architectures | amd64, arm64 (release builds in `make dist`) |
| Linux firewall | `nft` (nftables) or `iptables`; one must be on the PATH |
| macOS firewall | pf (`pfctl`); see [13.7](#137-macos-bans-do-not-take-effect) |
| Windows firewall | Windows Defender Firewall, driven through `netsh advfirewall` |
| Service manager | systemd (Linux), launchd (macOS), Service Control Manager (Windows) |
| Build | Go 1.24 or newer, no C compiler; see [BUILDING.md](BUILDING.md) |

### Privileges

The agent binds ports below 1024 and edits the host firewall, so it runs as root on Linux
and macOS and as LocalSystem on Windows.

- `start` refuses to run without root on Linux and macOS. `start --no-root` exists for
  testing: only ports above 1024 can bind and firewall bans cannot be applied.
- `install`, `uninstall`, the `service` subcommands and a `stop` that goes through the
  service manager need root on Unix and an elevated (Administrator) PowerShell on Windows.
- On Windows `init` also needs an elevated prompt, because the configuration lives in
  `%ProgramData%\tarpit-pro`.
- Commands that only read (`status`, `ports list`, `config show`) need read access to the
  configuration directory. Once `/etc/tarpit-pro` exists, an unprivileged user on Linux or
  macOS resolves the same directory as root, and any command that writes there fails with
  a permission error. Run those with `sudo`.

## 3. Install and first run

Every install path has the same order:

1. put the binary in place and register the service;
2. whitelist the addresses you manage the server from;
3. set the server up standalone (`init --local`) or linked (`init --code`).

Steps 2 and 3 can be one command with `init --whitelist`.

### 3.1 From source (Linux and macOS)

```
make build && sudo make install
sudo tarpit-pro init --local --whitelist 203.0.113.7,198.51.100.0/24
```

`make install` runs `tarpit-pro install`, which copies the binary to
`/usr/local/bin/tarpit-pro`, creates `/etc/tarpit-pro` and registers a systemd unit (Linux)
or a LaunchDaemon (macOS). The service is not started yet because the server is not set
up. `init` then writes the configuration and, because a service is installed, restarts it.

To link to an account instead, replace `--local` with the registration code from your
dashboard:

```
sudo tarpit-pro init --code ABCD-1234-EFGH --whitelist 203.0.113.7
```

The whitelist is written before the registration request, because a registration code is
single use and a failure after registering would waste it.

### 3.2 From source (Windows)

From an elevated PowerShell:

```
.\tarpit-pro-windows-amd64.exe install
& "$env:ProgramFiles\TarPit.pro\tarpit-pro.exe" init --local --whitelist 203.0.113.7
```

`install` copies the binary to `%ProgramFiles%\TarPit.pro\tarpit-pro.exe` and registers
the `tarpit-pro` service with automatic start. If `init` runs before `install`, it does
not start the agent; it tells you to run `install`.

### 3.3 Official signed release

The installers in `scripts/` are the ones served by get.tarpit.pro. They download the
official signed release, verify it and install the service. They do not install a source
build.

Linux and macOS:

```
curl -fsSL https://get.tarpit.pro | sudo sh -s -- --local --whitelist 203.0.113.7   # standalone
curl -fsSL https://get.tarpit.pro | sudo sh -s -- --code XXXX-XXXX-XXXX              # linked
```

`--whitelist` takes a comma separated list and is applied first. A standalone install
without it is set up but not started; add your addresses with
`sudo tarpit-pro whitelist add <ip>[,<ip>...]` and start the service.

The official release is built from this core plus the commercial components. This
edition follows its version numbers, and an upgrade replaces either with the latest
official release.

Windows, from an elevated PowerShell (the first statement enables TLS 1.2, which Windows
PowerShell 5.1 and older do not use by default):

```
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://get.tarpit.pro/install.ps1 | iex
```

Full installer details are in [BUILDING.md](BUILDING.md).

### 3.4 Running without a service

`init` without `--no-start` on a host where no service is installed (Linux and macOS) runs
the agent in the foreground of your terminal. `tarpit-pro start` does the same. Use this
for testing; for production install the service so the agent starts at boot and restarts
after a failure.

### 3.5 Verifying it runs

```
sudo tarpit-pro status
sudo tarpit-pro logs
sudo tarpit-pro ports list
```

`status` shows whether the agent is running (from the service manager, the PID file or a
process search), the tier, the port profile, the number of configured ports, the tarpit
setting and whether the cloud link is off.

At start the agent prints `Listening on N ports` and a line
`Warning: Failed to listen on port P: <error>` for every port it could not bind. Those lines
are in the service log (`tarpit-pro logs` on Linux, the log file on macOS and Windows; see
[10.3](#103-logs)).

To see it work, connect to a decoy port **from a machine that is not whitelisted** and
that you can afford to have banned, then check `tarpit-pro attacks list` and
`tarpit-pro bans list` on the server.

## 4. Command reference

```
tarpit-pro [-v|--verbose]
├── init [--local | --code <CODE>] [--whitelist <list>] [--no-start]
├── activate <code> [--no-start]
├── deactivate
├── start [-f] [--no-root] [--observe] [--honeycollector] [--capture <size>]
├── stop
├── status
├── install
├── uninstall
├── service start | stop | restart | status
├── logs [-n <lines>] [-f]
├── ports (alias: port) list | add | remove | profile | scan | add-defaults
├── config show | set | reset | path
├── whitelist add | list | remove
├── bans list | unban
├── attacks list | show | export
├── fleet list | bans | info | sync            linked, paid tiers
├── threats list | sync | status              linked, paid tiers
├── cve list | update | status
├── ai status | recommend | ban               linked, Pro tier
├── web enable | disable | status | arm | learn | off | snippet
│       allow | exceptions | unallow | deny | denies | undeny
│                                             Pro and standalone
├── upgrade [-f] [-c]
├── version
├── completion bash | zsh | fish | powershell
└── help
```

The global flag `-v, --verbose` is accepted by every command. Errors are printed as a
single `Error: ...` line.

### 4.1 Setup

#### `init`

Set the server up standalone or linked to an account.

| Flag | Meaning |
|---|---|
| `--local` | Standalone: no account, cloud sync off, tier `local` |
| `-c, --code <code>` | Registration code from the dashboard, for example `ABCD-1234-EFGH` |
| `-t, --token <code>` | Alias for `--code` |
| `-w, --whitelist <list>` | Addresses you manage the server from, comma separated, CIDR allowed; added to the local whitelist before anything else |
| `--no-start` | Do not start the agent afterwards |

```
sudo tarpit-pro init --local --whitelist 203.0.113.7,198.51.100.0/24
sudo tarpit-pro init --code ABCD-1234-EFGH -w 203.0.113.7
sudo tarpit-pro init --local --no-start
```

Behaviour:

- `--local` and `--code` cannot be combined; one of them is required.
- With `--local` and without `--no-start`, `init` fails with `no management address is
  whitelisted` when the local whitelist holds no non-loopback address and observe mode is
  off.
- `--local` on a server that is already linked fails and tells you to run `deactivate`.
  It keeps the rest of an existing `config.yaml` and sets `cloud.disabled: true` and
  `license.tier: local`.
- `--code` checks on Linux that `iptables` or `nft` is installed, detects the public
  address through public echo services (see [12.5](#125-outbound-connections)), then
  exchanges the code over a TLS WebSocket with the regional receivers
  `receiver-eu02.tarpit.pro`, `receiver-us-east.tarpit.pro` and `receiver-asia.tarpit.pro`,
  in that order, until one answers. The returned secret is written to `secret` (mode
  0600); the tier, API URL and receiver URL go into `config.yaml`.
- Afterwards, if a service is installed it is restarted. Otherwise on Windows you are told
  to run `install`, and on Linux and macOS the agent starts in the foreground.

#### `activate <code>`

Same as `init --code <code>`; also relinks a server that was deactivated or set up with
`--local`. Accepts `--no-start`. It has no `--whitelist` flag: whitelist with
`whitelist add` first.

```
sudo tarpit-pro activate ABCD-1234-EFGH
```

#### `deactivate`

Unlink the server: set `cloud.disabled: true` and tier `local` in `config.yaml`, then delete
the `secret` file. If the service is running it is restarted in local-only mode. If an
agent runs outside the service manager you are told to restart it. The server stays in
the dashboard as offline until you remove it there.

```
sudo tarpit-pro deactivate
```

### 4.2 Running

#### `start`

Run the agent in this process. It stays in the foreground on every platform (the service
manager runs exactly this command). Stop it with Ctrl+C or SIGTERM; the agent then closes
its listeners, saves the ban cache and closes the database.

| Flag | Meaning |
|---|---|
| `-f, --foreground` | Accepted; the agent runs in the foreground either way |
| `--no-root` | Allow running without root for testing; ports below 1024 fail to bind and bans cannot be applied |
| `--observe` | Never change this server's firewall (remembered in `config.yaml`; `--observe=false` turns it off) |
| `--honeycollector` | Keep the firewall open except for flooders (remembered; `--honeycollector=false` turns it off) |
| `--capture <size>` | Per-attack payload limit such as `13K`, `512K` or `1M`; `default` resets it (remembered as `capture.limit`) |

Hidden flags kept for old scripts: `-d, --daemon` (accepted and ignored) and `--fg` (alias
for `--foreground`).

Before opening any port, `start`:

1. checks its own release signature: an unsigned build starts with a warning, a signed
   binary whose signature does not verify is refused as tampered;
2. requires a stored secret, unless the configuration is standalone;
3. requires a non-loopback entry on the local whitelist, unless observe mode is on;
4. requires root (Unix) unless `--no-root`, and on Linux `iptables` or `nft`;
5. writes its PID to `tarpit-pro.pid`.

```
sudo tarpit-pro start
sudo tarpit-pro start --observe
sudo tarpit-pro start --capture 1M
```

Do not run `start` by hand while the service is running; both would compete for the same
ports.

#### `stop`

If the service manager reports the agent running, `stop` asks the service manager to stop
it (requires root or Administrator), because signalling the process directly would only
make systemd, launchd or the Windows recovery actions start it again. Otherwise it sends
SIGTERM to the PID in `tarpit-pro.pid`, or to a process found with
`pgrep -f "tarpit-pro start"` when the PID file is missing.

#### `status`

Shows running state and PID, tier, profile, port count, tarpit setting, API URL or "Cloud:
off" and the service state. Reports `Not initialized` when the server is neither linked
nor standalone. The port count is computed from the configuration, not from the ports the
running agent actually bound.

#### `install`

Copy the running binary to the service location, move the configuration to the
machine-wide directory and register the service. If the server is already set up the
service is started (or restarted when it was running); otherwise it is registered and left
stopped. Safe to repeat; a repeated `install` updates the registration in place.

| Platform | Binary | Service |
|---|---|---|
| Linux | `/usr/local/bin/tarpit-pro` | `/etc/systemd/system/tarpit-pro.service` |
| macOS | `/usr/local/bin/tarpit-pro` | `/Library/LaunchDaemons/pro.tarpit.agent.plist` |
| Windows | `%ProgramFiles%\TarPit.pro\tarpit-pro.exe` | SCM service `tarpit-pro` |

When a configuration exists only in a per-user directory (for example
`/root/.config/tarpit-pro` from an `init` run before `/etc/tarpit-pro` existed), `install`
copies it to the machine-wide directory. If the machine-wide directory already has a
`config.yaml` or `secret`, it is kept and the per-user copy is ignored with a warning.

On Linux, `install` requires systemd as PID 1 (`systemctl` on the PATH and
`/run/systemd/system` present). On other init systems, run `tarpit-pro start` from your
own init system.

#### `uninstall`

Stop the service and remove its registration. The binary, configuration, attack database
and ban rules stay in place; the web maze's redirect is removed, because nothing would
answer on its ports. See [14](#14-uninstall) for full removal.

#### `service start | stop | restart | status`

Control the installed service. `start` and `restart` refuse when the server is not set up.
All but `status` require root or Administrator. `status` shows whether the service is
installed, running (with PID), whether it starts at boot, its state and the command to view
its log.

```
sudo tarpit-pro service restart
tarpit-pro service status
```

#### `logs`

| Flag | Default | Meaning |
|---|---|---|
| `-n, --lines <n>` | 50 | Lines of history to show |
| `-f, --follow` | true | Keep following; use `--follow=false` to print and exit |

On Linux it runs `journalctl -u tarpit-pro --no-pager -n <n> [-f]`, so it shows the systemd
service only. On macOS it tails `/var/log/tarpit-pro/agent.log` if that file exists and
otherwise runs `log stream --predicate 'process == "tarpit-pro"'`; see [10.3](#103-logs) for
where the LaunchDaemon actually writes. On Windows it is not supported.

#### `version`

Prints the agent version, the Go version and the OS and architecture.

#### `upgrade`

| Flag | Meaning |
|---|---|
| `-c, --check` | Only report whether a newer version exists |
| `-f, --force` | Reinstall even if already on the latest version |

Fetches the latest version number from `https://api.tarpit.pro/v1/agent/version`, downloads
the official signed release from `https://releases.tarpit.pro`, verifies its signature and
signed version and replaces the running binary. It does not restart the service; it prints
the restart command. A build without the CA public key refuses to upgrade. **An upgrade
replaces a source build with the official release build.** See [11.4](#114-upgrades).

#### `verify` (hidden)

Checks the signature embedded in the running binary. Used by the installers. Exit codes:
`0` valid, `1` invalid or tampered, `2` not signed (development or source build).

#### `completion <shell>`

Generates a completion script for bash, zsh, fish or PowerShell. Standard cobra command;
see `tarpit-pro completion <shell> --help`.

### 4.3 Ports

All `ports` commands edit `config.yaml`. The running agent does not reload them; restart it
(`sudo tarpit-pro service restart`).

| Command | Effect |
|---|---|
| `ports list` | Profile, active ports with service name and origin (minimal, standard, full or custom), custom and excluded lists |
| `ports add <port>` | Add to `ports.custom` and remove from `ports.exclude` |
| `ports remove <port>` | Remove from `ports.custom`; if the profile contains it, add it to `ports.exclude` |
| `ports profile <minimal\|standard\|full>` | Switch profile and clear `ports.exclude`; custom ports stay |
| `ports scan [-p <profile>]` | Test-bind every port of a profile and report which are free |
| `ports add-defaults` | Bring back every profile port: clears `ports.exclude`, turns a `custom` profile back into `standard`, keeps added ports |

```
sudo tarpit-pro ports profile full
sudo tarpit-pro ports remove 3306
sudo tarpit-pro ports add 2323
sudo tarpit-pro ports scan -p full
```

Port numbers must be 1 to 65535. See [6](#6-ports) for the lists and for conflicts.

### 4.4 Configuration

| Command | Effect |
|---|---|
| `config show` | Print the configuration as YAML (defaults if no file exists) |
| `config set <key> <value>` | Set one key; see [5.3](#53-keys-accepted-by-config-set) |
| `config reset` | Restore the default settings, keeping the standalone or linked setup |
| `config path` | Print the path of `config.yaml` |

`config reset` keeps `cloud` and `license` (standalone or linked, the tier and the platform
addresses), so the server stays set up the way it was. Use `deactivate` and `activate` to
change those.

### 4.5 Whitelist

| Command | Effect |
|---|---|
| `whitelist add <list>... [-r <reason>]` | Add addresses or CIDR ranges; comma separated and/or several arguments |
| `whitelist list` | This server's entries, plus the dashboard's entries when linked |
| `whitelist remove <ip\|cidr>` (aliases `rm`, `delete`) | Remove one entry |

```
sudo tarpit-pro whitelist add 203.0.113.7,198.51.100.0/24 --reason "Home and office"
sudo tarpit-pro whitelist add 203.0.113.7 2001:db8:10::/48
sudo tarpit-pro whitelist list
sudo tarpit-pro whitelist rm 198.51.100.0/24
```

- Every entry is validated before anything is saved. One invalid entry fails the whole
  command and nothing is written.
- Entries are normalised: `10.1.2.3/8` is stored as `10.0.0.0/8`, a /32 or /128 as a
  bare address. A `/0` is refused, because it would disable banning.
- The change is picked up by the running agent immediately on Linux and macOS (the CLI
  sends SIGHUP) and within 10 seconds on Windows. Adding an address that is currently
  banned lifts the ban.
- Removing the last non-loopback entry is allowed, but on a standalone server the next
  start (including a service restart or a reboot) then fails with `no management address
  is whitelisted`.

### 4.6 Bans

| Command | Effect |
|---|---|
| `bans list` | Addresses currently in the firewall backend (nftables sets, the iptables chain, the pf table, the Windows rules) |
| `bans unban <ip>` | Remove the firewall entry and tell the running agent to forget the ban |

```
sudo tarpit-pro bans list
sudo tarpit-pro bans unban 192.0.2.10
```

`bans unban` compares the address against the list exactly as `bans list` prints it and
fails with `<ip> is not banned` otherwise. It removes the rule itself, then appends the
address to `unban-requests` in the configuration directory so the agent drops it from its
ban cache (otherwise the next start would restore it). The agent applies the queue on
SIGHUP, every 10 seconds and at start. An address that attacks again is banned again;
whitelist it if it should never be banned.

### 4.7 Attacks

| Command | Effect |
|---|---|
| `attacks list [-n <limit>] [--ip <addr>] [--all] [--local]` | Recent attacks |
| `attacks show <id>` | One attack from local storage in detail |
| `attacks export [--format json\|csv] [-o <file>] [--since <duration>]` | Export local storage |

`attacks list` reads local storage when `--local` is given, when the server is standalone
or when it is on the free tier. On a linked paid tier it asks the platform for this
server's attacks (`--all` for every server in the account, `--ip` to filter by source) and
falls back to local storage if the platform is unreachable. `-n` defaults to 20; values
above 100 or below 1 are replaced by 20. `--ip` and `--all` only apply to the platform
query.

The local listing prints the first 8 characters of each attack ID, which `attacks show`
accepts as a prefix.

```
tarpit-pro attacks list --local -n 50
tarpit-pro attacks show 3f2a9c1e
tarpit-pro attacks export --since 24h --format csv -o attacks.csv
```

See [9](#9-attack-data) for what is stored and exported.

### 4.8 Commands for linked servers

These need a linked server (a stored secret) and talk to the platform.

| Command | Tier | Effect |
|---|---|---|
| `fleet list` | paid | Agents in the account |
| `fleet info <id\|hostname>` | paid | One agent; ID prefix or hostname |
| `fleet bans` | paid | Account-wide fleet bans |
| `fleet sync` | paid | Fetch fleet bans and apply them to this server's firewall now |
| `threats list [-n 50] [-s <min-score>]` | paid | Global threat feed entries |
| `threats sync` | paid | Fetch the threat feed and apply entries with confidence at least 0.7 and score at least 50 as 7 day bans |
| `threats status` | paid | Last sync time and count |
| `ai status` | Pro | AI model information and last analysis |
| `ai recommend` | Pro | Addresses recommended for permanent ban |
| `ai ban --apply (--all \| --ip <addr>)` | Pro | Apply recommended permanent (365 day) bans |
| `cve update` | paid | Download CVE signatures to `cve_signatures.json` |

`cve list [-s <severity>] [-n 50]` and `cve status` read the locally cached signatures and
work in every state. In this edition the running agent does not load the signatures for
live matching.

The running agent already applies fleet bans and the threat feed on its own (fleet bans
every 5 minutes and on every push, the threat feed every 6 hours), so the `sync` commands
are only needed to force an immediate pass.

### 4.9 Web tripwire

| Command | Effect |
|---|---|
| `web enable [--log <path>]... [--learn-days <n>] [--maze]` | Turn the tripwire on, optionally naming the logs |
| `web disable` | Turn the tripwire and the maze off, and keep them off |
| `web status` | Each family's level, confidence and detections |
| `web arm <family\|all> [--level local\|everywhere] [--force]` | Start banning on a family's detections; `arm maze` switches the maze on |
| `web learn <family\|all> [--reset]` | Back to learning; `all --reset` forgets everything learned |
| `web off <family\|all>` | No detections from a family; `off maze` switches the maze off |
| `web snippet` | robots.txt lines and hidden links for the trap paths |
| `web allow <path> [--prefix] [--family <f>] [--status <code>] [--note <text>]` | Teach that requests to a path are normal |
| `web exceptions`, `web unallow <id>` | List and remove exceptions |
| `web deny <path> [--prefix] [--status <code>] [--note <text>]` | Ban requests to a path at once, everywhere |
| `web denies`, `web undeny <id>` | List and remove deny rules |

See [8](#8-web-tripwire).

## 5. Configuration file

### 5.1 Location

All state lives in one directory:

| OS | Directory |
|---|---|
| Linux and other Unix | `/etc/tarpit-pro` if it exists, else `$XDG_CONFIG_HOME/tarpit-pro`, else `~/.config/tarpit-pro` |
| macOS | `/etc/tarpit-pro` if it exists, else `~/Library/Application Support/tarpit-pro` |
| Windows | `%ProgramData%\tarpit-pro` (an older `%APPDATA%\tarpit-pro\config.yaml` is still used until `install` moves it) |

`tarpit-pro config path` prints the file in use. `install` and the official installers
create `/etc/tarpit-pro`, after which every user resolves the same directory. The directory
is created with mode 0700 and secret files with 0600; on Windows a newly created directory
gets an ACL that admits only SYSTEM and Administrators.

Changes to `config.yaml`, by `config set`, `ports` or a text editor, take effect at the
next start. Restart with `sudo tarpit-pro service restart`. The whitelist and unbans are
the only changes applied to a running agent, along with the `web` settings
([8.7](#87-keys)).

### 5.2 Keys

A field missing from the file is read as zero; for the `capture` keys zero means the
built-in default. Durations use Go syntax (`1.5s`, `5m`, `24h`, `168h`); there is no
`d` unit.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `hostname` | string | empty | Hostname reported when registering with the platform; empty uses the system hostname |
| `ports.profile` | string | `standard` | `minimal`, `standard`, `full` or `custom` |
| `ports.custom` | list of int | `[]` | Added to the profile; with `custom`, the complete list |
| `ports.exclude` | list of int | `[]` | Removed from the profile (ignored with `custom`) |
| `ports.modes` | map port to `{mode, persona}` | none | Per-port mode: `tarpit` (default) or `collector`, optional emulator name; see [6.4](#64-tarpit-and-collector-ports) |
| `tarpit.enabled` | bool | `true` | Hold connections after capture |
| `tarpit.delay` | duration | `3s` | Interval between single-byte reads while holding; `0` disables the tarpit |
| `tarpit.max_response_bytes` | int | `1024` | Kept in the file and passed through, but not used by this edition |
| `capture.idle_timeout` | duration | `1.5s` | End the capture phase after the client has been silent this long |
| `capture.max_bytes` | int | `16384` | Per-connection payload kept in memory, clamped to 16384..1048576 |
| `capture.budget_bytes` | int | `67108864` (64 MiB) | Memory shared by all connections for capture above 16 KiB each |
| `capture.limit` | int (bytes) | `0` (unset) | Your own per-attack limit, set by `start --capture` or `config set capture.limit`; overrides `capture.max_bytes` up to 1 MiB in memory |
| `ban.duration` | duration | `24h` | Duration of a local ban |
| `ban.backend` | string | empty | Linux only: `nftables`, `iptables` or `fail2ban`; empty picks nftables when `nft` runs, else iptables |
| `logging.level` | string | `info` | Accepted (`debug`, `info`, `warn`, `error`) but not read by the agent in this edition |
| `logging.file` | string | empty | Append the agent log to this file instead of standard error |
| `cloud.api_url` | string | `https://api.tarpit.pro` | Platform API; also the source of the protected address list |
| `cloud.receiver_url` | string | empty | Receiver assigned at registration |
| `cloud.disabled` | bool | `false` | Standalone: no credentials, no platform connection; set by `init --local` and `deactivate` |
| `license.tier` | string | `free` | `local` (standalone), `free`, `starter`/`basic` or `pro`; written by `init` |
| `service.hostname` | string | empty | The single host name every emulator claims; empty keeps a random one |
| `honeycollector` | bool | `false` | Honey collector mode, see [7.9](#79-honey-collector-mode) |
| `observe` | bool | `false` | Observe mode, see [7.8](#78-observe-mode) |

Do not edit `license.tier` or `cloud.*` by hand on a linked server; `init`, `activate` and
`deactivate` manage them. On a linked server the platform can also change the port set,
which the agent writes back to `config.yaml`.

Example standalone configuration with two collector ports:

```yaml
ports:
  profile: standard
  custom: [2323]
  exclude: [3306]
  modes:
    2222:
      mode: collector
      persona: ssh
    2323:
      mode: collector
tarpit:
  enabled: true
  delay: 3s
capture:
  limit: 1048576
ban:
  duration: 48h
cloud:
  api_url: https://api.tarpit.pro
  disabled: true
license:
  tier: local
```

### 5.3 Keys accepted by `config set`

Key names are case-insensitive.

| Key | Accepted value |
|---|---|
| `tarpit.enabled` | `true` or `false` |
| `tarpit.delay` | Go duration |
| `tarpit.max_response_bytes` | integer |
| `capture.idle_timeout` | Go duration greater than zero |
| `capture.max_bytes` | positive integer, clamped to 16384..1048576 |
| `capture.budget_bytes` | positive integer |
| `capture.limit` | size in bytes with an optional binary unit `K`/`M`/`G`/`T` (and optional `B` or `iB`); `default` or `0` unsets it |
| `honeycollector` | boolean (`true`, `false`, `1`, `0`) |
| `observe` | boolean |
| `ban.duration` | Go duration (`48h`, `168h`; `7d` is rejected) |
| `logging.level` | `debug`, `info`, `warn` or `error` |
| `logging.file` | path |
| `service.hostname` | host name (lower-cased; not listed in `--help`) |

Anything else, including `ports.*`, `ban.backend`, `hostname` and `cloud.*`, is set with
the `ports` commands or by editing `config.yaml`.

```
sudo tarpit-pro config set ban.duration 168h
sudo tarpit-pro config set tarpit.delay 5s
sudo tarpit-pro config set capture.limit 512K
sudo tarpit-pro service restart
```

### 5.4 Other files in the directory

| File | Purpose |
|---|---|
| `config.yaml` | Configuration |
| `secret` | Platform credential of a linked server (0600) |
| `whitelist.json` | This server's local whitelist |
| `unban-requests` | Queue of addresses lifted with `bans unban` |
| `tarpit-pro.pid` | PID of the running agent |
| `state.json` | Runtime state |
| `command-nonces.json` | Nonces of executed platform commands, so a replay is refused after a restart |
| `cve_signatures.json` | CVE signatures from `cve update` |
| `threat_feed_status.json` | Last `threats sync` |
| `data/attacks.db` | Local attack database (SQLite) |
| `data/bans.json` | Ban cache, restored at start |
| `data/protected_ips.json` | Cached list of TarPit.pro infrastructure addresses |
| `data/payloads/` | Spill directory for captures larger than what one record carries |
| `data/webguard-state.json` | Web tripwire: family levels and what it learned about the site |
| `data/webguard-status.json` | Web tripwire: live status for `web status` |
| `data/webguard-unbans.json` | Web tripwire: deny rule unbans not yet acknowledged by the platform |
| `data/maze_site.json`, `data/maze_tls.pem` | The maze's made-up site and its certificate |
| `data/maze_bait.key`, `data/maze_bait_index.json` | The key bait is derived from, and the bait handed out |
| `logs/tarpit-pro.log` | Windows service log when `logging.file` is empty |

### 5.5 Environment variables

| Variable | Effect |
|---|---|
| `TARPIT_DEBUG=1` | Log every platform request, response and stream message, payloads included, plus per-attack debug lines. Authorization and cookie headers are redacted, message bodies are not |
| `XDG_CONFIG_HOME` | Per-user configuration location on Linux when `/etc/tarpit-pro` does not exist |

## 6. Ports

### 6.1 Profiles

Ports are opened on TCP, IPv4 and IPv6, on all addresses.

**minimal** (10 ports): 22, 23, 80, 443, 3306, 3389, 5432, 6379, 8080, 27017

**standard** (30 ports, the default): 21, 22, 23, 25, 80, 110, 143, 443, 445, 465, 587, 993,
995, 1433, 1521, 2222, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 9300, 11211, 27017,
27018, 50000, 50070

**full** (91 ports): 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
465, 500, 512, 513, 514, 515, 523, 587, 636, 873, 993, 995, 1080, 1099, 1194, 1433, 1434,
1521, 1723, 1883, 2049, 2181, 2222, 2375, 2376, 3000, 3268, 3306, 3389, 3690, 4443, 4444,
4505, 4506, 5000, 5432, 5555, 5672, 5900, 5984, 6000, 6379, 6443, 6666, 6667, 7001, 7002,
8000, 8008, 8080, 8081, 8443, 8888, 9000, 9001, 9042, 9090, 9200, 9300, 9418, 9999, 10000,
10250, 10255, 11211, 11214, 11215, 15672, 27017, 27018, 27019, 28017, 50000, 50070, 50075,
61616

**custom**: exactly `ports.custom`. Set it by editing `config.yaml`; `ports profile` only
accepts the three built-in profiles.

The active set is the profile, plus `ports.custom`, minus `ports.exclude`.

### 6.2 Adding, removing and excluding

```
sudo tarpit-pro ports add 2323          # adds to ports.custom
sudo tarpit-pro ports remove 3306       # profile port: goes to ports.exclude
sudo tarpit-pro ports add 3306          # takes it out of ports.exclude again
sudo tarpit-pro ports add-defaults      # undo every exclusion
sudo tarpit-pro service restart
```

### 6.3 Conflicts with real services

**Never put a decoy on a port you serve.** The customer filter only holds if no legitimate
client ever connects to a decoy.

- A port held by a real service fails to bind and is reported
  (`Warning: Failed to listen on port P`); the agent never takes over a port and does not
  use `SO_REUSEPORT`. The agent starts as long as at least one port binds.
- The agent binds IPv4 and IPv6 separately and keeps the port if either succeeds. If a
  real service listens on only one family (for example sshd on `0.0.0.0:22` only), the
  decoy takes the other family, and legitimate clients arriving over that family are
  treated as attackers. Remove such ports with `ports remove`.
- A port your service will only open later (a service that starts after the agent) is
  taken by the decoy first. Remove it from the set.
- If you run a real UDP service (a DNS resolver on 53, for example), remove the same port
  number from the TCP decoys, since its clients may fall back to TCP.

`tarpit-pro ports scan` test-binds every port of a profile and reports which are free. It
is stricter than the agent (a conflict on either family marks the port in use). Run it as
root: without privilege, ports below 1024 show as in use.

### 6.4 Tarpit and collector ports

By default every port is a **tarpit** port: the agent sends a static banner for the port,
reads what the client sends until it has been silent for `capture.idle_timeout`, then with
the tarpit on reads one byte per `tarpit.delay` until the connection's two minute limit.
A client that sends nothing is held for the same window with the tarpit on, or 30 seconds
with it off.

A port set to **collector** mode in `ports.modes` is handed to a protocol emulator, which
negotiates the protocol, accepts logins after a few attempts, answers commands from fixed
tables and records credentials, commands, requested URLs and uploaded files. If no
emulator serves the port, it falls back to the tarpit path. A collector port whose emulator
speaks UDP also opens a UDP socket on that port. There is no CLI command for modes; edit
`config.yaml` and restart.

```yaml
ports:
  modes:
    22:
      mode: collector          # default emulator for the port (ssh)
    8081:
      mode: collector
      persona: http            # emulator chosen by name
```

The emulator is chosen by `persona`, or by the port's default when `persona` is empty:

| Emulator (`persona`) | Default ports |
|---|---|
| `ssh` | 22, 2222 (TCP) |
| `telnet` | 23, 2323 |
| `ftp` | 21 |
| `smtp` | 25, 587 |
| `smtps` | 465 |
| `pop3`, `pop3s` | 110, 995 |
| `imap`, `imaps` | 143, 993 |
| `http` | 80, 8080, 8000, 8888 |
| `https` | 443, 8443 |
| `smb` | 445 |
| `rdp` | 3389 |
| `vnc` | 5900 |
| `mysql` | 3306 |
| `mssql` | 1433 |
| `postgres` | 5432 |
| `redis` | 6379 |
| `mongodb` | 27017 |
| `mqtt`, `mqtts` | 1883, 8883 |
| `sip` | 5060, 5061 (TCP); 5060 (UDP) |
| `ipmi` | 623 (UDP) |
| `openslp` | 427 (UDP) |
| `adb` | 5555 |
| `rsync` | 873 |
| `activemq` | 61616 |
| `java_rmi` | 1099 |
| `weblogic_t3` | 7001 |

A port must also be in the active port set to be opened; ports such as 2323, 623, 427, 5060
or 8883 are not in any profile, so add them with `ports add`. The UDP side opens only after
the TCP listener on that port has bound.

A UDP source that never answers the emulator's challenge is recorded with an unverified
source and never banned, because its address could be forged.

The commercial build adds further device and application emulators and a full userland
behind SSH and Telnet; this edition answers a small set of shell commands and records the
rest.

## 7. Banning

### 7.1 Backends

| OS | Backend | What a ban is |
|---|---|---|
| Linux | nftables (default when `nft --version` runs) | Element with a timeout in set `banned` (IPv4) or `banned6` (IPv6) of table `inet tarpit-pro`; chain `input` hooked at priority -150 drops it |
| Linux | iptables (fallback, or `ban.backend: iptables`) | `-s <addr> -j DROP` rule with a `tarpit-pro:` comment in chain `TARPIT-PRO` of iptables and ip6tables, jumped to from position 1 of `INPUT`; uses `iptables-legacy` when the system iptables is the nf_tables variant and the legacy binary exists |
| Linux | fail2ban (`ban.backend: fail2ban`) | Not functional in this edition, see [13.8](#138-fail2ban-backend) |
| macOS | pf | Address in table `<tarpit_banned>` in anchor `tarpit-pro` (file `/etc/pf.anchors/tarpit-pro`) with one `block drop in quick` rule |
| Windows | Windows Defender Firewall | Rule pair `TarPitPro-Block-<addr>` (inbound) and `TarPitPro-Block-<addr>-out` (outbound) via `netsh advfirewall` |
| other | none | Bans are only logged |

`ban.backend` applies on Linux only. A ban drops all traffic from the address, not only the
decoy port.

### 7.2 Durations and expiry

| Ban | Duration |
|---|---|
| Local detection | `ban.duration` (24 hours by default) |
| Honey collector flood ban | 24 hours |
| Fleet ban (linked) | The remaining lifetime the platform reports, so it ends at the same moment on every server |
| Threat feed (linked) | 7 days |
| Permanent (linked, platform or `ai ban`) | 365 days |

nftables removes expired set elements itself. For iptables, pf and Windows the agent checks
its ban cache once a minute and removes expired rules. Rules on those backends stay in the
firewall while the agent is not running and are removed after it starts again.

### 7.3 Persistence across restart and reboot

Every ban is recorded in `data/bans.json` with its expiry. The file is written at most once
a minute, at shutdown and after unbans. At start the agent re-applies every unexpired entry
with the time it has left, before opening the decoy ports (on Windows the restore runs in
the background because each `netsh` call takes seconds). nftables, iptables and pf entries
do not survive a reboot on their own; the restore puts them back. Windows rules persist
across reboots.

Stopping the agent does not remove its bans.

### 7.4 Unbanning

- `sudo tarpit-pro bans unban <ip>`: removes the rule and the cache entry.
- `sudo tarpit-pro whitelist add <ip>`: lifts any current ban and prevents future ones.
- Linked: unban from the dashboard; the command reaches the agent signed.

### 7.5 Addresses that are never banned

Every path that creates a rule (local detection, fleet bans, restored bans, flood bans)
goes through the same checks:

- **Loopback** (127.0.0.0/8 and ::1).
- **TarPit.pro infrastructure.** The list is fetched without credentials from
  `<cloud.api_url>/v1/agent/infrastructure`, cached in `data/protected_ips.json` and
  refreshed in the background at each start. On first start, with no cache, the agent
  fetches it before continuing; if that fails a small list compiled into the binary
  applies. This happens in standalone mode as well.
- **The whitelist**: this server's local list plus, when linked, the dashboard's list.

Only addresses are banned: the agent accepts one unicast IPv4 or IPv6 address and refuses
ranges, the unspecified address, multicast, broadcast and keywords.

### 7.6 Whitelist

The local whitelist (`whitelist.json`) belongs to this server and works without an account.
Connections from whitelisted sources are not recorded at all, and those addresses are never
banned, whatever the source of the ban. 127.0.0.1 and ::1 are always on it.

Linked servers also apply the dashboard whitelist, fetched at connect and replaced on every
update. Bans on addresses that appear in the dashboard whitelist are lifted at the next
start. Only the local whitelist counts for the start requirement.

### 7.7 Start requirement

On a standalone server, `start` (and so the service) and `init --local` without
`--no-start` refuse to run unless `whitelist.json` holds at least one entry that is not
loopback, printing:

```
Error: no management address is whitelisted
```

together with instructions and, when it can tell, `You are connected from <ip>` (from
`SSH_CONNECTION`, `SSH_CLIENT` or `who -m`). Observe mode is exempt because it never
touches the firewall. Honey collector mode is not exempt, since it still bans flooders.

### 7.8 Observe mode

```
sudo tarpit-pro start --observe          # or: config set observe true
```

The agent never changes this server's firewall. Attacks are still recorded (with
`was_banned` false). Linked, every ban decision is reported so the attacker is banned on
your other servers. Standalone, observe mode records only. Fleet bans and the threat feed
are ignored in this mode. Use it on hosts under strict change control, or to evaluate the
agent before letting it ban.

### 7.9 Honey collector mode

```
sudo tarpit-pro start --honeycollector   # or: config set honeycollector true
```

The firewall stays open so attackers come back with their full tooling. At start, existing
bans are cleared except earlier flood bans. A source is banned locally for 24 hours only
when it floods: more than 60 sessions in 10 minutes, or more than 10 identical sessions in
an hour (IPv6 counted per /64). Linked, each source is reported to the fleet at most once
per ban period. Fleet bans and the threat feed are ignored. With `capture.limit` set, the
limit also caps what one emulator session may keep. If both `observe` and
`honeycollector` are set, honey collector behaviour applies.

Honey collector mode is server-wide; collector ports ([6.4](#64-tarpit-and-collector-ports))
are a separate, per-port setting.

### 7.10 Payload capture size

`--capture <size>` (or `config set capture.limit`) sets your own per-attack limit and is
remembered. In memory and in the attack record the agent keeps at most 1 MiB per connection;
a larger limit writes the rest of the stream to `data/payloads/`. On a linked server whose
tier keeps payloads those files are uploaded and deleted once the platform confirms them.
**Standalone there is nowhere to upload, so spilled files are deleted at once: the useful
maximum on a standalone server is 1M.** `--capture default` returns to the default (16 KiB
per connection).

## 8. Web tripwire

The decoy ports catch attackers on services the server never offered. Ports 80 and 443 are
usually taken by your real website, so no decoy can sit there. The web tripwire covers them
from the side: it follows your web server's access logs and treats requests no real visitor
makes as an attack. It only reads the logs, so it is never in your visitors' path and
cannot slow down or break a page.

It is included on Pro and standalone servers, and runs on honey collectors. It is not
available on Windows.

### 8.1 Switching it on

On an entitled server the tripwire switches itself on, in learning, as soon as an access
log is found. Nothing is banned until you arm a family. To turn it on yourself, or to name
the logs:

```
sudo tarpit-pro web enable                                   # auto-detect
sudo tarpit-pro web enable --log /var/www/site/logs/access.log
sudo tarpit-pro web disable                                  # off, and kept off
```

Auto-detection looks at `/var/log/nginx/access.log`, `/var/log/apache2/access.log` and
`/var/log/httpd/access_log`, and for Traefik at `/data/coolify/proxy/access.log` (Coolify)
and `/var/log/traefik/access.log`. In Coolify the log exists once Traffic analytics is on for
the server; the tripwire picks it up within minutes. A log must be in the nginx or Apache
`combined` or `common` format with the client address first, or Traefik's JSON format; a log written with host name lookups on is skipped,
because nothing can be banned for a name. Rotation by rename and by truncation is
followed.

`web disable` is remembered: the tripwire will not switch itself back on, and a change
made earlier in the dashboard cannot either. What it learned is kept for the next
`web enable`.

### 8.2 Families and levels

Detections are grouped into families, each set separately:

| Family | Catches |
|---|---|
| `secret_files` | `.env`, `.git`, `.aws`, key files, backups and dumps |
| `traversal` | `../` path traversal |
| `exploits` | Exploit URLs and injection payloads |
| `webshells` | Requests for known webshells |
| `admin_panels` | Admin panels this site does not run |
| `scanner_tools` | Scanner user agents (sqlmap, nuclei and the like) |
| `burst` | A burst of missing pages from one address (default 20 distinct misses in 60 seconds) |
| `traps` | The hidden links and robots.txt traps, see [8.4](#84-trap-links) |
| `maze` | Banned addresses returning on 80 and 443, see [8.6](#86-the-maze) |

Each log family has a level:

| Level | Effect |
|---|---|
| `learning` | Record what it would have caught, ban nothing |
| `local` | Ban on this server only, for 24 hours, and tell nobody |
| `everywhere` | Ban for `ban.duration` and report, so a linked account's other servers block it too |
| `off` | No detections at all |

All families start in learning. The tripwire learns which paths your site really serves,
and most rules stay quiet on those: a WordPress site that serves `/wp-admin/` is never
"probed" for it. Secret files are the exception and fire on any path. CDN edges, the
proxies you declare and loopback or private addresses are never banned, and search engine
crawlers are verified by reverse and forward DNS before anything is held against them.

**Confidence** is how far a family's clean streak (no false alarm, nothing new about the
site) has come towards 7 days and 100 requests; the weaker of the two decides. `local`
needs 30%, `everywhere` needs 100%. A false alarm, an address that browses like a person
tripping a rule, restarts the streak and steps the family down one level by itself:
`everywhere` to `local`, `local` to `learning`.

```
tarpit-pro web status                              # families, confidence, detections
sudo tarpit-pro web arm secret_files               # local
sudo tarpit-pro web arm secret_files --level everywhere
sudo tarpit-pro web arm all                        # every log family, not the maze
sudo tarpit-pro web arm burst --force              # below the confidence the level needs
sudo tarpit-pro web learn burst                    # back to learning
sudo tarpit-pro web learn all --reset              # forget everything learned
sudo tarpit-pro web off traversal
```

Learning detections are stored like any attack (`attacks list`), with an attack type
starting `web-learn:`; local ones start `web-local:` and armed ones `web:`. They pass the
whitelist like any attack, so a whitelisted address is never recorded or banned.

Commercial vulnerability scanners that companies run against their own sites under
contract (Qualys, Nessus and others) are recorded but not banned, unless
`web.ban_commercial_scanners` is set.

### 8.3 Exceptions and deny rules

When a learning detection is normal traffic for your site, teach it:

```
sudo tarpit-pro web allow /wp-admin/admin-ajax.php --family admin_panels --status 403
sudo tarpit-pro web allow /legacy/ --prefix --note "old app, still linked from mail"
tarpit-pro web exceptions
sudo tarpit-pro web unallow <id>
```

An exception without `--family` covers every family except `secret_files`, which must be
named, so one broad prefix cannot let `.env` probes through. `--status` limits it to one
response status.

A deny rule is the opposite: requests it matches are banned at once and everywhere,
whatever state the families are in.

```
sudo tarpit-pro web deny /old-admin/ --prefix --note "removed in 2024"
tarpit-pro web denies
sudo tarpit-pro web undeny <id>
```

A deny rule on `/` is refused. When a rule and an exception both cover a request, the one
with the longer path wins and a tie goes to the exception. Each deny rule has a watchdog:
if it bans three addresses that browse like people within an hour, it pauses itself and
lifts those bans, because it was drawn too wide. Removing a rule lifts every ban it made
and nothing else; on a linked server the rest of the fleet lifts them too, including
servers that were offline at the time. Up to 500 exceptions and 500 deny rules are kept.

### 8.4 Trap links

`web snippet` prints robots.txt `Disallow` lines for half of this server's trap paths and
a block of hidden links for the other half:

```
tarpit-pro web snippet
```

Add both to your site. The links are hidden from people (off screen, out of the tab order,
hidden from screen readers) but present for scrapers. Nobody follows a link they cannot see
or a path robots.txt forbids, so a request for one is a crawler ignoring the rules. A trap
path your site turns out to serve is ignored. SEO audit tools that crawl every link are
recognised and not banned.

### 8.5 Proxies and CDNs

Behind a reverse proxy or CDN the log shows the proxy's address, not the visitor's, and
banning it would cut off everyone behind it. Edges of the common CDNs (Cloudflare,
CloudFront, Fastly, Bunny and Sucuri) are built in. Declare your own proxies and load
balancers in `web.trusted_proxies` (addresses or CIDRs). A public address nobody declared
that looks like a proxy over several days is reported in `web status` as suspected: its
bans are withheld until you add it to `web.trusted_proxies`.

If your web server logs the proxy's address, configure it to log the real client (nginx
`real_ip_header` with `set_real_ip_from`, Apache `mod_remoteip`) so the tripwire can see
who sent each request. `web status` warns about this, naming the proxy, only when a
suspicious request came through something really in front of the site: a private address,
a trusted proxy or a CDN the site's own hostnames resolve to. A crawler or Worker on a CDN's
network reaching the server directly is a client, not a proxy. The warning clears seven
days after the last such request.

### 8.6 The maze

With the maze on, a banned address that comes back on TCP 80 or 443 is not dropped but
redirected to the agent's maze, a slow and endless file server made up for this install.
Every other port stays dropped. Listings are sent a few bytes a second, which holds a tool
for minutes per page. The files a scanner hopes for (`.env`, configuration backups) contain
bait: credentials derived from the requesting address. When those credentials turn up
later at any decoy port, from any address, the attack record names the address the bait
was made for (`bait_from`): two addresses, one actor.

```
sudo tarpit-pro web arm maze
sudo tarpit-pro web off maze
```

The maze needs Linux with the nftables backend, or the iptables backend with `ipset`
installed. It listens on ports 48080 and 48443 by default (`web.maze.http_port`,
`web.maze.https_port`) and is reached only through the redirect. When ufw or firewalld is
active the agent opens those two ports there and closes them again when the maze stops.
The listeners are bound before the redirect goes in, and the redirect is removed whenever
the maze stops, the agent stops or the service is uninstalled, so a banned address is
never sent to a port nothing answers on. CDN edges and trusted proxies are never
redirected. Observe servers and honey collectors never run the maze, because it works by
changing the firewall.

When the maze is switched on but not running, the agent log says why (not Linux, a server
that never changes its firewall, the maze ports could not be opened, the redirect could
not be added); a linked server also shows the reason in the dashboard. Banned addresses
are then dropped on 80 and 443 like on every other port.

### 8.7 Keys

All under `web` in `config.yaml`. `web enable`, `arm`, `learn`, `off`, `allow` and `deny`
write them; the others are set by editing the file. Changes reach a running agent on
SIGHUP (sent by every `web` command) or within 10 seconds.

| Key | Default | Meaning |
|---|---|---|
| `web.enabled` | `false` | Tripwire on; switched on automatically when a log is found |
| `web.disabled_by_operator` | `false` | Set by `web disable`; stops automatic enabling |
| `web.logs` | `[]` | Access logs to follow; empty auto-detects |
| `web.port` | `443` | Target port web detections are recorded under |
| `web.learn_days` | `7` | After this many days `web status` reminds you to review arming |
| `web.ready_days`, `web.ready_requests` | `7`, `100` | What 100% confidence means |
| `web.burst_threshold`, `web.burst_window` | `20`, `60s` | Distinct missing pages from one address that make a burst, and the window |
| `web.ban_commercial_scanners` | `false` | Ban authorised commercial scanners too |
| `web.trusted_proxies` | `[]` | Proxies and load balancers never to ban |
| `web.trap_paths` | generated | The trap paths behind `web snippet` |
| `web.exceptions`, `web.deny_rules` | `[]` | Written by `web allow` and `web deny` |
| `web.maze.enabled` | `false` | The maze |
| `web.maze.http_port`, `web.maze.https_port` | `48080`, `48443` | Maze listeners |

Family levels are not in `config.yaml`; they live in `data/webguard-state.json` with what
the tripwire has learned.

## 9. Attack data

### 9.1 What is stored locally

Each attack is one row in `data/attacks.db`: ID, time, source address and port, decoy port
and service, whether the source was banned, session duration and, depending on the tier,
the payload (hex and printable text), attack type, credentials, commands, exploit
indicators and captured files.

| Tier | Payload, type, credentials, commands, exploits, files |
|---|---|
| `local` (standalone) | kept |
| `free` (linked) | not kept: source, port, service, time and ban only |
| `starter` / `basic`, `pro` (linked) | kept |

CVE matching is reserved for `pro` and is not active in this edition, because the running
agent does not load signatures.

### 9.2 Retention and limits

The database is cleaned once an hour.

On a **standalone** server the local database is the only record, so it keeps attacks for
90 days and at most 100,000 rows, oldest dropped first.

On a **linked** server the platform holds the history, and the local copy is a delivery
buffer:

- rows the platform has acknowledged are deleted 7 days after the attack;
- rows never acknowledged are deleted after 24 hours;
- at most 50,000 unacknowledged rows are kept, oldest dropped first.

Export if you need history beyond those limits:

```
sudo tarpit-pro attacks export --since 24h -o /var/backups/tarpit-$(date +%F).json
```

Captures over 1 MiB, the attack channel (1000 records) and per-session limits are described
in [12.3](#123-resource-limits).

### 9.3 `attacks show`

Prints ID, time, source (marked `(unverified source)` for unproven UDP sources), target
port and service, type, banned, duration, username and password, commands, captured files
with size and SHA-256 plus the payload size. On tiers that keep payloads it also prints the
banner sent, the payload as text and as hex.

### 9.4 `attacks export`

Allowed on the `local` and `pro` tiers. Reads local storage only.

- Format: `--format`, else the extension of `-o`, else JSON.
- `--since` takes a Go duration (`24h`, `168h`).
- The output file is created with mode 0600.

JSON is an array of objects with the fields `id`, `timestamp` (UTC), `source_ip`,
`source_port`, `target_port`, `service`, `attack_type`, `was_banned`, `source_unverified`,
`duration_seconds`, `username`, `password`, `commands`, `payload_size`, `payload_ascii`,
`payload_hex` and `files` (name, size and hash; file contents are not exported).

CSV has the columns `id, timestamp, source_ip, source_port, target_port, service,
attack_type, was_banned, source_unverified, duration_seconds, username, password,
commands, payload_size, payload_hex`. Commands are joined with `; `. Cells beginning with
`=`, `+`, `-`, `@`, a tab or a carriage return are prefixed with `'` so attacker strings are
not run as spreadsheet formulas.

## 10. Running as a service

### 10.1 Service managers

| | Linux (systemd) | macOS (launchd) | Windows (SCM) |
|---|---|---|---|
| Registration | `/etc/systemd/system/tarpit-pro.service`, enabled for `multi-user.target` | `/Library/LaunchDaemons/pro.tarpit.agent.plist` | Service `tarpit-pro`, automatic start, LocalSystem |
| Command | `/usr/local/bin/tarpit-pro start` | `/usr/local/bin/tarpit-pro start` | `"<path>\tarpit-pro.exe" start` |
| Restart | `Restart=always`, `RestartSec=5` | `KeepAlive`, `RunAtLoad` | Recovery actions: 5 s, 10 s, then 30 s; count reset after a day |
| Runs as | root | root | LocalSystem |

The systemd unit hardens root with `NoNewPrivileges`, `PrivateTmp`, `ProtectHome` and
`ProtectSystem=strict`; only `/usr/local/bin`, `/var/lib/tarpit-pro`,
`/var/log/tarpit-pro` and `/etc/tarpit-pro` are writable. A `logging.file` elsewhere cannot
be opened and the agent exits.

Because the service managers restart the agent after every exit, an agent that refuses to
start (for example with no management address whitelisted) is retried until the cause is
fixed.

### 10.2 Control

```
sudo tarpit-pro service start | stop | restart | status
sudo tarpit-pro stop
```

Equivalent native commands: `systemctl {start,stop,restart,status} tarpit-pro`;
on macOS `launchctl load -w` / `unload` the plist (the agent's own `stop` unloads, since
`launchctl stop` would only be undone by `KeepAlive`); on Windows `Start-Service`,
`Stop-Service` or `sc.exe`.

### 10.3 Logs

| Platform | Where |
|---|---|
| Linux (service) | systemd journal: `journalctl -u tarpit-pro -f` or `tarpit-pro logs` |
| macOS (service) | `/var/log/tarpit-pro/tarpit-pro.log` and `tarpit-pro.error.log`: `sudo tail -f /var/log/tarpit-pro/tarpit-pro.log` |
| Windows (service) | `%ProgramData%\tarpit-pro\logs\tarpit-pro.log`, rotated once to `.1` at start above 50 MiB; `Get-Content -Wait "$env:ProgramData\tarpit-pro\logs\tarpit-pro.log"`. Start, stop and failure messages also go to the Event Log source `tarpit-pro` |
| Foreground | Your terminal |
| Any | `logging.file`, if set |

### 10.4 File locations

| | Linux | macOS | Windows |
|---|---|---|---|
| Binary | `/usr/local/bin/tarpit-pro` | `/usr/local/bin/tarpit-pro` | `%ProgramFiles%\TarPit.pro\tarpit-pro.exe` |
| Configuration and state | `/etc/tarpit-pro` | `/etc/tarpit-pro` | `%ProgramData%\tarpit-pro` |
| Attack database | `/etc/tarpit-pro/data/attacks.db` | `/etc/tarpit-pro/data/attacks.db` | `%ProgramData%\tarpit-pro\data\attacks.db` |
| Ban cache | `.../data/bans.json` | `.../data/bans.json` | `...\data\bans.json` |
| Spill directory | `.../data/payloads/` | `.../data/payloads/` | `...\data\payloads\` |
| PID file | `/etc/tarpit-pro/tarpit-pro.pid` | `/etc/tarpit-pro/tarpit-pro.pid` | `%ProgramData%\tarpit-pro\tarpit-pro.pid` |
| Logs | journal | `/var/log/tarpit-pro/` | `%ProgramData%\tarpit-pro\logs\` |

`install` also creates `/var/lib/tarpit-pro` and `/var/log/tarpit-pro` on Unix; the agent
keeps its data under the configuration directory.

## 11. Linking, unlinking and upgrades

### 11.1 Linking a standalone server

```
sudo tarpit-pro activate ABCD-1234-EFGH
```

The server registers and receives its secret and tier; the service then restarts linked. From
then on it adds:

- reporting of attacks and bans to the dashboard;
- bans across all your servers: a ban on one server is applied on your other servers;
- the dashboard whitelist and firewall rules managed from the dashboard;
- reports, AI ban decisions and the threat feed, depending on your plan;
- remote management through signed commands (ports, banners, tarpit delay, capture limit,
  unbans, tests, upgrade, stop).

After linking, the agent sends the attacks from the last 24 hours of standalone history to
the platform, reduced to what the account's tier keeps. Older standalone history stays in
the local database (`attacks list --local`) and is not uploaded.

The tier changes from `local` to the account's tier; on the `free` tier new attacks are
stored locally without payloads.

### 11.2 Unlinking

```
sudo tarpit-pro deactivate
```

Credentials are deleted, cloud sync is turned off, the tier becomes `local` and the service
restarts. Trapping, recording and banning continue locally. Remove the server in the
dashboard to delete it there.

### 11.3 What still goes out when standalone

See [12.5](#125-outbound-connections).

### 11.4 Upgrades

Upgrades always install the **official signed release build** from
`https://releases.tarpit.pro`, which is the commercial build, not this edition. That
happens when you run `tarpit-pro upgrade`, and on a linked server when an upgrade is ordered
from the dashboard; the agent then replaces its binary and restarts through the service
manager.

A source build made with `make build` embeds the official CA public key, so it can verify
and accept both. To stay on your own build:

- do not run `tarpit-pro upgrade`, and do not order upgrades for that server in the
  dashboard; rebuild from source and run `sudo make install` instead; or
- build without the CA key (see [BUILDING.md](BUILDING.md)). Such a build refuses upgrades
  and every signed platform command. It also does not verify the platform's identity.

## 12. Security notes

### 12.1 Root

The agent runs as root (LocalSystem on Windows) because it binds privileged ports and edits
the firewall. Under systemd it is confined to read-only system directories except the four
it needs. Its configuration directory is readable by its owner only, and the `secret` file
is protected only by file permissions.

### 12.2 Nothing an attacker sends is executed

Shell commands are matched against a table of canned outputs, SQL is recorded and answered
with fixed results, URLs are recorded and never fetched, uploaded files are held as bytes
and never written anywhere executable or opened. The emulators make no outbound
connections. A parser failure on hostile input ends only that session.

### 12.3 Resource limits

| Limit | Value |
|---|---|
| Concurrent connections and UDP sessions | 1000; further connections are closed at once |
| Concurrent sockets per source | 8 (IPv6 grouped by /64) |
| Lifetime of a held connection | 2 minutes |
| Payload per connection in memory | `capture.max_bytes`, at most 1 MiB |
| Capture memory across connections | `capture.budget_bytes` above a 16 KiB floor each |
| Sessions per emulator | 200 |
| UDP sessions per socket | 256, 256 KiB per source |
| Attack queue | 1000 records; overflow is dropped rather than blocking accept |
| Emulator memory | One budget sized to a share of physical memory |

UDP replies are bounded so a decoy cannot amplify traffic toward a forged address.

### 12.4 Platform link

All platform traffic is TLS (HTTPS or WSS); other schemes are refused. Every receiver must
answer a fresh signed challenge before the stream is used. Every state-changing command
from the platform must carry a signature by the central API's command key, chained to the
CA public key compiled into the binary, addressed to this server or company, no older than
five minutes and never seen before. A receiver relays commands but cannot create them.

The CA public key is public information. A build without it still traps, records and bans,
but refuses every platform command and self-upgrade. It also cannot verify the platform's
identity.

At start the agent checks its own release signature. An unsigned source build starts with
a warning; a signed binary that fails verification is refused as tampered.

### 12.5 Outbound connections

Standalone, the agent sends nothing about attacks, bans or the host to TarPit.pro. It still
makes these requests at every start:

| Request | Purpose |
|---|---|
| `GET <cloud.api_url>/v1/agent/infrastructure` (default `https://api.tarpit.pro`), no credentials | The infrastructure addresses it must never ban (synchronous on first start, background afterwards) |
| `https://api.ipify.org`, `https://ifconfig.me/ip`, `https://icanhazip.com`, `https://api.ip.sb/ip`, tried in order until one answers | Public address detection; these are third-party services and only learn the server's address |

`upgrade` contacts `api.tarpit.pro` and `releases.tarpit.pro` when you run it. `init
--code` and `activate` contact the regional receivers.

With the web tripwire on, a request that claims to come from a search engine crawler is
checked with a reverse and a forward DNS lookup through the system resolver.

Linked, the agent sends registration details, heartbeats, attack records, payload files
(paid tiers), ban reports, command results, the web tripwire's status and, on request,
firewall status. What each tier
sends is described in [ARCHITECTURE.md](ARCHITECTURE.md).

## 13. Troubleshooting

### 13.1 `Error: no management address is whitelisted`

The server is standalone and its local whitelist holds no non-loopback entry. Add the addresses you manage the server
from and start again:

```
sudo tarpit-pro whitelist add 203.0.113.7,198.51.100.0/24
sudo tarpit-pro service restart
```

The message shows `You are connected from <ip>` when it can tell. Dashboard whitelist
entries do not satisfy the requirement. If you removed your last entry, the next restart or
reboot fails the same way. To run without banning instead, use observe mode.

### 13.2 Port already in use

`Warning: Failed to listen on port 22: listen tcp4 0.0.0.0:22: bind: address already in
use` means a real service holds the port. That is expected and harmless; to silence it,
`sudo tarpit-pro ports remove 22`. Check the whole profile with `sudo tarpit-pro ports scan`.
If no port binds at all, the agent exits with `failed to start any listeners`.

### 13.3 Permission denied on low ports

`bind: permission denied` on ports below 1024 means the agent is not running as root (for
example `start --no-root`). Run it with `sudo` or through the service.

### 13.4 Firewall backend not found

`iptables not found. TarPit.pro requires iptables (or nftables) to ban attackers.` Install
one (`apt-get install nftables` or `iptables`, `dnf install nftables`, `apk add iptables`)
and start again. `start` runs this check on Linux when running as root, `init --code` before
registering.

### 13.5 Locked out of SSH

The agent never bans whitelisted addresses, so prevention is the whitelist. If you are
banned anyway, from another whitelisted address or the provider's console:

```
sudo tarpit-pro whitelist add 203.0.113.7      # lifts the ban and prevents it again
sudo tarpit-pro bans unban 203.0.113.7         # or lift only the current ban
```

If the agent itself has to go:

```
sudo tarpit-pro service stop
```

Stopping does not remove existing bans. Remove them directly:

```
sudo nft delete table inet tarpit-pro                       # nftables
sudo iptables -F TARPIT-PRO; sudo ip6tables -F TARPIT-PRO   # iptables
sudo pfctl -a tarpit-pro -t tarpit_banned -T flush          # macOS
```

On Windows, from an elevated PowerShell:

```
Get-NetFirewallRule -DisplayName "TarPitPro-Block-*" | Remove-NetFirewallRule
```

Bans in `data/bans.json` are restored at the next start; whitelist the address before
starting again, or the restore puts the ban back.

### 13.6 Nothing appears in `attacks list`

- Connections from whitelisted sources, including 127.0.0.1 and ::1, are not recorded.
  Testing from the server itself or from your whitelisted desk shows nothing. Test from a
  machine that is not whitelisted.
- With the tarpit on, a connection is recorded when it ends, which can take up to two
  minutes. Close the client or wait.
- The port may not be open: check the start output for `Failed to listen` and run
  `ports list`.
- An upstream firewall or security group may block the decoy ports before they reach the
  host.
- On a standalone server, history covers 90 days (100,000 attacks).
- On a linked paid tier `attacks list` shows the platform's view; use `--local` for this
  server's database.

### 13.7 macOS: bans do not take effect

pf evaluates an anchor only when the main ruleset references it, and the stock
`/etc/pf.conf` does not reference `tarpit-pro`. Add the anchor to `/etc/pf.conf` and make
sure pf is enabled:

```
anchor "tarpit-pro"
```

```
sudo pfctl -f /etc/pf.conf
sudo pfctl -e
```

The agent writes and loads `/etc/pf.anchors/tarpit-pro` itself. `bans list` shows the table
contents even when pf is not enforcing them.

### 13.8 fail2ban backend

`ban.backend: fail2ban` is not functional in this edition. The agent does not create the
jail or write its ban log; it only calls `fail2ban-client set tarpit-pro banip <ip>` and
ignores a failure, so bans silently do nothing unless a jail named `tarpit-pro` already
exists, and that jail's `bantime` decides the duration. Remove `ban.backend` (or set
`nftables` or `iptables`) and restart.

### 13.9 Windows PowerShell and TLS 1.2

Windows PowerShell 5.1 and older do not use TLS 1.2 by default, so `irm
https://get.tarpit.pro/install.ps1` fails. Run
`[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12` in the
same session first, as in [3.3](#33-official-signed-release).

### 13.10 Windows service does not start

Check `%ProgramData%\tarpit-pro\logs\tarpit-pro.log` and the Event Log source `tarpit-pro`.
`install`, `uninstall` and `service` need an elevated PowerShell. `tarpit-pro logs` is not
available on Windows.

### 13.11 `TarPit.pro not initialized`

The server has neither a secret nor a standalone configuration. Run `sudo tarpit-pro init --local` (or `activate <code>`).

### 13.12 Linked server stops with an authentication error

A 401 at start means the stored secret is no longer valid (the server was removed or the
credential revoked). Re-run `sudo tarpit-pro init --code <new code>`, or
`sudo tarpit-pro deactivate` to continue standalone.

## 14. Uninstall

1. On a linked server, `sudo tarpit-pro deactivate`, then remove the server in the
   dashboard.
2. Remove the service:

   ```
   sudo tarpit-pro uninstall            # Linux, macOS
   .\tarpit-pro.exe uninstall           # Windows, elevated
   ```

   On Linux this also removes the web maze's firewall redirect and the maze ports it
   opened in ufw.

3. Remove the firewall state:

   ```
   sudo nft delete table inet tarpit-pro          # nftables
   sudo iptables -D INPUT -j TARPIT-PRO; sudo iptables -F TARPIT-PRO; sudo iptables -X TARPIT-PRO
   sudo ip6tables -D INPUT -j TARPIT-PRO; sudo ip6tables -F TARPIT-PRO; sudo ip6tables -X TARPIT-PRO
   sudo pfctl -a tarpit-pro -F all; sudo rm /etc/pf.anchors/tarpit-pro   # macOS
   ```

   On Windows:

   ```
   Get-NetFirewallRule -DisplayName "TarPitPro-Block-*" | Remove-NetFirewallRule
   ```

   Servers that had firewall rules from the dashboard also have an iptables chain
   `TARPIT-PRO-FW`; remove it the same way. On iptables with the maze on, `uninstall`
   already removed the nat chain `TARPIT-PRO-MAZE` and the ipsets `tarpit-pro-maze4`,
   `tarpit-pro-maze6`, `tarpit-pro-mazex4` and `tarpit-pro-mazex6`; if the service was
   removed another way, delete them the same way (`iptables -t nat`, then
   `ipset destroy`). Remove the `anchor "tarpit-pro"` line from
   `/etc/pf.conf` if you added it.

4. Remove the files (this deletes the attack history; export it first if needed):

   ```
   sudo rm -rf /etc/tarpit-pro /var/lib/tarpit-pro /var/log/tarpit-pro /usr/local/bin/tarpit-pro
   ```

   On Windows delete `%ProgramData%\tarpit-pro` and `%ProgramFiles%\TarPit.pro`.

## 15. FAQ

**Do I need an account?**
No. `init --local` runs the agent fully standalone. An account adds bans across all your servers, the
dashboard, reports, AI ban decisions and remote management.

**Can it take over a port my service uses?**
No. A port in use fails to bind and is skipped. Watch for services that listen on only one
address family or start after the agent ([6.3](#63-conflicts-with-real-services)).

**Why does it refuse to start?**
Most often no management address is whitelisted ([13.1](#131-error-no-management-address-is-whitelisted)).

**Can I run it without banning anything?**
Yes, observe mode ([7.8](#78-observe-mode)). It is also exempt from the whitelist
requirement.

**How long are bans?**
24 hours by default (`ban.duration`); leaving it out or setting 0 also means 24 hours. On a
linked server the duration set in the dashboard (Settings, Configuration) wins. They survive restarts and reboots and expire on time.

**How far back does local history go?**
On a standalone server 90 days and at most 100,000 attacks. Export to keep more.

**Does it inspect traffic to my real services?**
No. It only sees connections to its own decoy ports. The web tripwire reads your web
server's access log, the same lines you can read, and never the traffic itself; a request
it flags is stored with its log line ([8](#8-web-tripwire)).

**Will `upgrade` keep my source build?**
No. It installs the official release build. Rebuild from source instead
([11.4](#114-upgrades)).

**Does it need IPv6?**
No. Each port binds IPv4 and IPv6 separately and works with either.

**Where do I report a vulnerability?**
See [SECURITY.md](SECURITY.md).
