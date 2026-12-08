# Building and installing

## Requirements

- Go 1.24 or newer
- make (optional; every target is a plain `go build`)
- No C compiler. The SQLite driver is pure Go, so every platform cross-compiles from
  any other.

Supported targets: Linux, macOS and Windows on amd64 and arm64. Linux is the primary
platform; banning on macOS and Windows uses the host's own firewall (pf and Windows
Firewall).

## Build

```
make build      # ./tarpit-pro for the machine you are on
make release    # the same, stripped
make dist       # stripped binaries for all six targets in dist/
make check      # gofmt, the test suite and go vet on Linux, Windows and macOS
```

Without make:

```
go build -trimpath \
  -ldflags "-X github.com/tarpit-pro/tarpit-agent/internal/signing.CAPublicKey=9f2907f62477b4d5fea2512cab1cb14ca40d0ccc2ea3837fc8745a5fc00ec763" \
  -o tarpit-pro ./cmd/tarpit-pro
```

### The CA public key

`CAPublicKey` is the Ed25519 public key of the TarPit.pro certificate authority. It is
public. The agent uses it for two checks:

1. that the platform it connects to is the real TarPit.pro platform, by verifying a
   signed answer to a fresh challenge on every connection, and that every command the
   platform sends is signed for this server
2. that an upgrade it is offered is a signed release

Leave it out and the binary still builds and runs, but it prints a warning at start, it
accepts any platform identity and it refuses every platform command. The Makefile embeds
the official key by default. Replace it only if you operate your own platform and CA.

### Version

The version a binary reports is `Version` in `internal/cli/start.go`.

## Install from a source build

### Linux and macOS

```
make build && sudo make install            # copies to /usr/local/bin, registers the service
sudo tarpit-pro init --local -w 203.0.113.7  # your management IPs; or --code to link
sudo tarpit-pro status
```

`make install` runs `tarpit-pro install`, which copies the binary to
`/usr/local/bin/tarpit-pro` and registers a systemd unit on Linux or a launchd daemon on
macOS. `sudo make uninstall` (or `sudo tarpit-pro uninstall`) removes the service and
leaves the binary and configuration in place.

### Windows

From an elevated PowerShell:

```
.\tarpit-pro-windows-amd64.exe install
& "$env:ProgramFiles\TarPit.pro\tarpit-pro.exe" init --local --whitelist 203.0.113.7
```

`install` copies the binary to `%ProgramFiles%\TarPit.pro\tarpit-pro.exe` and registers it. The service registers with the Windows Service Control Manager with recovery actions
that restart it after a failure. Bans are written as Windows Firewall rules.

## Install the official release

The installers in `scripts/` are the ones served by get.tarpit.pro. They download the
official signed release, check its SHA-256 and signature and install it as a service.

Linux and macOS:

```
curl -fsSL https://get.tarpit.pro | sudo sh -s -- --local --whitelist 203.0.113.7   # standalone
curl -fsSL https://get.tarpit.pro | sudo sh -s -- --code XXXX-XXXX-XXXX              # linked
```

`--whitelist` takes a comma separated list and is applied before anything else. A
standalone install without it is set up but not started, and the script prints the
command to add your addresses. The official release requires the whitelist only on
standalone servers; this edition requires it on linked servers too.

Windows, from an elevated PowerShell (the first statement enables TLS 1.2, which Windows
PowerShell 5.1 and older do not use by default):

```
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://get.tarpit.pro/install.ps1 | iex
```

## Official binaries and this source

The binaries we distribute are built from this core plus the proprietary components
listed in the README, so they cannot be reproduced byte for byte from this repository.
What you can check is that a binary is a signed TarPit.pro release:

```
tarpit-pro verify
```

checks the signature embedded in the running binary against the CA public key, and the
agent refuses to start if a signed binary has been modified. A binary you built yourself
carries no release signature and is reported as unsigned, which is expected.

## Upgrades

`tarpit-pro upgrade`, and an upgrade ordered from the dashboard, download the latest
official release, verify its signature and version and replace the running binary. On a
server running a source build that replaces your build with the official one. If you
want to stay on your own build, do not run `upgrade` and do not order upgrades for that
server from the dashboard; rebuild from source instead.

## Running the tests

```
go test ./... -count=1
```

The emulator tests open real sockets on 127.0.0.1 and need no privileges. Nothing in the
test suite touches the host firewall.
