// Package cli implements the tarpit-pro command line: every subcommand the
// binary accepts, and the "start" command that turns the same binary into the
// long-running honeypot agent.
//
// # One binary, two roles
//
// The tarpit-pro executable plays two roles. Run as "tarpit-pro start", by an
// operator or by a service manager, it becomes the agent: it opens the decoy
// listeners, tarpits and records connections, bans attackers in the host
// firewall and, when the server is linked to an account, synchronises with the
// TarPit.pro platform. Run with any other subcommand it is a short-lived
// administrative client that reads or edits state on disk, talks to the
// platform API or to the service manager, and exits.
//
// The package is built on github.com/spf13/cobra. Each file declares one
// command group as package-level *cobra.Command values and attaches them in an
// init function, so the command tree below is assembled before main runs.
// rootCmd (root.go) sets SilenceUsage and SilenceErrors: Execute prints a
// single "Error: ..." line itself instead of cobra's usage dump, which would
// bury the actual cause under a page of flags.
//
// # Command tree
//
// The commands registered in this package are listed here. Cobra also adds
// "help" and "completion" on its own.
//
//	tarpit-pro [-v|--verbose]
//	├── init --local | --code <CODE> [-w <ips>] [--no-start]
//	│                                         set up standalone, or register with the platform
//	├── activate <code> [--no-start]          same as init; also relinks a deactivated server
//	├── deactivate                            delete the credentials and run local only
//	├── start [-f|--foreground] [--no-root]   run the agent in this process
//	│        [--observe] [--honeycollector] [--capture <size>]
//	├── stop                                  stop the agent (service or PID file)
//	├── status                                agent state and the main settings
//	├── install                               install the binary and the system service
//	├── uninstall                             remove the system service, keep files
//	├── service
//	│   ├── start
//	│   ├── stop
//	│   ├── restart
//	│   └── status
//	├── logs [-n <lines>] [-f]                journalctl on Linux, the log file on macOS
//	├── ports (alias: port)
//	│   ├── list
//	│   ├── add <port>
//	│   ├── remove <port>
//	│   ├── profile <minimal|standard|full>
//	│   ├── scan [-p <profile>]
//	│   └── add-defaults
//	├── config
//	│   ├── show
//	│   ├── set <key> <value>
//	│   ├── reset
//	│   └── path
//	├── whitelist
//	│   ├── add <ip|cidr> [-r <reason>]
//	│   ├── list
//	│   └── remove <ip|cidr> (aliases: rm, delete)
//	├── bans
//	│   ├── list
//	│   └── unban <ip>
//	├── attacks
//	│   ├── list [-n <limit>] [--ip <addr>] [--all] [--local]
//	│   ├── show <id>
//	│   └── export [--format json|csv] [-o <file>] [--since <duration>]
//	├── fleet                                 paid tiers
//	│   ├── list
//	│   ├── bans
//	│   ├── info <id|hostname>
//	│   └── sync
//	├── threats                               paid tiers
//	│   ├── list [-n <limit>] [-s <min-score>]
//	│   ├── sync
//	│   └── status
//	├── cve
//	│   ├── list [-s <severity>] [-n <limit>]
//	│   ├── update                            paid tiers
//	│   └── status
//	├── web                                   Pro and standalone
//	│   ├── enable [--log <path>]... [--learn-days <n>] [--maze]
//	│   ├── disable
//	│   ├── status
//	│   ├── arm <family|all> [--level local|everywhere] [--force]
//	│   ├── learn <family|all> [--reset]
//	│   ├── off <family|all>
//	│   ├── snippet
//	│   ├── allow <path> [--prefix] [--family <f>] [--status <code>] [--note <text>]
//	│   ├── exceptions
//	│   ├── unallow <id>
//	│   ├── deny <path> [--prefix] [--status <code>] [--note <text>]
//	│   ├── denies
//	│   └── undeny <id>
//	├── ai                                    Pro tier
//	│   ├── status
//	│   ├── recommend
//	│   └── ban --apply (--all | --ip <addr>)
//	├── upgrade [-f|--force] [-c|--check]
//	├── version
//	└── verify                                hidden; used by the installers
//
// The start command also accepts two hidden flags kept for old scripts:
// -d/--daemon, which is accepted and ignored, and --fg, an alias for
// --foreground. vulnscan.go holds a "vuln-scan" command that is defined but
// not registered; see the note there.
//
// # Standalone and cloud-connected operation
//
// A server is in one of three states, decided by two files in the state
// directory (described below):
//
//   - Not initialised. There is no secret and the configuration does not say
//     the cloud is off. "start" refuses to run and asks for "init".
//   - Cloud-connected. "init" or "activate" has exchanged a registration code
//     for a per-server secret, stored in the "secret" file, and written the
//     tier and the API and receiver URLs into config.yaml. The agent reports
//     attacks to the platform, receives fleet bans, whitelist entries and
//     settings, and the paid-tier commands (fleet, threats, ai, cve update,
//     attacks list without --local) work.
//   - Standalone. "init --local" on a new server, or "deactivate" on a
//     linked one, sets cloud.disabled in config.yaml and the tier to
//     "local" (full local capture, 90 days of local history) and leaves no
//     secret. The agent then traps, records and bans on its own, with no
//     platform connection at all. "activate" links it.
//
// A standalone server refuses to start until the operator has whitelisted
// at least one address it is managed from (admin_whitelist.go), so a test
// from their own computer cannot lock them out. Observe mode, which never
// changes the firewall, is exempt. A linked server needs no whitelist to
// start: the dashboard can always unban, and reaches the agent through
// TarPit.pro addresses that are never banned.
//
// Commands that only read or edit local state (ports, config, whitelist,
// bans, attacks show, attacks list --local, cve list, cve status) work in
// every state. canStart in service.go is the single test of "has what start
// needs" and is shared by status, install and the service subcommands.
//
// Registration (init.go) is a single request and response over a WebSocket
// to one of the public regional receivers, receiver-eu02.tarpit.pro,
// receiver-us-east.tarpit.pro and receiver-asia.tarpit.pro, tried in that
// order until one answers. The receiver answers with the server ID, the
// secret, the tier and the receiver the agent should use from then on.
//
// # The state directory
//
// config.ConfigDir resolves the directory that holds everything the agent
// keeps between runs. It is /etc/tarpit-pro on Linux and macOS once that
// directory exists (the service installers create it), otherwise a per-user
// directory (~/.config/tarpit-pro on Linux, ~/Library/Application
// Support/tarpit-pro on macOS). On Windows it is %ProgramData%\tarpit-pro,
// because the service runs as LocalSystem and cannot see an Administrator's
// %APPDATA%. The files the CLI touches there are:
//
//	config.yaml       settings; written by init, config set, ports, start flags
//	secret            the per-server credential from registration (0600)
//	tarpit-pro.pid    PID of the agent started by "start"
//	whitelist.json    this server's own whitelist, edited by "whitelist"
//	unban-requests    queue of addresses lifted by "bans unban", one per line
//	data/             the local SQLite attack store and other agent data
//	logs/             the Windows service's log when config names none
//
// # How the CLI talks to the running agent
//
// The CLI and the agent are separate processes and share no socket or RPC
// channel. They communicate through files in the state directory and, on
// Unix, one signal:
//
//  1. The agent writes its PID to tarpit-pro.pid when it starts and removes
//     the file when it exits.
//  2. A command that changes something the running agent must act on writes
//     the change to a file. "whitelist add" and "whitelist remove" rewrite
//     whitelist.json. "bans unban" removes the firewall rule itself and then
//     appends the address to unban-requests, because the agent also holds
//     the ban in the cache it saves and would restore the rule at its next
//     start unless told to forget it. "web" commands save the web section
//     of config.yaml, or for family levels the tripwire's state file in the
//     data directory.
//  3. On Linux and macOS the command then sends SIGHUP to the PID in the PID
//     file (signalAgentReload in reload.go). The agent's SIGHUP handler
//     re-reads whitelist.json, lifts any ban that now matches the whitelist,
//     drains unban-requests and re-reads the web tripwire settings. On Linux the PID is first checked against
//     /proc/<pid>/exe, so a stale PID file that now names an unrelated
//     process never receives the signal.
//  4. Independently of signals the agent polls both files every ten
//     seconds. That poll is the only delivery path on Windows, which has no
//     SIGHUP, and the fallback on Unix when the signal could not be sent.
//
// The agent claims unban-requests by renaming it before reading it, so an
// address the CLI appends while a drain is in progress lands in a fresh file
// and is picked up by the next pass rather than lost.
//
// Stopping follows the same split. When a service manager runs the agent,
// "stop" asks the service manager to stop it, because signalling the process
// directly would only make systemd (Restart=always), launchd (KeepAlive) or
// the Windows recovery actions start it again. Without a service it sends
// SIGTERM to the PID from the PID file, falling back to pgrep when the file
// is missing.
//
// # Privileges
//
// The agent binds privileged ports and edits the host firewall, so on Linux
// and macOS "start" requires root. "start --no-root" exists for testing: only
// ports above 1024 open and firewall bans are disabled. On Linux "init" and
// "start" also check that iptables or nft is installed, since a honeypot
// that cannot ban is of little use.
//
// install, uninstall, the service subcommands and a stop that goes through
// the service manager require root on Unix and an elevated (Administrator)
// token on Windows; requireAdmin checks this first so the command fails with
// the remedy instead of halfway through. On Windows "init" also needs an
// elevated token because the secret is written under %ProgramData%. Commands
// that only read, such as status, ports list or config show, need no more
// than read access to the state directory. Note that an unprivileged user on
// Linux or macOS resolves the same /etc/tarpit-pro as root once it exists,
// and a command that writes there then fails with a permission error.
//
// # Windows
//
// On Windows the agent runs only as a service. "start" checks
// osservice.IsWindowsService and, when the Service Control Manager launched
// the process, hands control to osservice.RunService, which translates the
// SCM's stop request into context cancellation. Because a service has no
// console, the agent then logs to %ProgramData%\tarpit-pro\logs\tarpit-pro.log
// unless config.yaml names another file. "init" on Windows does not start the
// agent in the foreground; it tells the operator to run "install".
package cli
