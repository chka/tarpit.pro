// Package osservice registers the agent with the operating system's service
// manager: systemd on Linux, launchd on macOS and the Service Control Manager
// (SCM) on Windows.
//
// # Overview
//
// The agent is meant to run unattended: start at boot, come back after a
// crash and come back after a self-upgrade. Each operating system already has
// a component whose job is exactly that, so rather than daemonising itself
// the agent registers "tarpit-pro start" with that component and lets it
// supervise the process. This package hides the three supervisors behind one
// set of functions, selected at compile time by build tags:
//
//	Supported() error            can this process manage services here?
//	Install(binPath) error       register (or update) the service
//	Uninstall() error            stop it and remove the registration
//	Start(), Stop(), Restart()   control a registered service
//	Query() (Status, error)      what the service manager reports
//	LogHint() string             a command that shows the service's output
//	BinaryPath() string          where "tarpit-pro install" puts the binary
//	IsWindowsService() bool      was this process started by the SCM?
//	RunService(fn) error         run fn under the SCM (Windows only)
//
// On any other GOOS (other.go) the control functions return an error that
// tells the operator to run "tarpit-pro start" from their own init system,
// and Query reports "not installed" so that status still works.
//
// # Linux: systemd
//
// Install writes /etc/systemd/system/tarpit-pro.service, runs
// "systemctl daemon-reload" and enables the unit for multi-user.target. It
// does not start the unit; the caller decides whether the server is ready to
// run (it has been registered, or deactivated to run locally).
//
// The unit (SystemdUnit) uses Restart=always with RestartSec=5, so systemd
// restarts the agent after any exit, clean or not, and the agent can upgrade
// itself by replacing its binary and exiting. It runs as root because the
// agent binds ports below 1024 and edits the firewall, and narrows what root
// can do with NoNewPrivileges, PrivateTmp, ProtectHome and
// ProtectSystem=strict. ProtectSystem=strict makes the whole file system
// read-only for the service, so ReadWritePaths lists the four directories it
// must write: the install directory (for self-upgrade), the data, log and
// config directories. systemd refuses to start a unit whose ReadWritePaths
// names a missing directory, which is why Install creates all of them first.
// ProtectHome is also why "tarpit-pro install" moves a configuration written
// under root's home into /etc/tarpit-pro: the service could not read it
// there.
//
// Supported requires both systemctl on the PATH and /run/systemd/system,
// the directory systemd creates when it is PID 1. The second check matters
// in containers and on hosts where systemctl is installed but another init
// system is running, where every systemctl call would fail.
//
// Output goes to the journal; LogHint returns "journalctl -u tarpit-pro -f".
//
// # macOS: launchd
//
// Install writes the LaunchDaemon /Library/LaunchDaemons/pro.tarpit.agent.plist
// (LaunchdPlist) and creates /var/log/tarpit-pro. A LaunchDaemon runs as root
// in the system domain, independent of any login session. RunAtLoad starts
// the agent when the job is loaded, at boot or by "launchctl load", and
// KeepAlive restarts it whenever it exits. Standard output and error go to
// tarpit-pro.log and tarpit-pro.error.log in /var/log/tarpit-pro.
//
// KeepAlive shapes the control functions. "launchctl stop" would only kill
// the process and launchd would start it again at once, so Stop unloads the
// job instead. Start loads it with -w, which also clears a "disabled" mark
// left by an earlier "unload -w". Restart uses "launchctl kickstart -k",
// which kills and restarts a loaded job in one step, and falls back to
// unload and load on systems where kickstart fails.
//
// # Windows: the Service Control Manager
//
// Install registers a service named "tarpit-pro" whose command line is the
// quoted binary path followed by "start", with automatic start at boot,
// running as LocalSystem. Re-running Install on an existing registration
// updates it in place, so a repeated "tarpit-pro install" is safe. Install,
// Uninstall, Start, Stop and Restart need an elevated token; Supported
// checks for one so the caller can say "run PowerShell as Administrator"
// rather than relay an access-denied error. Query opens the SCM with only
// SC_MANAGER_CONNECT and the service with query rights, which any user may
// do, so "tarpit-pro status" works from an ordinary shell.
//
// Recovery actions. systemd and launchd restart the agent whenever it exits.
// The SCM by default restarts nothing, so Install configures it explicitly:
// restart after 5 seconds on the first failure, 10 seconds on the second and
// 30 seconds on every later one, with the failure count reset after a day
// without failures. By default the SCM applies these actions only when the
// process dies without reporting SERVICE_STOPPED; SetRecoveryActionsOnNonCrashFailures
// extends them to a service that stops itself with a non-zero exit code. The
// agent relies on that: after a self-upgrade it exits with status 1 (see
// RestartSelf in internal/cli/start.go), and the recovery action starts the
// new binary. A running executable cannot be overwritten on Windows but it
// can be renamed, so upgrades and "tarpit-pro install" move the old file to
// "tarpit-pro.exe.old" and put the new one in its place.
//
// Reaching the SCM quickly. When the SCM starts a service it waits for the
// process to connect back through StartServiceCtrlDispatcher, which
// golang.org/x/sys/windows/svc.Run calls. If that does not happen within the
// service start timeout, 30 seconds by default, the SCM gives up, kills the
// process and reports error 1053, "The service did not respond to the start
// or control request in a timely fashion". Anything slow that runs before
// svc.Run, or anything that panics first, therefore makes the service
// impossible to start. For that reason "tarpit-pro start" calls RunService
// before it loads configuration, verifies its own signature or opens a
// single listener, and the handler in run_windows.go reports SERVICE_RUNNING
// immediately after launching the agent in a goroutine. Package-level
// initialisation must stay cheap and must not assume a console: a service
// has no standard output, which is why internal/cli guards its terminal
// check against a failing os.Stdout.Stat.
//
// Stopping. On a stop or shutdown request the handler reports
// SERVICE_STOP_PENDING with a 30 second wait hint, cancels the agent's
// context and waits up to 25 seconds for it to return, staying inside the
// hint so the SCM does not consider the service hung. An agent that returns
// an error by itself is reported as a service-specific exit code 1, which
// counts as a failure for the recovery actions above.
//
// Logging. The SCM discards a service's standard output and error, so the
// agent writes its log to %ProgramData%\tarpit-pro\logs\tarpit-pro.log
// unless config.yaml names another file, and Install registers an Event Log
// source named "tarpit-pro" for the start, stop and failure messages the
// handler emits. LogHint returns a Get-Content -Wait command for that file.
//
// # File locations
//
//	Linux
//	  binary          /usr/local/bin/tarpit-pro
//	  service         /etc/systemd/system/tarpit-pro.service
//	  configuration   /etc/tarpit-pro (config.yaml, secret, whitelist.json)
//	  agent data      /etc/tarpit-pro/data
//	  logs            the systemd journal, plus /var/log/tarpit-pro
//
//	macOS
//	  binary          /usr/local/bin/tarpit-pro
//	  service         /Library/LaunchDaemons/pro.tarpit.agent.plist
//	  configuration   /etc/tarpit-pro
//	  agent data      /etc/tarpit-pro/data
//	  logs            /var/log/tarpit-pro/tarpit-pro.log and tarpit-pro.error.log
//
//	Windows
//	  binary          %ProgramFiles%\TarPit.pro\tarpit-pro.exe
//	  service         SCM entry "tarpit-pro", Event Log source "tarpit-pro"
//	  configuration   %ProgramData%\tarpit-pro
//	  agent data      %ProgramData%\tarpit-pro\data
//	  logs            %ProgramData%\tarpit-pro\logs\tarpit-pro.log
//
// The agent keeps its data under the configuration directory on every
// platform (see config.ConfigDir). The systemd unit also makes
// /var/lib/tarpit-pro writable and Install creates it, to match the
// directories scripts/install.sh prepares.
//
// The systemd unit and the launchd plist generated here are byte for byte
// the ones scripts/install.sh writes, so a server installed by the script and
// one installed with "tarpit-pro install" end up with the same service. The
// tests in this package compare the two and fail if either drifts.
package osservice
