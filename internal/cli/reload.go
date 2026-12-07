package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

// The CLI and the agent are separate processes: `tarpit-pro whitelist add`
// or `tarpit-pro bans unban` runs, writes its change to a file under the
// agent's state directory and exits. SIGHUP tells the long-running agent to
// re-read those files, so the change applies without a restart.

var errAgentNotRunning = errors.New("the agent is not running")

// signalAgentReload sends SIGHUP to the agent named by the PID file.
func signalAgentReload() error {
	data, err := os.ReadFile(config.PidPath())
	if err != nil {
		return errAgentNotRunning
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err == nil && !agentPID(pid) {
		err = fmt.Errorf("PID %d is not this agent", pid)
	}
	var p *os.Process
	if err == nil {
		p, err = os.FindProcess(pid)
	}
	if err == nil {
		err = p.Signal(syscall.SIGHUP)
	}
	return err
}

// agentPID reports whether pid plausibly belongs to the agent. PIDs are
// reused, so a PID file left behind by a crash may name an unrelated
// process by the time the CLI reads it. On Linux /proc/<pid>/exe settles
// the question; other systems have no equally cheap test, and there the PID
// file is trusted.
func agentPID(pid int) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	if runtime.GOOS != "linux" {
		return true
	}
	self, err := os.Executable()
	if err != nil {
		return false
	}
	return sameExecutable(fmt.Sprintf("/proc/%d/exe", pid), self)
}

// sameExecutable compares a /proc exe link with this binary's path. An
// upgrade replaces the file under the running agent, so the link then reads
// "<path> (deleted)"; the path is what identifies it.
func sameExecutable(procExe, self string) bool {
	target, err := os.Readlink(procExe)
	if err != nil {
		return false
	}
	target = strings.TrimSuffix(target, " (deleted)")
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	return target == self
}
