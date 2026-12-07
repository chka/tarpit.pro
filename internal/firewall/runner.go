package firewall

import (
	"fmt"
	"os/exec"
	"strings"
)

// runner executes firewall tools. It exists so tests can fake iptables,
// pfctl and netsh; the real one only ever passes argv, never a shell.
type runner interface {
	Run(stdin string, name string, args ...string) error
	Output(name string, args ...string) ([]byte, error)
}

// execRunner runs the real tools.
type execRunner struct{}

// Run executes name with args, feeding stdin when it is not empty (pfctl
// reads its ruleset that way). Combined output is captured so a failure
// carries the tool's own explanation.
func (execRunner) Run(stdin string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, firstArgs(args), err, trimOutput(out))
	}
	return nil
}

// Output executes name and returns its standard output, attaching standard
// error to the returned error on failure.
func (execRunner) Output(name string, args ...string) ([]byte, error) {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		var stderr []byte
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = ee.Stderr
		}
		return out, fmt.Errorf("%s %s: %v: %s", name, firstArgs(args), err, trimOutput(stderr))
	}
	return out, nil
}

// firstArgs names the command in an error without echoing every argument.
func firstArgs(args []string) string {
	if len(args) > 3 {
		args = args[:3]
	}
	return strings.Join(args, " ")
}

// trimOutput keeps the tool's own message, which is what an operator needs
// to see in the dashboard, without letting it grow unbounded.
func trimOutput(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
