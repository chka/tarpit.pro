// Package shell is the minimal command recorder that sits behind the SSH,
// Telnet and ADB emulators of the open-source agent.
//
// # What it does
//
// An attacker who logs into a honeypot almost always types something next:
// a fingerprinting command (uname -a, id, cat /proc/cpuinfo), a download
// (wget, curl, tftp) or a one-liner that drops and runs a payload. The value
// of a honeypot is in recording those lines, so this package does exactly
// that: every line is handed to a Recorder, and the attacker sees a terse but
// plausible answer.
//
// # What it deliberately does not do
//
// Nothing typed here is ever executed, nothing is fetched from the network
// and nothing touches the real disk. The shell is a string matcher, not an
// interpreter. That property is the security boundary of the whole feature,
// and every change to this package should preserve it.
//
// # Open and commercial editions
//
// The commercial TarPit.pro build replaces this package with a full
// emulation of an Ubuntu/BusyBox userland: a virtual filesystem, pipelines,
// redirections and the reassembly of binaries that bots write out with echo
// and printf. That emulation keeps more automated attackers talking for
// longer, which yields more payloads; it is not needed for detection or
// banning, which happen the moment a connection reaches a decoy port. The
// exported API below (New, Run, Serve, Exec, Status, Finish, IsDir, Hostname)
// is identical in both editions, so the emulators compile against either.
package shell

import (
	"bytes"
	"io"
	"path"
	"strings"
)

// Recorder receives what the shell observes. *service.Session implements it.
// The shell depends on an interface instead of the session type so that the
// service package can import the shell without an import cycle.
type Recorder interface {
	AddCommand(cmd string)
	AddDestination(hostport string)
	AddFile(name string, data []byte)
}

// Hostname returns the machine name shown in prompts and in uname output.
// The service package overrides it at start-up so that every emulator on a
// host presents the same, consistent name.
var Hostname = func() string { return "web01" }

const (
	// maxLine bounds how much input a single line may buffer. Real
	// operators and bots stay far below it; the bound exists so that a
	// client streaming bytes without a newline cannot grow memory.
	maxLine = 256 << 10
	// maxCommand bounds how much of one line is recorded.
	maxCommand = 4 << 10
	// maxSessionOutput bounds what one session can make the shell write.
	maxSessionOutput = 1 << 20
)

// Shell is one interactive or exec session.
type Shell struct {
	rec     Recorder
	out     io.Writer
	term    bool // true for a tty: output uses CRLF line endings
	status  int  // exit status of the last line, reported by SSH exec
	written int
}

// New returns a shell that reports into rec and writes to out.
func New(rec Recorder, out io.Writer) *Shell {
	return &Shell{rec: rec, out: out}
}

// Exec records one command line, writes the shell's answer and reports
// whether the session should end (exit or logout).
func (sh *Shell) Exec(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" {
		return false
	}
	if len(line) > maxCommand {
		line = line[:maxCommand]
	}
	sh.rec.AddCommand(line)
	for _, d := range destinations(line) {
		sh.rec.AddDestination(d)
	}

	// Only the first word of the first statement decides the answer. A
	// richer parser would add realism but also attack surface; this one
	// cannot be confused by quoting, globbing or nested substitutions
	// because it never interprets them.
	first := strings.Fields(strings.FieldsFunc(line, func(r rune) bool { return r == ';' || r == '|' || r == '&' })[0])
	if len(first) == 0 {
		return false
	}
	name := path.Base(first[0])
	switch name {
	case "busybox":
		// Mirai and its descendants probe with "/bin/busybox <RANDOM>" and
		// wait for BusyBox's own error, which proves a real shell is
		// reading their input. Answering it keeps the bot on its script.
		if len(first) > 1 {
			sh.reply(first[1]+": applet not found\n", 127)
		} else {
			sh.reply("", 0)
		}
	case "exit", "logout":
		return true
	case "whoami":
		sh.reply("root\n", 0)
	case "id":
		sh.reply("uid=0(root) gid=0(root) groups=0(root)\n", 0)
	case "pwd":
		sh.reply("/root\n", 0)
	case "hostname":
		sh.reply(Hostname()+"\n", 0)
	case "uname":
		if len(first) > 1 && strings.Contains(first[1], "a") {
			sh.reply("Linux "+Hostname()+" 5.15.0-91-generic #101-Ubuntu SMP x86_64 x86_64 x86_64 GNU/Linux\n", 0)
		} else {
			sh.reply("Linux\n", 0)
		}
	case "echo":
		// echo is the commonest liveness probe ("echo ok"), so it is the
		// one command answered faithfully, without escape processing.
		sh.reply(strings.Join(first[1:], " ")+"\n", 0)
	case "cd", "export", "unset", "history", "true", "chmod", "ulimit":
		sh.reply("", 0)
	case "wget", "curl", "tftp", "ftpget":
		// Pretend the network is unreachable. The URL was already recorded
		// above, which is the forensic value; nothing is downloaded.
		sh.reply(name+": network is unreachable\n", 1)
	default:
		sh.reply("-bash: "+name+": command not found\n", 127)
	}
	return false
}

// destinations pulls host:port pairs and URLs out of a line so that the
// places an attacker wanted to fetch from are reported separately from the
// raw command text.
func destinations(line string) []string {
	var out []string
	for _, f := range strings.Fields(line) {
		f = strings.Trim(f, `"'`)
		for _, scheme := range []string{"http://", "https://", "ftp://", "tftp://"} {
			if rest, ok := strings.CutPrefix(f, scheme); ok {
				host, _, _ := strings.Cut(rest, "/")
				if host != "" {
					out = append(out, host)
				}
			}
		}
	}
	return out
}

func (sh *Shell) reply(s string, status int) {
	sh.status = status
	if s == "" || sh.written >= maxSessionOutput {
		return
	}
	b := []byte(s)
	if sh.term {
		b = bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
	}
	b = b[:min(len(b), maxSessionOutput-sh.written)]
	sh.written += len(b)
	sh.out.Write(b)
}

// raw writes s unchanged; used for prompts.
func (sh *Shell) raw(s string) {
	if s != "" {
		sh.out.Write([]byte(s))
	}
}

// Status is the exit status of the last command line, reported to SSH exec
// clients as exit-status.
func (sh *Shell) Status() int { return sh.status }

// Finish ends the session and reports whether the attacker dropped a file.
// This edition never reassembles files from shell input, so it always
// reports false; files uploaded over SFTP, SCP or FTP are captured by those
// emulators directly.
func (sh *Shell) Finish() bool { return false }

// fakeDirs is the handful of directories the SFTP emulator reports as
// existing, so that clients which stat their target before uploading proceed
// to the upload.
var fakeDirs = map[string]bool{
	"/": true, "/root": true, "/tmp": true, "/var": true, "/var/tmp": true,
	"/etc": true, "/home": true, "/usr": true, "/usr/bin": true, "/dev/shm": true,
}

// IsDir reports whether p is one of the directories the fake host has.
func IsDir(p string) bool { return fakeDirs[path.Clean(p)] }
