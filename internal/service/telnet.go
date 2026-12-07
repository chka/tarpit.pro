package service

// Telnet emulator.
//
// Telnet (RFC 854) is a byte stream with in-band commands: the byte 0xFF
// (IAC, "interpret as command") introduces option negotiation (WILL, WONT, DO
// or DONT followed by an option number, RFC 855) and subnegotiation blocks,
// SB ... IAC SE. Echo is option 1 (RFC 857), suppress go-ahead is
// option 3 (RFC 858) and window size, NAWS, is option 31 (RFC 1073).
//
// Who connects: Telnet is the home of the IoT botnets. Mirai and its many
// descendants scan ports 23 and 2323, log in with factory default
// credentials for cameras, routers and DVRs, then probe the shell (enable,
// system, sh, "/bin/busybox <TAG>") and push a binary by wget, tftp or echo
// into a file.
//
// Why it answers the way it does: the server opens as a stock Linux telnetd
// does, offering to echo and to suppress go-ahead and asking for the window
// size, then shows "<hostname> login:" and "Password:" prompts. Bots match
// on those prompt strings, so they are reproduced exactly; negotiation the
// server did not ask for is declined so clients that answer every request
// cannot loop. Logins fail with "Login incorrect" until the source has made
// DefaultLoginAfter attempts, then a BusyBox shell is offered, which is what
// the botnets expect to find on an embedded device.
//
// What it captures: every username and password pair (a username whose
// client left before the password prompt is kept with an empty password) and
// everything the shell session records: commands, fetch destinations and
// dropped files.
//
// Where it stops: commands go to the emulated shell in package shell and are
// never executed. Negotiation is answered, never acted on: the window size
// and any terminal type subnegotiation are read and discarded.

import (
	"bufio"
	"context"
	"io"

	"github.com/tarpit-pro/tarpit-agent/internal/service/shell"
)

func init() {
	Register("telnet", []int{23, 2323}, serveTelnet)
}

const (
	iac  = 255
	dont = 254
	do   = 253
	wont = 252
	will = 251
	sb   = 250
	se   = 240

	optEcho = 1
	optSGA  = 3
	optNAWS = 31

	// maxTelnetLine bounds a login or password line. Longer input is
	// dropped rather than buffered, since no real credential needs it.
	maxTelnetLine = 1024
)

// telnetConn strips telnet negotiation from the byte stream and answers it.
// Bots interleave IAC sequences with credentials and commands, so the
// stripping happens per byte, below both the login prompts and the shell.
type telnetConn struct {
	s       *Session
	br      *bufio.Reader
	replied map[uint16]bool
	skipLF  bool
}

func newTelnetConn(s *Session) *telnetConn {
	return &telnetConn{s: s, br: bufio.NewReader(s), replied: map[uint16]bool{}}
}

func (c *telnetConn) Write(p []byte) (int, error) { return c.s.Write(p) }

// negotiate sends each (verb, option) at most once, so two peers that both
// answer every request cannot loop.
func (c *telnetConn) negotiate(verb, opt byte) {
	k := uint16(verb)<<8 | uint16(opt)
	if c.replied[k] {
		return
	}
	c.replied[k] = true
	c.s.Write([]byte{iac, verb, opt})
}

// readByte returns the next data byte, consuming and answering any telnet
// commands in front of it.
func (c *telnetConn) readByte() (byte, error) {
	for {
		b, err := c.br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != iac {
			return b, nil
		}
		cmd, err := c.br.ReadByte()
		if err != nil {
			return 0, err
		}
		switch cmd {
		case will, wont, do, dont:
			opt, err := c.br.ReadByte()
			if err != nil {
				return 0, err
			}
			c.answer(cmd, opt)
		case sb:
			if err := c.skipSub(); err != nil {
				return 0, err
			}
		}
		// IAC IAC is a literal 0xFF, which no command or credential needs,
		// and every other two-byte command carries nothing to keep.
	}
}

// answer accepts only the options the server itself offered or asked for:
// the client may send window size and suppress go-ahead (WILL), and may ask
// the server to echo and suppress go-ahead (DO). Anything else is declined
// once. WONT and DONT need no reply, as RFC 854 requires acknowledging only
// a change of state.
func (c *telnetConn) answer(cmd, opt byte) {
	switch cmd {
	case will:
		if opt != optNAWS && opt != optSGA {
			c.negotiate(dont, opt)
		}
	case do:
		if opt != optEcho && opt != optSGA {
			c.negotiate(wont, opt)
		}
	}
}

// skipSub discards a subnegotiation block up to IAC SE. Its content (window
// size, terminal type) is not needed for anything the emulator records.
func (c *telnetConn) skipSub() error {
	for {
		b, err := c.br.ReadByte()
		if err != nil {
			return err
		}
		if b != iac {
			continue
		}
		n, err := c.br.ReadByte()
		if err != nil || n == se {
			return err
		}
	}
}

// Read gives the shell the data bytes already buffered without waiting for
// more, so a pipelined bot's lines arrive together.
func (c *telnetConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b, err := c.readByte()
	if err != nil {
		return 0, err
	}
	// The LF of the CR LF that ended the last password must not reach the
	// shell as an empty command.
	for c.skipLF && (b == '\n' || b == 0) {
		c.skipLF = false
		if b, err = c.readByte(); err != nil {
			return 0, err
		}
	}
	c.skipLF = false
	p[0] = b
	n := 1
	for n < len(p) && c.br.Buffered() > 0 {
		b, err := c.readByte()
		if err != nil {
			break
		}
		p[n] = b
		n++
	}
	return n, nil
}

// readLine reads one line, echoing it when echo is set. CR LF, CR NUL and a
// bare LF all end a line, in whichever form the client chose.
func (c *telnetConn) readLine(echo bool) (string, error) {
	var line []byte
	for {
		b, err := c.readByte()
		if err != nil {
			return string(line), err
		}
		skip := c.skipLF
		c.skipLF = false
		switch {
		case skip && (b == '\n' || b == 0):
		case b == '\r' || b == '\n':
			c.skipLF = b == '\r'
			return string(line), nil
		case b == 0x7f || b == 0x08:
			if len(line) > 0 {
				line = line[:len(line)-1]
				if echo {
					c.s.Write([]byte("\b \b"))
				}
			}
		case b == 0:
		default:
			if len(line) < maxTelnetLine {
				line = append(line, b)
				if echo {
					c.s.Write([]byte{b})
				}
			}
		}
	}
}

// serveTelnet runs the login loop, then hands a successful login to the
// emulated shell. The opening negotiation matches what a Linux telnetd sends:
// the server echoes (so the client turns its local echo off, which is what
// hides the password) and suppresses go-ahead, and it asks for the window
// size.
func serveTelnet(ctx context.Context, s *Session) {
	c := newTelnetConn(s)
	c.negotiate(will, optEcho)
	c.negotiate(will, optSGA)
	c.negotiate(do, optNAWS)

	user := ""
	for s.LoginAttempts() < DefaultLoginAfter {
		io.WriteString(c, "\r\n"+hostnameShort()+" login: ")
		u, err := c.readLine(true)
		if u == "" && err != nil {
			break
		}
		if u == "" {
			continue
		}
		io.WriteString(c, "\r\nPassword: ")
		p, perr := c.readLine(false)
		if perr != nil && p == "" {
			// A client that left between the two prompts still gave a name.
			s.AddCredential(u, "")
			break
		}
		io.WriteString(c, "\r\n")
		s.AddCredential(u, p)
		user = u
		if s.LoginAttempts() < DefaultLoginAfter {
			io.WriteString(c, "Login incorrect\r\n")
		}
		if perr != nil {
			break
		}
	}
	if s.LoginAttempts() < DefaultLoginAfter {
		if s.LoginAttempts() > 0 {
			s.SetAttackType("telnet_bruteforce")
		}
		return
	}
	s.SetAttackType("telnet_session")

	prompt := "$ "
	if user == "root" {
		prompt = "# "
	}
	io.WriteString(c, "\r\nBusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) built-in shell (ash)\r\nEnter 'help' for a list of built-in commands.\r\n\r\n")
	if shell.Run(s, c, prompt) {
		s.SetAttackType("telnet_dropper")
	}
}
