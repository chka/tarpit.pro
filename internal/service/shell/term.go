package shell

import (
	"bufio"
	"io"
)

// Run is an interactive terminal session: it echoes what it reads, handles
// backspace and Ctrl-C/Ctrl-D, and returns whether anything was dropped.
func Run(rec Recorder, rw io.ReadWriter, prompt string) bool {
	sh := New(rec, rw)
	sh.Serve(rw, prompt, true)
	return sh.Finish()
}

// Serve reads command lines until exit or the reader ends. With term set it
// behaves like a tty: input is echoed and output uses CRLF. Input is read
// through a buffer, so a bot that sends everything up front still gets every
// line answered in order.
func (sh *Shell) Serve(r io.Reader, prompt string, term bool) {
	sh.term = term
	br := bufio.NewReader(r)
	var line, echo []byte
	flush := func() {
		if len(echo) > 0 {
			sh.out.Write(echo)
			echo = echo[:0]
		}
	}
	sh.raw(prompt)
	lastCR := false
	for {
		// Echo is batched per read so a pipelined line costs one write, not
		// one per byte.
		if br.Buffered() == 0 {
			flush()
		}
		b, err := br.ReadByte()
		if err != nil {
			flush()
			return
		}
		cr := lastCR
		lastCR = false
		switch {
		case cr && (b == '\n' || b == 0):
		case b == '\r' || b == '\n':
			lastCR = b == '\r'
			if term {
				echo = append(echo, '\r', '\n')
			}
			flush()
			if sh.Exec(string(line)) {
				return
			}
			line = line[:0]
			sh.raw(prompt)
		case term && (b == 0x7f || b == 0x08):
			if len(line) > 0 {
				line = line[:len(line)-1]
				echo = append(echo, '\b', ' ', '\b')
			}
		case term && b == 0x03:
			line = line[:0]
			echo = append(echo, "^C\r\n"+prompt...)
		case term && b == 0x04:
			if len(line) == 0 {
				flush()
				sh.raw("logout\r\n")
				return
			}
		case term && b == 0x1b:
			skipEscape(br)
		default:
			if len(line) < maxLine {
				line = append(line, b)
				if term {
					echo = append(echo, b)
				}
			}
		}
	}
}

// skipEscape drops an arrow key or other CSI/SS3 sequence; there is no
// history or cursor movement to drive.
func skipEscape(br *bufio.Reader) {
	b, err := br.ReadByte()
	if err != nil {
		return
	}
	switch b {
	case 'O':
		br.ReadByte()
	case '[':
		for i := 0; i < 16; i++ {
			if c, err := br.ReadByte(); err != nil || (c >= 0x40 && c <= 0x7e) {
				return
			}
		}
	}
}
