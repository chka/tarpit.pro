package webguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"time"
)

// DefaultLogs are the access logs webguard follows when none are configured.
var DefaultLogs = []string{
	"/var/log/nginx/access.log",
	"/var/log/apache2/access.log",
	"/var/log/httpd/access_log",
	coolifyProxyDir + "/access.log",
	"/var/log/traefik/access.log",
}

const maxLineBytes = 64 << 10

// FindLogs returns the default logs that exist.
func FindLogs() []string {
	var out []string
	for _, p := range DefaultLogs {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}

// tailer follows one log the way `tail -F` does: it starts at the end (old
// traffic is not news), drains the old file after a rename rotation before
// switching, restarts from zero on truncation, and waits for a missing file
// to (re)appear.
type tailer struct {
	path string
	poll time.Duration
	out  chan<- string

	f       *os.File
	r       *bufio.Reader
	info    os.FileInfo
	offset  int64
	partial []byte
}

func newTailer(path string, poll time.Duration, out chan<- string) *tailer {
	return &tailer{path: path, poll: poll, out: out}
}

func (t *tailer) run(ctx context.Context) {
	defer t.close()
	// Only the file present at startup is skipped to its end. A file that
	// appears later is new traffic from its first byte.
	if err := t.open(true); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("webguard: %s: %v", t.path, err)
	}
	tick := time.NewTicker(t.poll)
	defer tick.Stop()
	for {
		if t.f != nil {
			if !t.drain(ctx) {
				return
			}
			if !t.checkRotation(ctx) {
				return
			}
		} else if err := t.open(false); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("webguard: %s: %v", t.path, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (t *tailer) open(atEnd bool) error {
	f, err := os.Open(t.path)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	t.offset = 0
	if atEnd {
		if t.offset, err = f.Seek(0, io.SeekEnd); err != nil {
			f.Close()
			return err
		}
	}
	t.f, t.info, t.r, t.partial = f, info, bufio.NewReaderSize(f, 64<<10), nil
	return nil
}

func (t *tailer) close() {
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}
}

// drain sends every complete line available; false means ctx ended.
func (t *tailer) drain(ctx context.Context) bool {
	for {
		chunk, err := t.r.ReadSlice('\n')
		t.offset += int64(len(chunk))
		if len(t.partial)+len(chunk) <= maxLineBytes {
			t.partial = append(t.partial, chunk...)
		}
		if err == nil {
			line := string(t.partial)
			t.partial = t.partial[:0]
			select {
			case t.out <- line:
			case <-ctx.Done():
				return false
			}
			continue
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return true
	}
}

func (t *tailer) checkRotation(ctx context.Context) bool {
	cur, err := os.Stat(t.path)
	if err != nil {
		// Renamed away and not yet recreated: keep the old handle, the
		// server may still be writing to it until it reopens its logs.
		return true
	}
	if !os.SameFile(cur, t.info) {
		// The server may have written to the old file between our last
		// read and the rename; take that before letting go of it.
		if !t.drain(ctx) {
			return false
		}
		t.close()
		if err := t.open(false); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("webguard: %s: %v", t.path, err)
		}
		return true
	}
	if cur.Size() < t.offset {
		if _, err := t.f.Seek(0, io.SeekStart); err == nil {
			t.offset = 0
			t.r.Reset(t.f)
			t.partial = t.partial[:0]
		}
	}
	return true
}
