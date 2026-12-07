package service

// Android Debug Bridge, TCP port 5555.
//
// adbd, the device side of ADB, listens on 5555 when network debugging is on.
// Many Android TV boxes, set top boxes and cheap phones ship with it enabled
// and without the RSA key authorisation the protocol supports, so anyone who
// connects gets a shell. Botnets of the Mirai family, cryptominers and
// droppers sweep 5555 continuously for exactly that.
//
// The wire format is the one in the Android source tree's ADB protocol
// documentation (protocol.txt): every message is a 24 byte little endian
// header (command, arg0, arg1, data length, data checksum and the command
// XORed with 0xffffffff as a magic) followed by the data. The emulator
// implements:
//
//   - CNXN, answered with a banner of an NVIDIA SHIELD TV whose feature list
//     matches a current adbd, and no AUTH challenge, as an unsecured device;
//   - OPEN of shell: and exec: services (with or without a command, and with
//     shell options such as shell,v2,raw), answered by the package's command
//     recorder in internal/service/shell;
//   - OPEN of sync:, the file transfer service, with SEND, DATA and DONE
//     (push), STAT, STA2, LST2, LIST and RECV (pull) and QUIT;
//   - WRTE, OKAY and CLSE stream bookkeeping.
//
// It captures every service opened, every shell line and every file pushed
// (the payload a dropper installs), with its device path. Pulls always fail
// with "No such file or directory" and stat reports files missing, so nothing
// of the host is ever exposed, and no command is ever executed: the shell is a
// string matcher. Flow control (waiting for OKAY before the next WRTE) is not
// enforced on the client, which real clients do not notice.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"strings"

	"github.com/tarpit-pro/tarpit-agent/internal/service/shell"
)

func init() {
	Register("adb", []int{5555}, serveADB)
}

const (
	adbCNXN = 0x4e584e43
	adbOPEN = 0x4e45504f
	adbOKAY = 0x59414b4f
	adbCLSE = 0x45534c43
	adbWRTE = 0x45545257
	adbAUTH = 0x48545541

	// adbVersion is A_VERSION as current adbd sends it; when both sides
	// are at this version the data checksum may be left zero.
	adbVersion = 0x01000001
	// adbMaxData is what we advertise and enforce; a larger declared length
	// ends the session rather than being allocated.
	adbMaxData = 256 << 10
	// adbMaxMessages bounds how much a flood of tiny messages can draw out.
	adbMaxMessages = 4096
	// adbMaxRequests counts what is inside messages: one WRTE can carry
	// thousands of sync requests or shell lines, most of which send nothing
	// back, so neither the message nor the output cap would stop them.
	adbMaxRequests = 1000
	adbMaxErrors   = 20
	// adbMaxStreams bounds open streams, each of which may hold a shell
	// and a push buffer.
	adbMaxStreams = 64
	// adbMaxCNXN allows a client to reconnect a couple of times on one
	// socket, as adb does after a version mismatch, but not to loop.
	adbMaxCNXN = 3
	// adbSyncMaxPath and adbSyncMaxChunk are adbd's own limits.
	adbSyncMaxPath  = 1024
	adbSyncMaxChunk = 64 << 10
	// adbSyncMaxPend is one sync request with its 8 byte header.
	adbSyncMaxPend = adbSyncMaxChunk + 8
	// adbPushMax bounds one recorded push; droppers are a few megabytes at
	// most and the session byte limit applies on top.
	adbPushMax = 8 << 20
	// adbMaxOut caps everything the session sends, so repeated opens of
	// output-heavy commands cannot draw more than this.
	adbMaxOut = 8 << 20
)

// adbBanner is the CNXN system identity: device type "device", then build
// properties and the feature list the client uses to choose sync and shell
// variants. A realistic feature list matters, because current adb clients
// pick protocol versions from it.
const adbBanner = "device::ro.product.name=sabrina;ro.product.model=SHIELD Android TV;ro.product.device=sabrina;features=cmd,stat_v2,ls_v2,fixed_push_mkdir,apex,abb,fixed_push_symlink_timestamp,abb_exec,remount_shell,track_app,sendrecv_v2,sendrecv_v2_brotli,sendrecv_v2_lz4,sendrecv_v2_zstd,sendrecv_v2_dry_run_send"

// adbStream is one OPENed service. local is the ID we assigned, remote the
// client's; every WRTE must carry both. A shell stream keeps its partial
// input line, a sync stream its partial request and the file being pushed.
type adbStream struct {
	local, remote uint32
	sync          bool
	sh            *shell.Shell
	line          []byte
	pend          []byte
	pushPath      string
	push          bytes.Buffer
}

type adbConn struct {
	s        *Session
	bw       *bufio.Writer
	streams  map[uint32]*adbStream
	nextID   uint32
	messages int
	errors   int
	requests int
	cnxn     int
	out      int
}

// request counts one unit of work found inside a message (a shell line or a
// sync request) and ends the session past adbMaxRequests.
func (a *adbConn) request() error {
	if a.requests++; a.requests > adbMaxRequests {
		return io.EOF
	}
	return nil
}

// send writes one message; every reply goes through it, so the output cap is
// enforced in one place. The checksum is the byte sum that protocol versions
// before 0x01000001 require; newer clients ignore it.

func (a *adbConn) send(cmd, arg0, arg1 uint32, data []byte) error {
	a.out += 24 + len(data)
	if a.out > adbMaxOut {
		return io.EOF
	}
	var sum uint32
	for _, b := range data {
		sum += uint32(b)
	}
	h := make([]byte, 24, 24+len(data))
	binary.LittleEndian.PutUint32(h[0:], cmd)
	binary.LittleEndian.PutUint32(h[4:], arg0)
	binary.LittleEndian.PutUint32(h[8:], arg1)
	binary.LittleEndian.PutUint32(h[12:], uint32(len(data)))
	binary.LittleEndian.PutUint32(h[16:], sum)
	binary.LittleEndian.PutUint32(h[20:], cmd^0xffffffff)
	a.bw.Write(append(h, data...))
	return a.bw.Flush()
}

// adbStreamOut turns shell output into WRTE messages on one stream.
type adbStreamOut struct {
	a  *adbConn
	st *adbStream
}

func (w adbStreamOut) Write(p []byte) (int, error) {
	for off := 0; off < len(p); off += adbMaxData {
		if err := w.a.send(adbWRTE, w.st.local, w.st.remote, p[off:min(len(p), off+adbMaxData)]); err != nil {
			return off, err
		}
	}
	return len(p), nil
}

// serveADB reads message headers and payloads until a bound is hit. The data
// checksum is not verified: newer clients send zero there, and a wrong one
// is no reason to stop recording.
func serveADB(_ context.Context, s *Session) {
	a := &adbConn{s: s, bw: bufio.NewWriter(s), streams: map[uint32]*adbStream{}, nextID: 1}
	defer a.finish()
	br := bufio.NewReaderSize(s, 8<<10)
	hdr := make([]byte, 24)
	var data bytes.Buffer
	for a.messages < adbMaxMessages && a.errors < adbMaxErrors {
		if _, err := io.ReadFull(br, hdr); err != nil {
			return
		}
		a.messages++
		cmd := binary.LittleEndian.Uint32(hdr[0:])
		arg0 := binary.LittleEndian.Uint32(hdr[4:])
		arg1 := binary.LittleEndian.Uint32(hdr[8:])
		n := binary.LittleEndian.Uint32(hdr[12:])
		if binary.LittleEndian.Uint32(hdr[20:]) != cmd^0xffffffff || n > adbMaxData {
			// Not ADB framing, so there is nothing to resynchronise on.
			return
		}
		data.Reset()
		// Grows only as the payload actually arrives.
		if _, err := io.CopyN(&data, br, int64(n)); err != nil {
			return
		}
		if err := a.handle(cmd, arg0, arg1, data.Bytes()); err != nil {
			return
		}
	}
}

// handle dispatches one message. Unknown streams get a CLSE, as adbd sends,
// so a confused client gives up instead of retrying.
func (a *adbConn) handle(cmd, arg0, arg1 uint32, data []byte) error {
	switch cmd {
	case adbCNXN:
		a.cnxn++
		if a.cnxn > adbMaxCNXN {
			a.errors++
			return nil
		}
		return a.send(adbCNXN, adbVersion, adbMaxData, []byte(adbBanner))
	case adbAUTH:
		// We never ask for auth, so a client offering it is out of order.
		a.errors++
		return nil
	case adbOPEN:
		return a.open(arg0, adbCString(data))
	case adbWRTE:
		st := a.streams[arg1]
		if st == nil || st.remote != arg0 {
			a.errors++
			return a.send(adbCLSE, 0, arg0, nil)
		}
		if err := a.send(adbOKAY, st.local, st.remote, nil); err != nil {
			return err
		}
		return a.write(st, data)
	case adbCLSE:
		if st := a.streams[arg1]; st != nil {
			a.closeStream(st)
			return a.send(adbCLSE, st.local, st.remote, nil)
		}
		return nil
	case adbOKAY:
		return nil
	}
	a.errors++
	return nil
}

// adbCString trims the NUL terminator OPEN destinations carry.
func adbCString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// open starts a service. shell:CMD and exec:CMD run one command and close the
// stream, as adbd does; a bare shell: is interactive and fed by later WRTEs.
// Every other service (tcp:, reboot:, framebuffer: and so on) is refused with
// CLSE, which is what a device that lacks it answers.
func (a *adbConn) open(remote uint32, svc string) error {
	a.s.AddCommand("adb open " + svc[:min(len(svc), 4096)])
	if len(a.streams) >= adbMaxStreams {
		a.errors++
		return a.send(adbCLSE, 0, remote, nil)
	}
	kind, arg, _ := strings.Cut(svc, ":")
	if i := strings.IndexByte(kind, ','); i >= 0 {
		// shell,v2,raw:cmd and the like carry options before the colon.
		kind = kind[:i]
	}
	st := &adbStream{local: a.nextID, remote: remote}
	a.nextID++
	switch kind {
	case "shell", "exec":
		a.s.SetAttackType("adb_dropper")
		a.streams[st.local] = st
		if err := a.send(adbOKAY, st.local, st.remote, nil); err != nil {
			return err
		}
		st.sh = shell.New(a.s, adbStreamOut{a, st})
		if strings.TrimSpace(arg) == "" {
			return nil
		}
		st.sh.Exec(arg)
		a.closeStream(st)
		return a.send(adbCLSE, st.local, st.remote, nil)
	case "sync":
		a.s.SetAttackType("adb_dropper")
		st.sync = true
		a.streams[st.local] = st
		return a.send(adbOKAY, st.local, st.remote, nil)
	}
	return a.send(adbCLSE, 0, remote, nil)
}

// write feeds one WRTE into an interactive shell or a sync stream. A WRTE is
// not a request boundary: shell lines and sync requests may be split across
// WRTEs or packed many to one, so both are reassembled here. A sync request
// is a 4 byte ID and a 4 byte little endian length followed by that many
// bytes, except DONE, whose length field is the file's mtime.
func (a *adbConn) write(st *adbStream, data []byte) error {
	if st.sh != nil {
		for len(data) > 0 {
			i := bytes.IndexAny(data, "\r\n")
			if i < 0 {
				if len(st.line)+len(data) > 4096 {
					a.errors++
					st.line = st.line[:0]
					return nil
				}
				st.line = append(st.line, data...)
				return nil
			}
			st.line = append(st.line, data[:i]...)
			data = data[i+1:]
			if err := a.request(); err != nil {
				return err
			}
			exit := st.sh.Exec(string(st.line))
			st.line = st.line[:0]
			if exit {
				a.closeStream(st)
				return a.send(adbCLSE, st.local, st.remote, nil)
			}
		}
		return nil
	}
	if !st.sync {
		return nil
	}
	if len(st.pend)+len(data) > adbSyncMaxPend+adbMaxData {
		a.errors++
		return a.send(adbCLSE, st.local, st.remote, nil)
	}
	st.pend = append(st.pend, data...)
	for len(st.pend) >= 8 {
		id := string(st.pend[:4])
		n := int(binary.LittleEndian.Uint32(st.pend[4:8]))
		if id == "DATA" && n > adbSyncMaxChunk || id != "DATA" && id != "DONE" && n > adbSyncMaxPath {
			a.errors++
			a.closeStream(st)
			return a.send(adbCLSE, st.local, st.remote, nil)
		}
		if id == "DONE" || id == "QUIT" {
			// DONE carries an mtime, not a length.
			n = 0
		}
		if len(st.pend) < 8+n {
			return nil
		}
		body := st.pend[8 : 8+n]
		if err := a.request(); err != nil {
			return err
		}
		if err := a.syncRequest(st, id, body); err != nil {
			return err
		}
		st.pend = st.pend[:copy(st.pend, st.pend[8+n:])]
	}
	return nil
}

// syncRequest answers one sync request. A push is SEND with "path,mode",
// DATA chunks and DONE, which the device acknowledges with OKAY; the file is
// recorded then. Every query reports the file missing.
func (a *adbConn) syncRequest(st *adbStream, id string, body []byte) error {
	out := adbStreamOut{a, st}
	zero := make([]byte, 16)
	switch id {
	case "SEND":
		path, _, _ := strings.Cut(string(body), ",")
		st.pushPath = path
		st.push.Reset()
		a.s.AddCommand("adb push " + path)
	case "DATA":
		if room := adbPushMax - st.push.Len(); room > 0 {
			st.push.Write(body[:min(len(body), room)])
		}
	case "DONE":
		if st.pushPath != "" {
			a.s.AddFile(st.pushPath, st.push.Bytes())
			st.pushPath = ""
			st.push.Reset()
		}
		_, err := out.Write([]byte("OKAY\x00\x00\x00\x00"))
		return err
	case "STAT", "LST2", "STA2":
		a.s.AddCommand("adb stat " + string(body))
		if id == "STAT" {
			_, err := out.Write(append([]byte("STAT"), zero[:12]...))
			return err
		}
		// stat_v2 replies are 72 bytes: ID, error, then the stat fields.
		// Error 2 (ENOENT) with everything else zero reads as missing,
		// which is what we want.
		rep := append([]byte(id), make([]byte, 68)...)
		binary.LittleEndian.PutUint32(rep[4:], 2)
		_, err := out.Write(rep)
		return err
	case "LIST":
		a.s.AddCommand("adb ls " + string(body))
		_, err := out.Write(append([]byte("DONE"), zero...))
		return err
	case "RECV":
		a.s.AddCommand("adb pull " + string(body))
		msg := "No such file or directory"
		rep := binary.LittleEndian.AppendUint32([]byte("FAIL"), uint32(len(msg)))
		_, err := out.Write(append(rep, msg...))
		return err
	case "QUIT":
		a.closeStream(st)
		return a.send(adbCLSE, st.local, st.remote, nil)
	default:
		a.errors++
	}
	return nil
}

// closeStream releases a stream, finishing its shell so pending output is
// recorded and saving any push the client abandoned before DONE.
func (a *adbConn) closeStream(st *adbStream) {
	delete(a.streams, st.local)
	if st.sh != nil {
		st.sh.Finish()
		st.sh = nil
	}
	if st.pushPath != "" && st.push.Len() > 0 {
		// A push cut off before DONE still carried the payload.
		a.s.AddFile(st.pushPath, st.push.Bytes())
	}
	st.pushPath = ""
	st.push.Reset()
}

// finish closes every stream still open when the connection ends.
func (a *adbConn) finish() {
	for _, st := range a.streams {
		a.closeStream(st)
	}
}
