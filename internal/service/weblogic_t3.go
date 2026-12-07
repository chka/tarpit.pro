package service

// Oracle WebLogic T3, TCP port 7001.
//
// T3 is WebLogic Server's proprietary RMI transport, served on the same port
// as its HTTP console. Like JRMP it carries Java serialised objects, and a
// long run of WebLogic CVEs (CVE-2015-4852, CVE-2018-2628, CVE-2020-2555 and
// others) are deserialisation gadget chains delivered over it. Mass scanners
// connect, send the text handshake and check the server's version line before
// sending a chain.
//
// The handshake is text: the client sends "t3 <version>" and a few
// "key:value" lines ending with a blank line, and the server answers
// "HELO:<version>.false" with its own parameters (AS, the abbreviation table
// size; HL, the header length; MS, the maximum message size). This emulator
// answers as WebLogic 12.2.1.3, a version the published chains target, and
// then records everything the client sends as one file. Clients that are not
// T3 at all (IIOP, HTTP, garbage) are recorded the same way without a reply.
//
// It captures the handshake line and the raw stream, flagging the Java
// serialisation magic inside it. The stream is never parsed beyond that
// search and never deserialised.
//
// weblogicT3Record, defined here, is the shared recorder the Java RMI and
// ActiveMQ emulators use for their streams as well.

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strings"
)

func init() {
	Register("weblogic_t3", []int{7001}, serveWebLogicT3)
}

const (
	weblogicT3Hello = "HELO:12.2.1.3.0.false\nAS:2048\nHL:19\nMS:10000000\n\n"
	// weblogicT3MaxHead bounds the text handshake; a real one is under 100
	// bytes.
	weblogicT3MaxHead = 1024
	// weblogicT3MaxLines bounds the handshake's key:value lines; a real
	// client sends three or four.
	weblogicT3MaxLines = 16
)

// javaSerialMagic opens every Java serialization stream; gadget chains ride
// in one, so its presence is what marks a deserialization attempt.
var javaSerialMagic = []byte{0xac, 0xed, 0x00, 0x05}

// weblogicT3StreamMax keeps one recorded stream well inside the session's
// file budget; gadget chains are tens of kilobytes.
const weblogicT3StreamMax = 4 << 20

// weblogicT3Record keeps everything the client sends until it stops as a file,
// head first (bytes the caller already read while deciding what the client
// is). The bytes are only stored, never deserialized or parsed beyond a magic
// search. The data is returned for callers that search it further.
func weblogicT3Record(s *Session, r io.Reader, name string, head []byte) []byte {
	data, _ := io.ReadAll(io.LimitReader(r, weblogicT3StreamMax-int64(len(head))))
	if len(head) > 0 {
		data = append(head, data...)
	}
	if len(data) == 0 {
		return nil
	}
	s.AddFile(name, data)
	if bytes.Contains(data, javaSerialMagic) {
		s.AddExploit("Java Deserialization (ACED0005)")
	}
	return data
}

func serveWebLogicT3(_ context.Context, s *Session) {
	br := bufio.NewReaderSize(s, 4<<10)
	s.SetAttackType("java_deserialization")
	first, err := br.ReadSlice('\n')
	head := append([]byte(nil), first...)
	if err != nil || !bytes.HasPrefix(bytes.ToLower(first), []byte("t3")) {
		// Not a T3 client (IIOP, HTTP, junk or a line too long): keep what
		// it sends.
		weblogicT3Record(s, br, "t3-stream.bin", head)
		return
	}
	s.AddCommand(strings.TrimSpace(string(first)))
	// The rest of the handshake is key:value lines up to a blank one.
	for lines := 0; lines < weblogicT3MaxLines && len(head) < weblogicT3MaxHead; lines++ {
		line, err := br.ReadSlice('\n')
		if err != nil {
			weblogicT3Record(s, br, "t3-stream.bin", append([]byte(nil), line...))
			return
		}
		head = append(head, line...)
		if len(bytes.TrimSpace(line)) == 0 {
			break
		}
	}
	if _, err := io.WriteString(s, weblogicT3Hello); err != nil {
		return
	}
	weblogicT3Record(s, br, "t3-stream.bin", nil)
}
