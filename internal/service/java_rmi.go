package service

// Java RMI registry, JRMP on TCP port 1099.
//
// Java Remote Method Invocation runs over JRMP, the Java Remote Method
// Protocol described in the Java RMI specification (chapter 10, "RMI Wire
// Protocol"). Arguments and return values are Java serialised objects, so an
// exposed RMI registry is a deserialisation endpoint: an attacker sends a
// bind or lookup call whose argument is a gadget chain (built with tools such
// as ysoserial) that runs a command while the server deserialises it.
//
// The client opens with "JRMI", a two byte version and a protocol byte. For
// StreamProtocol the server answers ProtocolAck followed by the client's
// host and port as it sees them; SingleOpProtocol needs no answer; anything
// else gets ProtocolNotSupported. This emulator does exactly that, which is
// all scanners check before sending the call, and then records the rest of the
// stream as a file. A client that does not open with "JRMI" is recorded too.
//
// It captures the protocol requested and the raw call stream, flagging Java
// serialisation inside it. Nothing is deserialised or parsed past the
// header: the bytes are stored as evidence and the session ends when the
// client stops sending.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
)

func init() {
	Register("java_rmi", []int{1099}, serveJavaRMI)
}

// JRMP protocol and acknowledgement bytes from the RMI wire protocol.
const (
	javaRMIStreamProtocol   = 0x4b
	javaRMISingleOpProtocol = 0x4c
	javaRMIMultiplex        = 0x4d
	javaRMIProtocolAck      = 0x4e
	javaRMIProtocolNotSupp  = 0x4f
)

// serveJavaRMI answers the JRMP handshake like a registry and keeps the call
// stream that follows, which is where serialized gadget chains travel.
func serveJavaRMI(_ context.Context, s *Session) {
	br := bufio.NewReaderSize(s, 4<<10)
	s.SetAttackType("java_deserialization")
	hdr := make([]byte, 7)
	n, err := io.ReadFull(br, hdr)
	if err != nil || !bytes.Equal(hdr[:4], []byte("JRMI")) {
		weblogicT3Record(s, br, "jrmp-stream.bin", hdr[:n])
		return
	}
	s.AddCommand("jrmi protocol " + javaRMIProtocolName(hdr[6]))
	switch hdr[6] {
	case javaRMIStreamProtocol:
		// ProtocolAck, then the client endpoint as the server sees it in
		// Java's modified UTF-8 (length prefixed) and an int port.
		host, port := "0.0.0.0", 0
		if a, ok := s.RemoteAddr().(*net.TCPAddr); ok {
			host, port = a.IP.String(), a.Port
		}
		ack := []byte{javaRMIProtocolAck}
		ack = binary.BigEndian.AppendUint16(ack, uint16(len(host)))
		ack = append(ack, host...)
		ack = binary.BigEndian.AppendUint32(ack, uint32(port))
		if _, err := s.Write(ack); err != nil {
			return
		}
	case javaRMISingleOpProtocol:
		// No acknowledgement: the call follows the header directly.
	default:
		s.Write([]byte{javaRMIProtocolNotSupp})
	}
	weblogicT3Record(s, br, "jrmp-stream.bin", nil)
}

func javaRMIProtocolName(b byte) string {
	switch b {
	case javaRMIStreamProtocol:
		return "stream"
	case javaRMISingleOpProtocol:
		return "singleop"
	case javaRMIMultiplex:
		return "multiplex"
	}
	return "unknown"
}
