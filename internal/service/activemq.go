package service

// Apache ActiveMQ OpenWire, TCP port 61616.
//
// OpenWire is ActiveMQ's native binary broker protocol. Its unmarshaller in
// releases before 5.15.16, 5.16.7, 5.17.6 and 5.18.3 would build any
// Throwable class named in an ExceptionResponse with a single string
// argument. CVE-2023-46604 abuses that by naming Spring's
// ClassPathXmlApplicationContext with the URL of an XML bean definition, which
// the broker then fetches and runs. It was mass exploited within days of
// disclosure in October 2023 to drop ransomware and miners, and scanning for it
// has not stopped.
//
// A real broker speaks first with a WireFormatInfo command announcing its
// OpenWire version and options; exploit scripts read it (some check the
// ProviderVersion) before sending their single command. This emulator sends
// the WireFormatInfo of an ActiveMQ 5.15.15 broker, still vulnerable, then
// only records. The command stream is never unmarshalled: it is searched for
// the two Spring context class names the exploit uses and for http, https and
// ftp URLs, using OpenWire's two byte string length prefixes to cut each
// string out exactly.
//
// It captures the full stream as a file, the class names and URLs found and
// each URL's host and port as a destination. It never fetches the URL: the
// XML, and whatever it would have downloaded next, stays on the attacker's
// server, and the destination is reported instead.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/url"
)

func init() {
	Register("activemq", []int{61616}, serveActiveMQ)
}

// The search bounds: how many distinct matches one stream may report and the
// longest URL and class name kept. A real exploit carries one of each.
const (
	activemqMaxFound = 32
	activemqMaxURL   = 2048
	activemqMaxClass = 256
)

// activemqClasses are the classes CVE-2023-46604 instantiates through an
// ExceptionResponse to load a remote Spring XML.
var activemqClasses = [][]byte{
	[]byte("ClassPathXmlApplicationContext"),
	[]byte("FileSystemXmlApplicationContext"),
}

// activemqSchemes are the URL schemes Spring's resource loader fetches a
// context from.
var activemqSchemes = [][]byte{[]byte("http://"), []byte("https://"), []byte("ftp://")}

// activemqWireFormat is what a 5.15.15 broker sends first. That version is
// still vulnerable, which is the point. The frame is a 4 byte size, the
// WIREFORMAT_INFO type (1), the magic "ActiveMQ", OpenWire version 12 and a
// marshalled property map whose values carry OpenWire's primitive type tags
// (1 boolean, 5 int, 6 long, 9 string). The "Inital" misspelling is the
// broker's own property name.
var activemqWireFormat = func() []byte {
	type prop struct {
		key string
		v   any
	}
	props := []prop{
		{"TcpNoDelayEnabled", true},
		{"SizePrefixDisabled", false},
		{"CacheSize", int32(1024)},
		{"ProviderName", "ActiveMQ"},
		{"StackTraceEnabled", true},
		{"PlatformDetails", "JVM: 1.8.0_382, 25.382-b05, Private Build, OS: Linux, 5.15.0-91-generic, amd64"},
		{"CacheEnabled", true},
		{"TightEncodingEnabled", true},
		{"MaxFrameSize", int64(104857600)},
		{"MaxInactivityDuration", int64(30000)},
		{"MaxInactivityDurationInitalDelay", int64(10000)},
		{"ProviderVersion", "5.15.15"},
	}
	utf := func(b []byte, s string) []byte {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
		return append(b, s...)
	}
	m := binary.BigEndian.AppendUint32(nil, uint32(len(props)))
	for _, p := range props {
		m = utf(m, p.key)
		switch v := p.v.(type) {
		case bool:
			m = append(m, 1, 0)
			if v {
				m[len(m)-1] = 1
			}
		case int32:
			m = binary.BigEndian.AppendUint32(append(m, 5), uint32(v))
		case int64:
			m = binary.BigEndian.AppendUint64(append(m, 6), uint64(v))
		case string:
			m = utf(append(m, 9), v)
		}
	}
	body := append([]byte{0x01}, "ActiveMQ"...)
	body = binary.BigEndian.AppendUint32(body, 12)
	body = append(body, 1)
	body = binary.BigEndian.AppendUint32(body, uint32(len(m)))
	body = append(body, m...)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}()

// serveActiveMQ greets like a broker and keeps the OpenWire commands that
// follow; they are searched for the exploit's class and URL strings, never
// unmarshalled.
func serveActiveMQ(_ context.Context, s *Session) {
	if _, err := s.Write(activemqWireFormat); err != nil {
		return
	}
	data := weblogicT3Record(s, bufio.NewReaderSize(s, 4<<10), "openwire-stream.bin", nil)
	found := false
	for _, cls := range activemqClasses {
		for _, name := range activemqExpand(data, cls, activemqIsClassByte, activemqMaxClass) {
			s.AddCommand("activemq class " + name)
			found = true
		}
	}
	for _, scheme := range activemqSchemes {
		for _, u := range activemqExpand(data, scheme, activemqIsURLByte, activemqMaxURL) {
			s.AddCommand("activemq url " + u)
			if hp := activemqHostPort(u); hp != "" {
				s.AddDestination(hp)
			}
			found = true
		}
	}
	if found {
		s.SetAttackType("activemq_rce")
	}
}

// activemqExpand returns each occurrence of needle grown to the surrounding
// run of bytes ok accepts: backwards for a class's package, forwards for a
// URL's path. OpenWire strings carry a two-byte length, so where one fits the
// run it decides the bounds; a length byte can itself look like a letter. At
// most activemqMaxFound, each at most max long.
func activemqExpand(data, needle []byte, ok func(byte) bool, max int) []string {
	var out []string
	seen := map[string]bool{}
	back := needle[len(needle)-1] != '/'
	for off := 0; len(out) < activemqMaxFound; {
		i := bytes.Index(data[off:], needle)
		if i < 0 {
			break
		}
		i += off
		start, end := i, i+len(needle)
		if back {
			for start > 0 && i-start < max && ok(data[start-1]) {
				start--
			}
		}
		for end < len(data) && end-start < max && ok(data[end]) {
			end++
		}
		off = end
		start, end = activemqFitLength(data, start, i, end, back)
		if v := string(data[start:end]); !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// activemqFitLength narrows [start,end) to the string whose length prefix
// sits right before it, trying each start up to the needle at i when the
// start is unknown.
func activemqFitLength(data []byte, start, i, end int, back bool) (int, int) {
	last := start
	if back {
		last = i
	}
	for st := max(start, 2); st <= last; st++ {
		n := int(binary.BigEndian.Uint16(data[st-2:]))
		if back && st+n == end || !back && n >= i-st && st+n <= end && n > 0 {
			return st, st + n
		}
	}
	return start, end
}

// activemqIsClassByte accepts the bytes of a fully qualified Java class name.
func activemqIsClassByte(b byte) bool {
	return b == '.' || b == '_' || b == '$' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// activemqIsURLByte accepts printable ASCII other than space and the quote
// and angle bracket characters that delimit a URL inside XML or a string.
func activemqIsURLByte(b byte) bool {
	return b > 0x20 && b < 0x7f && b != '"' && b != '\'' && b != '<' && b != '>'
}

// activemqHostPort returns host:port for a destination, filling in the
// scheme's default port, or "" when the URL names no host.
func activemqHostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	if u.Port() != "" {
		return u.Host
	}
	port := map[string]string{"http": "80", "https": "443", "ftp": "21"}[u.Scheme]
	return net.JoinHostPort(u.Hostname(), port)
}
