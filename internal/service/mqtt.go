package service

// MQTT emulator.
//
// MQTT is the publish and subscribe protocol of IoT devices and building and
// industrial telemetry, specified by OASIS as MQTT 3.1.1 and MQTT 5.0 (the
// older 3.1 is also in the field). Every control packet starts with a byte
// holding the packet type in its high nibble and flags in the low one,
// followed by a "remaining length" in a variable-length encoding of 7 bits
// per byte, at most four bytes. Strings are a 2-byte big-endian length and
// UTF-8 bytes. Version 5 adds a property block, itself length-prefixed, to
// most packets.
//
// Who connects: scanners looking for brokers that accept anonymous
// connections, which are common, and then subscribing to "#" (every topic)
// to harvest telemetry, credentials and device commands; and attackers who
// publish to control topics to drive devices, or use a broker as a botnet's
// command channel.
//
// Why it answers the way it does: the emulator behaves as an open broker,
// the misconfiguration being looked for. Every CONNECT is accepted, with or
// without credentials, every subscription is granted at the requested QoS
// and every publish is acknowledged with the QoS 1 or 2 flow the client
// expects. It is a broker with no other clients, so nothing is ever
// delivered back.
//
// What it captures: the protocol level and client ID (client IDs often name
// the tool or the device it pretends to be), the username and password when
// either is sent, the will topic and payload, every topic filter subscribed
// and unsubscribed and every publish: topic, QoS and payload, with payloads
// over mqttShow bytes kept whole as files.
//
// Where it stops: there is no retained state and no message routing; packet
// types the emulator does not serve are read and ignored, and a client that
// sends anything but CONNECT first is disconnected, as the specification
// requires.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
)

func init() {
	Register("mqtt", []int{1883}, func(ctx context.Context, s *Session) { serveMQTT(ctx, s, false) })
	Register("mqtts", []int{8883}, func(ctx context.Context, s *Session) { serveMQTT(ctx, s, true) })
}

const (
	// mqttMaxPacket bounds one packet. The protocol allows 256 MiB; real
	// telemetry and commands are far smaller, and 1 MiB still admits a
	// payload dropper.
	mqttMaxPacket = 1 << 20
	// mqttMaxPackets ends a session after this many packets.
	mqttMaxPackets = 1000
	// mqttMaxRecord bounds the commands recorded per session.
	mqttMaxRecord = 200
	// mqttShow truncates strings in the record; a longer publish payload is
	// also kept as a file.
	mqttShow = 256
)

// mqttReadPacket reads one control packet. The remaining length is client
// controlled, so the body grows only with bytes that actually arrive. A fifth
// length byte is a protocol error: four bytes already encode the maximum.
func mqttReadPacket(r io.Reader) (typ byte, body []byte, err error) {
	var h [1]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	n, mult := 0, 1
	for i := 0; ; i++ {
		if i == 4 {
			return 0, nil, fmt.Errorf("mqtt: bad remaining length")
		}
		var b [1]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return
		}
		n += int(b[0]&0x7f) * mult
		mult *= 128
		if b[0]&0x80 == 0 {
			break
		}
	}
	if n > mqttMaxPacket {
		return 0, nil, fmt.Errorf("mqtt: packet too large")
	}
	var buf bytes.Buffer
	if _, err = io.CopyN(&buf, r, int64(n)); err != nil {
		return
	}
	return h[0], buf.Bytes(), nil
}

// mqttStr reads a length-prefixed string.
func mqttStr(b []byte) (string, []byte, bool) {
	if len(b) < 2 {
		return "", nil, false
	}
	n := int(b[0])<<8 | int(b[1])
	if len(b) < 2+n {
		return "", nil, false
	}
	return string(b[2 : 2+n]), b[2+n:], true
}

// mqttProps skips a v5 property block: a variable-length byte count followed
// by that many bytes of properties. Their content (session expiry, user
// properties and the like) is not recorded.
func mqttProps(b []byte) ([]byte, bool) {
	n, mult := 0, 1
	for i := 0; ; i++ {
		if i >= 4 || i >= len(b) {
			return nil, false
		}
		n += int(b[i]&0x7f) * mult
		mult *= 128
		if b[i]&0x80 == 0 {
			b = b[i+1:]
			break
		}
	}
	if n > len(b) {
		return nil, false
	}
	return b[n:], true
}

func mqttShort(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// serveMQTT serves one broker connection, plain on 1883 or TLS from the
// first byte on 8883. Packet types are the numbers from the specification:
// 1 CONNECT, 3 PUBLISH, 6 PUBREL, 8 SUBSCRIBE, 10 UNSUBSCRIBE, 12 PINGREQ
// and 14 DISCONNECT. Replies are built by hand with a one-byte remaining
// length, which is why acknowledgements with a list of codes are bounded
// below 128 bytes.
func serveMQTT(ctx context.Context, s *Session, implicit bool) {
	l := newMailpiTLS(s, "mqtt")
	defer l.finish()
	defer s.SetAttackType("mqtt_access")
	if implicit && !l.upgrade() {
		return
	}
	conn := l.conn
	var r io.Reader = conn
	if l.plain != nil {
		r = io.TeeReader(conn, l.plain)
	}
	recorded, pubs := 0, 0
	rec := func(format string, a ...any) {
		if recorded < mqttMaxRecord {
			recorded++
			s.AddCommand(fmt.Sprintf(format, a...))
		}
	}
	v5, connected := false, false
	for n := 0; n < mqttMaxPackets && ctx.Err() == nil; n++ {
		h, b, err := mqttReadPacket(r)
		if err != nil {
			return
		}
		typ := h >> 4
		if !connected && typ != 1 {
			return
		}
		switch typ {
		case 1:
			if connected {
				return
			}
			ok := true
			var proto string
			if proto, b, ok = mqttStr(b); !ok || len(b) < 4 {
				return
			}
			// Protocol level, connect flags and a 2-byte keep-alive follow
			// the protocol name. Level 4 is 3.1.1, 5 is 5.0 and 3 is 3.1.
			level, flags := b[0], b[1]
			b = b[4:]
			v5 = level == 5
			if v5 {
				if b, ok = mqttProps(b); !ok {
					return
				}
			}
			var id, wt, user, pass string
			if id, b, ok = mqttStr(b); !ok {
				return
			}
			// Flag 0x04 is the will flag; 0x80 and 0x40 announce a
			// username and a password, in that order in the payload.
			if flags&0x04 != 0 {
				if v5 {
					if b, ok = mqttProps(b); !ok {
						return
					}
				}
				if wt, b, ok = mqttStr(b); !ok {
					return
				}
				var wp string
				if wp, b, ok = mqttStr(b); !ok {
					return
				}
				rec("mqtt will topic=%s payload=%s", mqttShort(wt, mqttShow), mqttShort(wp, mqttShow))
			}
			if flags&0x80 != 0 {
				if user, b, ok = mqttStr(b); !ok {
					return
				}
			}
			if flags&0x40 != 0 {
				if pass, _, ok = mqttStr(b); !ok {
					return
				}
			}
			rec("mqtt connect %s level=%d client_id=%s", mqttShort(proto, 16), level, mqttShort(id, mqttShow))
			if flags&0xc0 != 0 {
				s.AddCredential(mqttShort(user, mqttShow), mqttShort(pass, mqttShow))
			}
			connected = true
			// CONNACK with session-present 0 and return code 0, accepted.
			// Version 5 adds an empty property block.
			ack := []byte{0x20, 2, 0, 0}
			if v5 {
				ack = []byte{0x20, 3, 0, 0, 0}
			}
			if _, err := conn.Write(ack); err != nil {
				return
			}
		case 8:
			if len(b) < 2 {
				return
			}
			id := b[:2]
			b = b[2:]
			if v5 {
				var ok bool
				if b, ok = mqttProps(b); !ok {
					return
				}
			}
			codes := []byte{}
			for len(b) > 0 {
				f, rest, ok := mqttStr(b)
				if !ok || len(rest) < 1 {
					return
				}
				rec("mqtt subscribe %s", mqttShort(f, mqttShow))
				// Grant the requested QoS; 3 is invalid and gets 0x80,
				// the failure code in both versions.
				q := rest[0] & 3
				if q == 3 {
					q = 0x80
				}
				codes = append(codes, q)
				b = rest[1:]
			}
			out := append([]byte{0x90, byte(2 + len(codes))}, id...)
			if v5 {
				out = append([]byte{0x90, byte(3 + len(codes))}, id...)
				out = append(out, 0)
			}
			if len(codes) > 120 {
				return
			}
			if _, err := conn.Write(append(out, codes...)); err != nil {
				return
			}
		case 10:
			if len(b) < 2 {
				return
			}
			id := b[:2]
			b = b[2:]
			if v5 {
				var ok bool
				if b, ok = mqttProps(b); !ok {
					return
				}
			}
			nf := 0
			for len(b) > 0 {
				f, rest, ok := mqttStr(b)
				if !ok {
					return
				}
				rec("mqtt unsubscribe %s", mqttShort(f, mqttShow))
				nf++
				b = rest
			}
			out := append([]byte{0xb0, 2}, id...)
			if v5 && nf <= 120 {
				out = append([]byte{0xb0, byte(3 + nf)}, id...)
				out = append(out, 0)
				out = append(out, make([]byte, nf)...)
			}
			if _, err := conn.Write(out); err != nil {
				return
			}
		case 3:
			qos := (h >> 1) & 3
			topic, rest, ok := mqttStr(b)
			if !ok {
				return
			}
			var id []byte
			if qos > 0 {
				if len(rest) < 2 {
					return
				}
				id, rest = rest[:2], rest[2:]
			}
			if v5 {
				if rest, ok = mqttProps(rest); !ok {
					return
				}
			}
			pubs++
			rec("mqtt publish topic=%s qos=%d payload=%s", mqttShort(topic, mqttShow), qos, mqttShort(strings.ToValidUTF8(string(rest), "?"), mqttShow))
			if len(rest) > mqttShow {
				s.AddFile(fmt.Sprintf("mqtt-publish-%d.bin", pubs), rest)
			}
			// QoS 1 is acknowledged with PUBACK; QoS 2 with PUBREC, after
			// which the client sends PUBREL and gets PUBCOMP (case 6).
			switch qos {
			case 1:
				_, err = conn.Write(append([]byte{0x40, 2}, id...))
			case 2:
				_, err = conn.Write(append([]byte{0x50, 2}, id...))
			}
			if err != nil {
				return
			}
		case 6:
			if len(b) < 2 {
				return
			}
			if _, err := conn.Write(append([]byte{0x70, 2}, b[:2]...)); err != nil {
				return
			}
		case 12:
			if _, err := conn.Write([]byte{0xd0, 0}); err != nil {
				return
			}
		case 14:
			return
		}
	}
}
