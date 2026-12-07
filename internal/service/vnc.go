package service

// VNC emulator.
//
// VNC speaks the Remote Framebuffer protocol, RFB, specified in RFC 6143.
// The server sends a 12-byte version string ("RFB 003.008\n"), the client
// answers with the version it will use, and the two agree a security type.
// From 3.7 the server lists the types it offers and the client picks one; in
// 3.3 the server simply announces the type. Type 2, "VNC Authentication", is
// a DES challenge and response: the server sends 16 random bytes and the
// client returns them encrypted with a key derived from the password, which
// VNC truncates to 8 characters. The server then sends a 4-byte
// SecurityResult, 0 for success and 1 for failure, followed from 3.8 by a
// reason string.
//
// Who connects: scanners cataloguing open desktops and bots guessing VNC
// passwords, which are short and often left at defaults on kiosks,
// industrial panels and home machines.
//
// Why it answers the way it does: the server offers only VNC Authentication,
// which is what an ordinary password-protected server offers, and adapts to
// whichever protocol version the client chose so that clients of every age
// reach the challenge. Every response fails, since a successful login would
// have to stream a desktop.
//
// What it captures: the client's protocol version, which helps tell tools
// apart, and the challenge with the client's response. That pair is enough
// to recover the password offline by trying candidate keys, so it is recorded
// as "vnc_des <challenge>:<response>" rather than discarded.
//
// Where it stops: always at the SecurityResult. No framebuffer is served and
// no client message after authentication is read.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"strings"
)

func init() {
	Register("vnc", []int{5900}, serveVNC)
}

const vncFailReason = "Authentication failed"

// serveVNC runs one RFB handshake up to the failed SecurityResult. Version
// strings are compared as text: the minor version is three zero-padded
// digits, so string order matches numeric order, and non-standard versions
// such as Apple's 3.889 fall into the 3.8 branch, which is how real servers
// treat them.
func serveVNC(ctx context.Context, s *Session) {
	defer s.SetAttackType("vnc_auth")
	br := bufio.NewReaderSize(s, 4<<10)
	if _, err := io.WriteString(s, "RFB 003.008\n"); err != nil {
		return
	}
	var ver [12]byte
	if _, err := io.ReadFull(br, ver[:]); err != nil {
		return
	}
	v := string(ver[:])
	if !strings.HasPrefix(v, "RFB ") || v[11] != '\n' {
		return
	}
	s.AddCommand("vnc_version " + strings.TrimSpace(v[4:]))
	minor := v[8:11]
	switch {
	case minor < "007":
		// RFB 3.3 has no negotiation: the server dictates the type.
		if _, err := s.Write([]byte{0, 0, 0, 2}); err != nil {
			return
		}
	default:
		// One security type offered: 2, VNC Authentication.
		if _, err := s.Write([]byte{1, 2}); err != nil {
			return
		}
		sel, err := br.ReadByte()
		if err != nil {
			return
		}
		if sel != 2 {
			vncFail(s, minor)
			return
		}
	}
	var chal [16]byte
	rand.Read(chal[:])
	if _, err := s.Write(chal[:]); err != nil {
		return
	}
	var resp [16]byte
	if _, err := io.ReadFull(br, resp[:]); err != nil {
		return
	}
	s.AddCommand("vnc_des " + hex.EncodeToString(chal[:]) + ":" + hex.EncodeToString(resp[:]))
	vncFail(s, minor)
}

// vncFail sends SecurityResult 1 (failed). The reason string is a 4-byte
// big-endian length and the text; the constant is short enough that only the
// low byte of the length is ever non-zero.
func vncFail(s *Session, minor string) {
	out := []byte{0, 0, 0, 1}
	// Only 3.8 clients expect the reason string.
	if minor >= "008" {
		out = append(out, 0, 0, 0, byte(len(vncFailReason)))
		out = append(out, vncFailReason...)
	}
	s.Write(out)
}
