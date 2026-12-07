package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"os"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/md4"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/smb/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The fixture is smbclient's AUTHENTICATE for administrator%x, so the
// NTProofStr can be recomputed from the password: if it matches, the line
// handed to hashcat is the real thing.
func TestNTLMParseAuthenticate(t *testing.T) {
	msg := Find(fixture(t, "session_setup_authenticate.bin"))
	if msg == nil || MessageType(msg) != 3 {
		t.Fatal("no AUTHENTICATE in fixture")
	}
	chHex := strings.TrimSpace(string(fixture(t, "server_challenge.hex")))
	chb, err := hex.DecodeString(chHex)
	if err != nil || len(chb) != 8 {
		t.Fatalf("challenge %q", chHex)
	}
	var challenge [8]byte
	copy(challenge[:], chb)

	user, domain, ws, nt, err := ParseAuthenticate(msg)
	if err != nil {
		t.Fatal(err)
	}
	if user != "administrator" || domain != "WORKGROUP" {
		t.Fatalf("user %q domain %q", user, domain)
	}
	if ws == "" {
		t.Fatal("no workstation")
	}
	if len(nt) <= 24 {
		t.Fatalf("not an NTLMv2 response: %d bytes", len(nt))
	}

	h := md4.New()
	h.Write(utf16le("x"))
	m := hmac.New(md5.New, h.Sum(nil))
	m.Write(utf16le(strings.ToUpper(user) + domain))
	owf := m.Sum(nil)
	m = hmac.New(md5.New, owf)
	m.Write(challenge[:])
	m.Write(nt[16:])
	if !bytes.Equal(m.Sum(nil), nt[:16]) {
		t.Fatal("NTProofStr does not verify against password x")
	}

	line, ok := NetNTLMv2(user, domain, challenge, nt)
	want := "administrator::WORKGROUP:" + chHex + ":" + hex.EncodeToString(nt[:16]) + ":" + hex.EncodeToString(nt[16:])
	if !ok || line != want {
		t.Fatalf("hashcat line\n got %q\nwant %q", line, want)
	}
}

func TestNTLMParseAuthenticateRejectsMalformed(t *testing.T) {
	msg := Find(fixture(t, "session_setup_authenticate.bin"))
	for i := 0; i < len(msg); i++ {
		ParseAuthenticate(msg[:i])
	}
	bad := append([]byte(nil), msg...)
	// NtChallengeResponse offset far past the end.
	binary.LittleEndian.PutUint32(bad[24:], 0xfffffff0)
	if _, _, _, _, err := ParseAuthenticate(bad); err == nil {
		t.Fatal("offset past the end accepted")
	}
	bad = append([]byte(nil), msg...)
	binary.LittleEndian.PutUint16(bad[36:], 0xffff)
	if _, _, _, _, err := ParseAuthenticate(bad); err == nil {
		t.Fatal("length past the end accepted")
	}
	if _, _, _, _, err := ParseAuthenticate([]byte("NTLMSSP\x00\x01\x00\x00\x00")); err == nil {
		t.Fatal("NEGOTIATE accepted as AUTHENTICATE")
	}
	if _, ok := NetNTLMv2("u", "d", [8]byte{}, make([]byte, 24)); ok {
		t.Fatal("NTLMv1 response formatted as v2")
	}
}

// An 8 MiB blob of attacker bytes must cost no more than what arrived.
func TestNTLMFindFloodBounded(t *testing.T) {
	flood := bytes.Repeat([]byte("NTLMSSQ"), (8<<20)/7)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < 4; i++ {
		if Find(flood) != nil {
			t.Fatal("found a signature that is not there")
		}
		ParseAuthenticate(flood)
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 1<<20 {
		t.Fatalf("allocated %d bytes parsing a flood", d)
	}
}

func TestNTLMChallenge(t *testing.T) {
	neg := Find(fixture(t, "session_setup_negotiate.bin"))
	if neg == nil || MessageType(neg) != 1 {
		t.Fatal("no NEGOTIATE in fixture")
	}
	msg, ch := Challenge(neg, Target{NetBIOSDomain: "WORKGROUP", NetBIOSComputer: "FILESRV", DNSComputer: "filesrv"})
	if MessageType(msg) != 2 || !bytes.Equal(msg[24:32], ch[:]) || ch == [8]byte{} {
		t.Fatalf("bad challenge %x", msg)
	}
	tl, to := binary.LittleEndian.Uint16(msg[12:]), binary.LittleEndian.Uint32(msg[16:])
	if !bytes.Equal(msg[to:to+uint32(tl)], utf16le("WORKGROUP")) {
		t.Fatalf("target name %x", msg[to:to+uint32(tl)])
	}
	if bytes.Contains(bytes.ToLower(msg), utf16le("tarpit")) {
		t.Fatal("product name in challenge")
	}
	_, ch2 := Challenge(neg, Target{NetBIOSDomain: "WORKGROUP"})
	if ch == ch2 {
		t.Fatal("server challenge not random")
	}
}
