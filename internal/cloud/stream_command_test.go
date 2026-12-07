package cloud

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/signing"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

const (
	testOldSecret = "oldoldoldoldoldoldoldoldoldoldol"
	testNewSecret = "NewSecret_-0123456789abcdefghijk"
)

type commandKeys struct {
	ca   ed25519.PrivateKey
	key  ed25519.PrivateKey
	cert signing.Certificate
}

func newCommandKeys(t *testing.T) *commandKeys {
	t.Helper()
	ca := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, 32))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, 32))
	cert := signing.Certificate{
		KeyID:     "command-test",
		PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		Purpose:   signing.CommandPurpose,
		NotAfter:  4102444800,
	}
	canonical := fmt.Sprintf("%s|%s|%s|%d", cert.KeyID, cert.PublicKey, cert.Purpose, cert.NotAfter)
	cert.CASignature = hex.EncodeToString(ed25519.Sign(ca, []byte(canonical)))
	return &commandKeys{ca: ca, key: key, cert: cert}
}

func (k *commandKeys) sign(t *testing.T, cmdType, serverID string, payload string) *signing.SignedCommand {
	t.Helper()
	nonce := make([]byte, 8)
	rand.Read(nonce)
	env, err := json.Marshal(signing.CommandEnvelope{
		V: 1, Type: cmdType, ServerID: serverID, Nonce: hex.EncodeToString(nonce),
		IssuedAt: time.Now().Unix(), Payload: json.RawMessage(payload),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &signing.SignedCommand{
		Envelope:    base64.StdEncoding.EncodeToString(env),
		Signature:   hex.EncodeToString(ed25519.Sign(k.key, signing.CommandMessage(env))),
		Certificate: k.cert,
	}
}

func newTestStream(k *commandKeys) *StreamClient {
	s := &StreamClient{
		token:    token.NewFromSecret(testOldSecret, "pro", "https://api.example", ""),
		verifier: signing.NewCommandVerifierWithCA(k.ca.Public().(ed25519.PublicKey)),
	}
	s.SetIdentity("srv-1", "co-1")
	return s
}

// sealForTest mirrors how the platform seals a re-issued secret.
func sealForTest(t *testing.T, oldSecret, newSecret, tokenID, serverID string) string {
	t.Helper()
	block, _ := aes.NewCipher(rotatedSecretKey(oldSecret))
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	aad := []byte("tarpit-pro-token-rotate|v1|" + tokenID + "|" + serverID)
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(newSecret), aad))
}

func TestStateChangingCommandRequiresSignature(t *testing.T) {
	k := newCommandKeys(t)
	s := newTestStream(k)
	var unbanned []string
	s.SetUnbanCallback(func(ip string) error { unbanned = append(unbanned, ip); return nil })

	s.handleMessage(WSMessage{Type: "unban", Data: json.RawMessage(`{"request_id":"r1","ip_address":"203.0.113.7"}`)})
	if len(unbanned) != 0 {
		t.Fatal("unsigned unban was executed")
	}

	// A receiver rewrites the relayed copy; the agent must act on the signed payload.
	s.handleMessage(WSMessage{
		Type: "unban",
		Data: json.RawMessage(`{"request_id":"r2","ip_address":"0.0.0.0"}`),
		Sig:  k.sign(t, "unban", "srv-1", `{"ip_address":"203.0.113.7"}`),
	})
	if len(unbanned) != 1 || unbanned[0] != "203.0.113.7" {
		t.Fatalf("unbanned = %v, want the signed IP only", unbanned)
	}

	s.handleMessage(WSMessage{
		Type: "unban",
		Data: json.RawMessage(`{"ip_address":"198.51.100.1"}`),
		Sig:  k.sign(t, "unban", "srv-other", `{"ip_address":"198.51.100.1"}`),
	})
	if len(unbanned) != 1 {
		t.Fatal("command for another server was executed")
	}
}

func TestSignedPayloadKeepsRequestID(t *testing.T) {
	data, err := withRequestID(json.RawMessage(`{"ports":[22]}`), "req-9")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		RequestID string `json:"request_id"`
		Ports     []int  `json:"ports"`
	}
	json.Unmarshal(data, &got)
	if got.RequestID != "req-9" || len(got.Ports) != 1 {
		t.Fatalf("got %s", data)
	}
	if data, _ := withRequestID(json.RawMessage("null"), "req-1"); string(data) != `{"request_id":"req-1"}` {
		t.Fatalf("null payload: %s", data)
	}
}

func TestReadOnlyCommandAcceptedUnsigned(t *testing.T) {
	k := newCommandKeys(t)
	s := newTestStream(k)
	called := false
	s.SetReportPortsCallback(func() ([]int, map[int]string) { called = true; return nil, nil })
	s.handleMessage(WSMessage{Type: "report_ports", Data: json.RawMessage(`{"request_id":"r"}`)})
	if !called {
		t.Fatal("read-only command should not need a signature")
	}
}

func TestTokenRotatePersistsAndSwitches(t *testing.T) {
	k := newCommandKeys(t)
	s := newTestStream(k)
	var stored string
	s.SetTokenRotateCallback(func(secret string) error {
		stored = secret
		s.token.SetSecret(secret)
		return nil
	})

	payload, _ := json.Marshal(map[string]string{
		"token_id":   "tok-2",
		"secret_enc": sealForTest(t, testOldSecret, testNewSecret, "tok-2", "srv-1"),
	})
	s.handleMessage(WSMessage{Type: "token_rotate", Data: json.RawMessage(`{"request_id":"r"}`), Sig: k.sign(t, "token_rotate", "srv-1", string(payload))})

	if stored != testNewSecret {
		t.Fatalf("stored %q, want %q", stored, testNewSecret)
	}
	if got := s.token.CurrentSecret(); got != testNewSecret {
		t.Fatalf("in-memory secret = %q", got)
	}
}

func TestTokenRotateRejectsForeignOrUnsigned(t *testing.T) {
	k := newCommandKeys(t)
	s := newTestStream(k)
	calls := 0
	s.SetTokenRotateCallback(func(string) error { calls++; return nil })

	sealed := sealForTest(t, testOldSecret, testNewSecret, "tok-2", "srv-1")
	payload, _ := json.Marshal(map[string]string{"token_id": "tok-2", "secret_enc": sealed})

	// Unsigned.
	s.handleMessage(WSMessage{Type: "token_rotate", Data: payload})
	// Signed, but the secret was sealed for another server.
	other, _ := json.Marshal(map[string]string{"token_id": "tok-2", "secret_enc": sealForTest(t, testOldSecret, testNewSecret, "tok-2", "srv-9")})
	s.handleMessage(WSMessage{Type: "token_rotate", Sig: k.sign(t, "token_rotate", "srv-1", string(other))})
	// Signed, but sealed under a key the attacker guessed rather than our secret.
	wrongKey, _ := json.Marshal(map[string]string{"token_id": "tok-2", "secret_enc": sealForTest(t, strings.Repeat("x", 32), testNewSecret, "tok-2", "srv-1")})
	s.handleMessage(WSMessage{Type: "token_rotate", Sig: k.sign(t, "token_rotate", "srv-1", string(wrongKey))})

	if calls != 0 {
		t.Fatalf("token_rotate applied %d times", calls)
	}
	if s.token.CurrentSecret() != testOldSecret {
		t.Fatal("secret changed")
	}
}

func TestOpenRotatedSecretRejectsBadFormat(t *testing.T) {
	sealed := sealForTest(t, testOldSecret, "short", "tok", "srv")
	if _, err := OpenRotatedSecret(testOldSecret, sealed, "tok", "srv"); err == nil {
		t.Fatal("expected format error")
	}
}

// Sealed by the platform side of the rotation protocol; pins the format shared by both ends.
const platformSealedSecret = "xZricKOuH1TXsLDyDkNCod6WHG+GtcZJy97X8Cv3CCyKcLh6RIxGB/la4Ve6blScYBuNfrKqYao6vFde"

func TestOpenRotatedSecretFromPlatform(t *testing.T) {
	got, err := OpenRotatedSecret(testOldSecret, platformSealedSecret, "tok-2", "srv-1")
	if err != nil || got != testNewSecret {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestSignedServerWhitelistIsApplied(t *testing.T) {
	k := newCommandKeys(t)
	s := newTestStream(k)
	var got []WhitelistEntry
	s.SetCallbacks(func(e []WhitelistEntry) { got = e }, nil, nil)
	s.handleMessage(WSMessage{
		Type: "whitelist_update",
		Data: json.RawMessage(`{"request_id":"r"}`),
		Sig:  k.sign(t, "whitelist_update", "srv-1", `{"entries":[{"ip_network":"192.0.2.0/24","rule_type":"allow"}]}`),
	})
	if len(got) != 1 || got[0].IPNetwork != "192.0.2.0/24" {
		t.Fatalf("whitelist = %+v", got)
	}
}

func portsUpdate(t *testing.T, k *commandKeys, payload string) map[int]config.PortMode {
	t.Helper()
	s := newTestStream(k)
	var got map[int]config.PortMode
	called := false
	s.SetPortsUpdateCallback(func(ports []int, modes map[int]config.PortMode) { called = true; got = modes })
	s.handleMessage(WSMessage{
		Type: "ports_update",
		Data: json.RawMessage(`{"request_id":"r"}`),
		Sig:  k.sign(t, "ports_update", "srv-1", payload),
	})
	if !called {
		t.Fatal("callback not called")
	}
	return got
}

func TestPortsUpdateCarriesModes(t *testing.T) {
	modes := portsUpdate(t, newCommandKeys(t), `{"ports":[22,6379],"modes":{"22":{"mode":"collector","persona":"ssh"}}}`)
	if modes[22] != (config.PortMode{Mode: "collector", Persona: "ssh"}) {
		t.Fatalf("modes[22] = %+v", modes[22])
	}
	if _, ok := modes[6379]; ok || len(modes) != 1 {
		t.Fatalf("modes = %+v", modes)
	}
}

func TestPortsUpdateWithoutModes(t *testing.T) {
	k := newCommandKeys(t)
	if modes := portsUpdate(t, k, `{"ports":[22,6379]}`); modes != nil {
		t.Fatalf("absent modes = %#v, want nil (keep current)", modes)
	}
	if modes := portsUpdate(t, k, `{"ports":[22,6379],"modes":{}}`); modes == nil || len(modes) != 0 {
		t.Fatalf("explicit empty modes = %#v, want empty non-nil map (clear)", modes)
	}
}

func TestAttractorOrdersRequireSignature(t *testing.T) {
	k := newCommandKeys(t)
	s := newTestStream(k)
	got := make(chan AttractorOrder, 4)
	removed := make(chan AttractorOrder, 4)
	s.SetAttractorCallbacks(func(o AttractorOrder) { got <- o }, func(o AttractorOrder) { removed <- o })

	s.handleMessage(WSMessage{Type: "attractor_install", Data: json.RawMessage(`{"attractor_id":"konsorto","version":"1.0.0","hostname":"x.example.com"}`)})
	s.handleMessage(WSMessage{
		Type: "attractor_install",
		Data: json.RawMessage(`{"attractor_id":"evil"}`),
		Sig:  k.sign(t, "attractor_install", "srv-1", `{"attractor_id":"konsorto","version":"1.0.0","hostname":"portal-ab12.example.com","primary":true}`),
	})
	select {
	case o := <-got:
		if o.AttractorID != "konsorto" || o.Version != "1.0.0" || o.Hostname != "portal-ab12.example.com" || !o.Primary {
			t.Fatalf("order %+v", o)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("signed install not delivered")
	}
	select {
	case o := <-got:
		t.Fatalf("unsigned install delivered: %+v", o)
	default:
	}

	s.handleMessage(WSMessage{Type: "attractor_remove", Sig: k.sign(t, "attractor_remove", "srv-1", `{"attractor_id":"konsorto"}`)})
	select {
	case o := <-removed:
		if o.AttractorID != "konsorto" {
			t.Fatalf("remove %+v", o)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("signed remove not delivered")
	}
}
