package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Produced by the platform's command signer with CA seed 0x01*32 and command key seed
// 0x02*32, issued at 1763500000. Pins the wire format shared by the agent and the platform.
const platformSignedUnban = `{"envelope":"eyJ2IjoxLCJ0eXBlIjoidW5iYW4iLCJzZXJ2ZXJfaWQiOiJzcnYtMSIsIm5vbmNlIjoiMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmYiLCJpc3N1ZWRfYXQiOjE3NjM1MDAwMDAsInBheWxvYWQiOnsiaXBfYWRkcmVzcyI6IjIwMy4wLjExMy43In19","signature":"476cbea912a0b78f67b0dd3d1a46717194619e0c29a3af82b5f5cab7270ce481247199ae73f387e0628907859c13144220a603009283d1524571612ae2cb8e00","certificate":{"key_id":"command-test","public_key":"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394","purpose":"command","not_after":4102444800,"ca_signature":"ffd49d41373babf535efb99afa9a446b517174769ad94a9a390d7ba57c46774e0f89b97bc7180df748f433e8542ae3490b81356b4b9dd0575e9072709591fd05"}}`

var goldenNow = time.Unix(1763500000, 0)

func goldenCA() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, 32))
}

type cmdFixture struct {
	ca  ed25519.PrivateKey
	key ed25519.PrivateKey
	crt Certificate
}

func newCmdFixture(t *testing.T, purpose string) *cmdFixture {
	t.Helper()
	ca := goldenCA()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x02}, 32))
	crt := Certificate{
		KeyID:     purpose + "-test",
		PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		Purpose:   purpose,
		NotAfter:  4102444800,
	}
	crt.CASignature = hex.EncodeToString(ed25519.Sign(ca, []byte(crt.canonicalString())))
	return &cmdFixture{ca: ca, key: key, crt: crt}
}

func (f *cmdFixture) sign(t *testing.T, env CommandEnvelope) *SignedCommand {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return &SignedCommand{
		Envelope:    base64.StdEncoding.EncodeToString(raw),
		Signature:   hex.EncodeToString(ed25519.Sign(f.key, CommandMessage(raw))),
		Certificate: f.crt,
	}
}

func (f *cmdFixture) verifier(now time.Time) *CommandVerifier {
	v := NewCommandVerifierWithCA(f.ca.Public().(ed25519.PublicKey))
	v.now = func() time.Time { return now }
	return v
}

func unbanEnvelope(nonce string, issued time.Time) CommandEnvelope {
	return CommandEnvelope{
		V: 1, Type: "unban", ServerID: "srv-1", Nonce: nonce,
		IssuedAt: issued.Unix(), Payload: json.RawMessage(`{"ip_address":"203.0.113.7"}`),
	}
}

func TestVerifyCommandFromPlatformGolden(t *testing.T) {
	var sc SignedCommand
	if err := json.Unmarshal([]byte(platformSignedUnban), &sc); err != nil {
		t.Fatal(err)
	}
	v := NewCommandVerifierWithCA(goldenCA().Public().(ed25519.PublicKey))
	v.now = func() time.Time { return goldenNow.Add(30 * time.Second) }
	env, err := v.Verify(&sc, "unban", "srv-1", "co-1")
	if err != nil {
		t.Fatalf("platform-signed command rejected: %v", err)
	}
	if string(env.Payload) != `{"ip_address":"203.0.113.7"}` {
		t.Fatalf("payload = %s", env.Payload)
	}
}

func TestVerifyCommandGood(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	env, err := f.verifier(goldenNow).Verify(f.sign(t, unbanEnvelope("n1", goldenNow)), "unban", "srv-1", "co-1")
	if err != nil {
		t.Fatal(err)
	}
	if env.ServerID != "srv-1" {
		t.Fatalf("server = %q", env.ServerID)
	}
}

func TestVerifyCommandTampered(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	sc := f.sign(t, unbanEnvelope("n1", goldenNow))

	// Swap the payload but keep the original signature.
	forged := unbanEnvelope("n1", goldenNow)
	forged.Payload = json.RawMessage(`{"ip_address":"0.0.0.0"}`)
	raw, _ := json.Marshal(forged)
	tampered := *sc
	tampered.Envelope = base64.StdEncoding.EncodeToString(raw)
	if _, err := f.verifier(goldenNow).Verify(&tampered, "unban", "srv-1", ""); !errors.Is(err, ErrCommandSignature) {
		t.Fatalf("tampered payload: got %v", err)
	}

	badSig := *sc
	badSig.Signature = hex.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := f.verifier(goldenNow).Verify(&badSig, "unban", "srv-1", ""); !errors.Is(err, ErrCommandSignature) {
		t.Fatalf("bad signature: got %v", err)
	}

	// A receiver relabelling a signed unban as clear_all_bans.
	if _, err := f.verifier(goldenNow).Verify(sc, "clear_all_bans", "srv-1", ""); !errors.Is(err, ErrCommandMalformed) {
		t.Fatalf("relabelled type: got %v", err)
	}

	// A self-made certificate for the same key, not signed by the CA.
	selfCert := *sc
	selfCert.Certificate.CASignature = hex.EncodeToString(ed25519.Sign(f.key, []byte(f.crt.canonicalString())))
	if _, err := f.verifier(goldenNow).Verify(&selfCert, "unban", "srv-1", ""); !errors.Is(err, ErrCertSignature) {
		t.Fatalf("self-signed certificate: got %v", err)
	}
}

func TestVerifyCommandUnsigned(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	if _, err := f.verifier(goldenNow).Verify(nil, "unban", "srv-1", ""); !errors.Is(err, ErrCommandUnsigned) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyCommandWrongAgent(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	sc := f.sign(t, unbanEnvelope("n1", goldenNow))
	if _, err := f.verifier(goldenNow).Verify(sc, "unban", "srv-2", ""); !errors.Is(err, ErrCommandWrongTarget) {
		t.Fatalf("other server: got %v", err)
	}
	if _, err := f.verifier(goldenNow).Verify(sc, "unban", "", ""); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("unknown identity: got %v", err)
	}

	wl := CommandEnvelope{V: 1, Type: "whitelist_update", CompanyID: "co-1", Nonce: "n2", IssuedAt: goldenNow.Unix(), Payload: json.RawMessage(`{"entries":[]}`)}
	if _, err := f.verifier(goldenNow).Verify(f.sign(t, wl), "whitelist_update", "srv-1", "co-2"); !errors.Is(err, ErrCommandWrongTarget) {
		t.Fatalf("other company: got %v", err)
	}
	if _, err := f.verifier(goldenNow).Verify(f.sign(t, wl), "whitelist_update", "srv-1", "co-1"); err != nil {
		t.Fatalf("own company broadcast: %v", err)
	}

	// Only whitelist updates may be addressed to a whole company.
	companyBan := CommandEnvelope{V: 1, Type: "clear_all_bans", CompanyID: "co-1", Nonce: "n3", IssuedAt: goldenNow.Unix()}
	if _, err := f.verifier(goldenNow).Verify(f.sign(t, companyBan), "clear_all_bans", "srv-1", "co-1"); !errors.Is(err, ErrCommandWrongTarget) {
		t.Fatalf("company-wide clear_all_bans: got %v", err)
	}
}

func TestVerifyCommandExpired(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	for _, issued := range []time.Time{goldenNow.Add(-CommandMaxSkew - time.Second), goldenNow.Add(CommandMaxSkew + time.Second)} {
		sc := f.sign(t, unbanEnvelope(fmt.Sprint(issued.Unix()), issued))
		if _, err := f.verifier(goldenNow).Verify(sc, "unban", "srv-1", ""); !errors.Is(err, ErrCommandExpired) {
			t.Fatalf("issued %v: got %v", issued, err)
		}
	}
	sc := f.sign(t, unbanEnvelope("edge", goldenNow.Add(-CommandMaxSkew+time.Second)))
	if _, err := f.verifier(goldenNow).Verify(sc, "unban", "srv-1", ""); err != nil {
		t.Fatalf("inside window: %v", err)
	}
}

func TestVerifyCommandReplay(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	v := f.verifier(goldenNow)
	sc := f.sign(t, unbanEnvelope("n1", goldenNow))
	if _, err := v.Verify(sc, "unban", "srv-1", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(sc, "unban", "srv-1", ""); !errors.Is(err, ErrCommandReplay) {
		t.Fatalf("replay: got %v", err)
	}
	// The nonce is forgotten only after the command could no longer pass the time check.
	v.now = func() time.Time { return goldenNow.Add(CommandMaxSkew + time.Second) }
	if _, err := v.Verify(sc, "unban", "srv-1", ""); !errors.Is(err, ErrCommandExpired) {
		t.Fatalf("late replay: got %v", err)
	}
}

func TestCommandNoncesSurviveRestart(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	path := filepath.Join(t.TempDir(), "command-nonces.json")
	sc := f.sign(t, unbanEnvelope("n1", goldenNow))

	v := f.verifier(goldenNow)
	v.PersistNonces(path)
	if _, err := v.Verify(sc, "unban", "srv-1", ""); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("nonce cache mode = %v", info.Mode().Perm())
	}

	restarted := f.verifier(goldenNow.Add(time.Minute))
	restarted.PersistNonces(path)
	if _, err := restarted.Verify(sc, "unban", "srv-1", ""); !errors.Is(err, ErrCommandReplay) {
		t.Fatalf("replay after restart: got %v", err)
	}
}

func TestCommandNonceCacheDropsOldAndBogusEntries(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	path := filepath.Join(t.TempDir(), "command-nonces.json")
	stored := fmt.Sprintf(`{"expired":%d,"live":%d,"far-future":%d}`,
		goldenNow.Add(-time.Second).Unix(), goldenNow.Add(time.Minute).Unix(), goldenNow.Add(commandNonceTTL+time.Minute).Unix())
	if err := os.WriteFile(path, []byte(stored), 0600); err != nil {
		t.Fatal(err)
	}
	v := f.verifier(goldenNow)
	v.PersistNonces(path)
	if len(v.seen) != 1 {
		t.Fatalf("loaded %v, want only the live nonce", v.seen)
	}
	if _, ok := v.seen["live"]; !ok {
		t.Fatalf("live nonce missing: %v", v.seen)
	}

	if err := os.WriteFile(path, []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}
	v = f.verifier(goldenNow)
	v.PersistNonces(path)
	if _, err := v.Verify(f.sign(t, unbanEnvelope("n2", goldenNow)), "unban", "srv-1", ""); err != nil {
		t.Fatalf("corrupt cache must not block commands: %v", err)
	}
}

func TestVerifyCommandWrongCertPurpose(t *testing.T) {
	// The receivers' session-challenge key must never authorise a command.
	f := newCmdFixture(t, "platform")
	sc := f.sign(t, unbanEnvelope("n1", goldenNow))
	if _, err := f.verifier(goldenNow).Verify(sc, "unban", "srv-1", ""); !errors.Is(err, ErrCertPurpose) {
		t.Fatalf("platform cert: got %v", err)
	}
	r := newCmdFixture(t, "release")
	if _, err := r.verifier(goldenNow).Verify(r.sign(t, unbanEnvelope("n2", goldenNow)), "unban", "srv-1", ""); !errors.Is(err, ErrCertPurpose) {
		t.Fatalf("release cert: got %v", err)
	}
}

func TestVerifyCommandCorrectsLearnedClockOffset(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	// The local clock runs 20 minutes behind the platform.
	local := goldenNow.Add(-20 * time.Minute)
	sc := f.sign(t, unbanEnvelope("skewed", goldenNow))

	v := f.verifier(local)
	if _, err := v.Verify(sc, "unban", "srv-1", ""); !errors.Is(err, ErrCommandExpired) {
		t.Fatalf("without offset: got %v, want ErrCommandExpired", err)
	}
	if !v.SetClockOffset(20 * time.Minute) {
		t.Fatal("a 20 minute offset must be accepted")
	}
	if _, err := v.Verify(sc, "unban", "srv-1", ""); err != nil {
		t.Fatalf("with offset: %v", err)
	}

	stale := f.sign(t, unbanEnvelope("stale", goldenNow.Add(-CommandMaxSkew-time.Minute)))
	if _, err := v.Verify(stale, "unban", "srv-1", ""); !errors.Is(err, ErrCommandExpired) {
		t.Fatalf("offset must not widen the window: got %v", err)
	}
}

func TestSetClockOffsetBounded(t *testing.T) {
	f := newCmdFixture(t, CommandPurpose)
	v := f.verifier(goldenNow)
	if !v.SetClockOffset(-MaxClockOffset) {
		t.Fatal("offset at the bound must be accepted")
	}
	if v.SetClockOffset(MaxClockOffset + time.Second) {
		t.Fatal("offset beyond the bound must be refused")
	}
	if got := v.platformNow().Sub(goldenNow); got != -MaxClockOffset {
		t.Fatalf("refused offset replaced the previous one: platform offset %v", got)
	}
}
