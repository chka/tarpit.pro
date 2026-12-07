// This file implements verification of platform commands. The threat it
// addresses is a receiver, or anyone who can impersonate one, sending commands
// that change the host: firewall rules, bans, upgrades, shutdown. Receivers
// are therefore only relays; authority comes from a separate "command" key
// that only the central API holds. Each command carries a signed envelope
// stating its type, target, issue time and a nonce, and the agent rejects a
// command unless all four match what it expects.

package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// CommandPurpose is the certificate purpose for keys that sign agent commands. Only the
// central API holds such a key; receivers hold "platform" keys for the session challenge,
// and a "platform" certificate never authorises a command.
const CommandPurpose = "command"

// CommandMaxSkew bounds how far a command's issued_at may be from the platform's
// clock as the agent estimates it (local time plus the learned offset). It is
// the window during which a captured command is fresh; the nonce cache covers
// replay inside that window.
const CommandMaxSkew = 5 * time.Minute

// MaxClockOffset bounds the correction SetClockOffset accepts. A host further off than
// this has a clock problem an operator must fix; correcting for it would let a command
// captured that long ago verify.
const MaxClockOffset = time.Hour

// commandEnvelopeVersion is the only envelope format this agent understands. A
// future format must change it, so an old agent refuses what it cannot fully
// check instead of half-parsing it.
const commandEnvelopeVersion = 1

// commandNonceTTL is the longest a nonce is kept: a command accepted at the edge of the
// skew window stays replayable for at most 2*CommandMaxSkew after it was seen. It also
// bounds what PersistNonces accepts from disk, so a tampered cache cannot pin entries
// forever.
const commandNonceTTL = 2 * CommandMaxSkew

var (
	ErrCommandUnsigned    = errors.New("command is not signed")
	ErrCommandSignature   = errors.New("command signature is invalid")
	ErrCommandWrongTarget = errors.New("command is addressed to a different server")
	ErrCommandExpired     = errors.New("command is outside the allowed time window")
	ErrCommandReplay      = errors.New("command nonce was already used")
	ErrCommandMalformed   = errors.New("command envelope is malformed")
	ErrNoIdentity         = errors.New("agent does not know its server identity yet")
)

// SignedCommand travels next to a command. Envelope is the base64 of the exact bytes
// that were signed, so verification never depends on re-serialising JSON.
type SignedCommand struct {
	Envelope    string      `json:"envelope"`
	Signature   string      `json:"signature"`
	Certificate Certificate `json:"certificate"`
}

// CommandEnvelope is what the API signs. Exactly one of ServerID or CompanyID is set:
// per-server commands name the server, company broadcasts (whitelist updates) name the
// company.
type CommandEnvelope struct {
	V         int             `json:"v"`
	Type      string          `json:"type"`
	ServerID  string          `json:"server_id,omitempty"`
	CompanyID string          `json:"company_id,omitempty"`
	Nonce     string          `json:"nonce"`
	IssuedAt  int64           `json:"issued_at"`
	Payload   json.RawMessage `json:"payload"`
}

// CommandMessage is the domain-separated message the command key signs. The
// prefix guarantees that a command signature can never be valid as any other
// kind of signature in this system, and the reverse.
func CommandMessage(envelope []byte) []byte {
	return append([]byte("tarpit-pro-command|v1|"), envelope...)
}

// companyScopedCommands may be addressed to a whole company. Anything else must name
// the server, so a command for one server can never be replayed to another.
var companyScopedCommands = map[string]bool{
	"whitelist_update": true,
}

// CommandVerifier checks command signatures against the CA and remembers nonces so a
// captured command cannot be replayed.
type CommandVerifier struct {
	caKey ed25519.PublicKey
	now   func() time.Time
	// offset is platform time minus local time in nanoseconds, learned from a signed,
	// nonce-bound session challenge. Freshness is judged on platform time.
	offset atomic.Int64

	// seen maps each accepted nonce to the time after which it can be forgotten,
	// because a command with that issued_at would fail the freshness check anyway.
	mu        sync.Mutex
	seen      map[string]time.Time
	noncePath string
}

// NewCommandVerifier uses the CA key embedded at build time. It fails with
// ErrNoCAKey on a development build; the stream client then runs without a
// verifier and refuses every signed command.
func NewCommandVerifier() (*CommandVerifier, error) {
	ca, err := getCAPublicKey()
	if err != nil {
		return nil, err
	}
	return NewCommandVerifierWithCA(ca), nil
}

// NewCommandVerifierWithCA uses an explicit CA key.
func NewCommandVerifierWithCA(ca ed25519.PublicKey) *CommandVerifier {
	return &CommandVerifier{caKey: ca, now: time.Now, seen: make(map[string]time.Time)}
}

// PersistNonces loads the nonces remembered at path and keeps the file up to date, so a
// command captured before a restart cannot be replayed after it. An unreadable file is
// logged and treated as empty: it only reopens a replay window of minutes.
func (v *CommandVerifier) PersistNonces(path string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.noncePath = path

	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("Command nonce cache %s unreadable: %v", path, err)
		}
		return
	}
	var stored map[string]int64
	if err := json.Unmarshal(data, &stored); err != nil {
		log.Printf("Command nonce cache %s is corrupt, starting empty: %v", path, err)
		return
	}
	// Keep only entries that are still live and not further in the future than
	// any genuine entry could be.
	now := v.platformNow()
	for n, exp := range stored {
		t := time.Unix(exp, 0)
		if t.After(now) && !t.After(now.Add(commandNonceTTL)) {
			v.seen[n] = t
		}
	}
}

// saveNoncesLocked writes the nonce cache atomically with 0600. Callers hold v.mu.
// Write to a temporary file, fsync, then rename: a crash leaves either the old
// cache or the new one, never a truncated file that would load as empty.
func (v *CommandVerifier) saveNoncesLocked() error {
	stored := make(map[string]int64, len(v.seen))
	for n, exp := range v.seen {
		stored[n] = exp.Unix()
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(v.noncePath), "."+filepath.Base(v.noncePath)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), v.noncePath)
}

// SetClockOffset records how far the platform's clock is ahead of ours (negative when
// behind), measured from a signed response to our own nonce. It refuses, and leaves the
// previous value, an offset beyond MaxClockOffset.
//
// Judging freshness on platform time means an agent whose clock drifted (no NTP)
// still accepts genuine commands, while the offset itself is only ever learned
// from a response signed over the agent's own random nonce, so it cannot be fed
// by replaying an old message.
func (v *CommandVerifier) SetClockOffset(d time.Duration) bool {
	if d > MaxClockOffset || d < -MaxClockOffset {
		return false
	}
	v.offset.Store(int64(d))
	return true
}

func (v *CommandVerifier) platformNow() time.Time {
	return v.now().Add(time.Duration(v.offset.Load()))
}

// Verify checks that sc is a fresh, unreplayed command of type msgType signed by a CA
// certified command key and addressed to this agent, and returns its envelope.
//
// The order of the checks matters: the certificate and signature come first, so
// nothing an unauthenticated sender controls is parsed or acted on; then the
// envelope fields; and only a fully valid command consumes a nonce. Recording the
// nonce of a rejected command would let a forger burn nonces the API later uses.
// msgType is the type the outer, unsigned message claimed; requiring the signed
// type to match stops a signed "unban" being replayed under the label "exit".
func (v *CommandVerifier) Verify(sc *SignedCommand, msgType, serverID, companyID string) (*CommandEnvelope, error) {
	if sc == nil || sc.Envelope == "" || sc.Signature == "" {
		return nil, ErrCommandUnsigned
	}
	if err := VerifyCertificateWithCA(&sc.Certificate, CommandPurpose, v.caKey); err != nil {
		return nil, err
	}
	keyBytes, err := hex.DecodeString(sc.Certificate.PublicKey)
	if err != nil || len(keyBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: bad command public key", ErrCommandSignature)
	}
	envBytes, err := base64.StdEncoding.DecodeString(sc.Envelope)
	if err != nil {
		return nil, fmt.Errorf("%w: envelope encoding", ErrCommandMalformed)
	}
	sig, err := hex.DecodeString(sc.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(keyBytes), CommandMessage(envBytes), sig) {
		return nil, ErrCommandSignature
	}

	var env CommandEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCommandMalformed, err)
	}
	if env.V != commandEnvelopeVersion || env.Nonce == "" || env.Type != msgType {
		return nil, fmt.Errorf("%w: version, nonce or type mismatch", ErrCommandMalformed)
	}

	// Exactly one target. An agent that does not yet know its own identity
	// refuses rather than guessing, because a missing identity would otherwise
	// match any target.
	switch {
	case env.ServerID != "" && env.CompanyID == "":
		if serverID == "" {
			return nil, ErrNoIdentity
		}
		if env.ServerID != serverID {
			return nil, ErrCommandWrongTarget
		}
	case env.CompanyID != "" && env.ServerID == "" && companyScopedCommands[env.Type]:
		if companyID == "" {
			return nil, ErrNoIdentity
		}
		if env.CompanyID != companyID {
			return nil, ErrCommandWrongTarget
		}
	default:
		return nil, ErrCommandWrongTarget
	}

	now := v.platformNow()
	issued := time.Unix(env.IssuedAt, 0)
	if issued.Before(now.Add(-CommandMaxSkew)) || issued.After(now.Add(CommandMaxSkew)) {
		return nil, ErrCommandExpired
	}

	// Expired nonces are pruned on every call, so the cache holds at most the
	// commands of the last 2*CommandMaxSkew. A failed save is logged but does not
	// refuse the command: the in-memory cache still protects this process, and
	// only a restart would reopen a window of minutes.
	v.mu.Lock()
	defer v.mu.Unlock()
	for n, exp := range v.seen {
		if now.After(exp) {
			delete(v.seen, n)
		}
	}
	if _, dup := v.seen[env.Nonce]; dup {
		return nil, ErrCommandReplay
	}
	// A nonce only needs remembering until its issued_at falls out of the window.
	v.seen[env.Nonce] = issued.Add(CommandMaxSkew)
	if v.noncePath != "" {
		if err := v.saveNoncesLocked(); err != nil {
			log.Printf("Saving command nonce cache %s failed: %v", v.noncePath, err)
		}
	}

	return &env, nil
}
