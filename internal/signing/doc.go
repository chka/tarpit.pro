// Package signing is the agent's trust anchor. It decides which binaries the
// agent will install, which receivers it will talk to and which platform
// commands it will execute, and it does all three with one small Ed25519
// public key infrastructure.
//
// # The mini-PKI
//
// A single certificate authority key pair exists. Its private half is kept
// offline and is used only to issue certificates; it never signs a binary or a
// command directly. Its public half is the only key compiled into the agent:
//
//	-ldflags "-X github.com/tarpit-pro/tarpit-agent/internal/signing.CAPublicKey=<64 hex chars>"
//
// The official CA public key is public information. Anyone may build this
// edition with it injected; doing so lets their binary verify official releases
// and official platform traffic, and gives them no power to sign anything.
//
// The CA issues purpose-bound certificates (type Certificate). A certificate
// names a key ID, an Ed25519 public key, a purpose and an expiry, and the CA
// signs the canonical string
//
//	key_id|public_key_hex|purpose|not_after
//
// A verifier always states the purpose it expects, so a key certified for one
// job can never be used for another. Three purposes exist:
//
//   - "release" keys sign agent binaries at build time.
//   - "platform" keys are held by the regional receivers and answer the
//     session challenge that opens every WebSocket stream (see
//     VerifyPlatformChallenge).
//   - "command" keys are held only by the central API and sign every
//     state-changing command the platform sends to an agent (see
//     CommandVerifier). A receiver relays those commands but, holding only a
//     "platform" certificate, cannot mint them.
//
// Expiry is checked against the local clock. Rotating a purpose key means the
// CA issues a new certificate; the agent needs no update because it only ever
// pins the CA.
//
// # Signed binary format
//
// A signed binary is the original executable with a trailer appended. Reading
// from the end of the file:
//
//	[ original binary ][ trailer JSON ][ trailer length, uint32 LE ][ "TPSIG002" ]
//
// The trailer (type BinaryTrailer) carries the release certificate, an Ed25519
// signature by the release key over SHA-256 of the original bytes and,
// optionally, a version and a second signature over
//
//	"tarpit-pro-release|v1|" + hex(sha256(original)) + "|" + version
//
// Operating systems ignore bytes past the end of an ELF, Mach-O or PE image,
// so the trailer does not affect execution. Verification strips it, hashes
// what precedes it, checks the certificate chain to the embedded CA and then
// the signature. The trailer length is bounded at 10 MiB so a corrupt or
// hostile length field cannot make the verifier slice outside the file.
//
// # Downgrade protection
//
// A valid signature alone proves only that the bytes are an official build,
// not which one. An attacker who controls the download path could serve an
// older, correctly signed release with a known flaw. The version signature
// closes that gap: VerifyReleaseVersion returns the version the release key
// bound to this exact hash, and the upgrade package refuses any binary whose
// signed version differs from the one it asked for or is not newer than the
// running one. Binaries signed before the version field existed still verify
// with VerifyBinary, but VerifyReleaseVersion rejects them with ErrNoVersion.
//
// # Development builds
//
// A binary built without the ldflag has an empty CAPublicKey. Every function
// that needs the CA then returns ErrNoCAKey, and callers treat that as "this is
// a development build". The consequences, implemented in the callers, are:
//
//   - self-upgrade is disabled, because nothing downloaded can be verified;
//   - every signed platform command is refused, because NewCommandVerifier
//     fails and the stream client has no verifier;
//   - the receiver's session challenge is not verified (the stream client logs
//     a warning and proceeds), so a development build trusts whichever
//     receiver its TLS connection reaches.
//
// A development build therefore still traps, bans and reports attacks, but it
// cannot be remotely controlled or upgraded.
//
// At start the agent checks its own trailer with VerifySelf. ErrNoCAKey and
// ErrNotSigned (a binary that was built locally and never signed) only print a
// warning; any other failure, meaning a trailer is present but does not verify,
// stops the agent because that pattern indicates tampering. A self-built binary
// with the official CA key injected is thus an unsigned binary that does verify
// platform traffic: it starts with a warning, accepts signed commands from the
// official platform and, if told to upgrade, replaces itself with the official
// signed release (see package upgrade).
//
// # Signed commands
//
// command.go defines the envelope the central API signs for each command and
// the CommandVerifier that checks it. Verification covers the CA chain with
// purpose "command", a domain-separated Ed25519 signature over the exact
// envelope bytes, the command type, the target (this server, or for a small
// set of broadcast commands this company), freshness against a five minute
// window on the platform's clock and a nonce cache that makes each command
// single use, persisted to disk so a restart does not reopen the replay window.
package signing
