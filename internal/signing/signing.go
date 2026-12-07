// This file holds the certificate chain checks, the signed binary trailer and
// the platform session challenge. See doc.go for the overall design.

package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// BinaryMagic is the last eight bytes of every signed binary. Checking it first
// lets an unsigned file be told apart from a corrupt signed one: only a file
// that ends in the magic is parsed further.
const BinaryMagic = "TPSIG002"

// CAPublicKey is the hex encoded Ed25519 CA public key, set at compile time:
//
//	-X github.com/tarpit-pro/tarpit-agent/internal/signing.CAPublicKey=<hex>
//
// It is a variable rather than a constant only because the Go linker can set
// nothing else. Empty means a development build (see ErrNoCAKey). The official
// key is public; embedding it grants verification, never signing.
var CAPublicKey string

// Errors
var (
	ErrNotSigned         = errors.New("binary is not signed")
	ErrInvalidMagic      = errors.New("invalid signature magic")
	ErrInvalidTrailer    = errors.New("invalid signature trailer")
	ErrCertExpired       = errors.New("certificate has expired")
	ErrCertPurpose       = errors.New("certificate purpose mismatch")
	ErrCertSignature     = errors.New("certificate CA signature is invalid")
	ErrBinarySignature   = errors.New("binary signature is invalid")
	ErrNoCAKey           = errors.New("no CA public key embedded (development build)")
	ErrNoVersion         = errors.New("binary signature does not bind a release version")
	ErrDetachedSignature = errors.New("detached signature is invalid")
)

// Certificate represents a CA-signed certificate for a purpose-specific key.
type Certificate struct {
	KeyID       string `json:"key_id"`       // e.g. "release-2026-03"
	PublicKey   string `json:"public_key"`   // hex Ed25519 pubkey (32 bytes)
	Purpose     string `json:"purpose"`      // "release" or "platform"
	NotAfter    int64  `json:"not_after"`    // Unix timestamp expiry
	CASignature string `json:"ca_signature"` // hex Ed25519 sig by CA
}

// BinaryTrailer is the JSON structure appended to signed binaries.
//
// Version and VersionSignature were added later; agents that predate them
// ignore the extra fields and still verify Signature, so the format stays
// TPSIG002.
type BinaryTrailer struct {
	Certificate      Certificate `json:"certificate"`
	Signature        string      `json:"signature"` // hex Ed25519 sig over SHA256(original binary)
	Version          string      `json:"version,omitempty"`
	VersionSignature string      `json:"version_signature,omitempty"` // hex Ed25519 sig over versionMessage
}

// versionMessage binds a release version to the binary hash, so a validly
// signed older build cannot be served in place of a newer one.
func versionMessage(hash []byte, version string) []byte {
	return []byte("tarpit-pro-release|v1|" + hex.EncodeToString(hash) + "|" + version)
}

// canonicalString returns the deterministic string that the CA signs. A fixed
// field order with separators avoids signing JSON, whose serialisation is not
// guaranteed to be byte stable between the issuer and the verifier.
func (c *Certificate) canonicalString() string {
	return fmt.Sprintf("%s|%s|%s|%d", c.KeyID, c.PublicKey, c.Purpose, c.NotAfter)
}

// VerifyCertificate verifies that a certificate was signed by the CA and is valid.
func VerifyCertificate(cert *Certificate, expectedPurpose string) error {
	caKeyBytes, err := getCAPublicKey()
	if err != nil {
		return err
	}

	return VerifyCertificateWithCA(cert, expectedPurpose, caKeyBytes)
}

// VerifyCertificateWithCA verifies a certificate against an explicit CA public key.
// The purpose check comes first and is mandatory: a valid "platform" certificate
// presented where a "release" or "command" key is expected must fail even though
// the CA genuinely signed it. Expiry is judged on the local clock.
func VerifyCertificateWithCA(cert *Certificate, expectedPurpose string, caPublicKey ed25519.PublicKey) error {
	if cert.Purpose != expectedPurpose {
		return fmt.Errorf("%w: expected %q, got %q", ErrCertPurpose, expectedPurpose, cert.Purpose)
	}

	if time.Now().Unix() > cert.NotAfter {
		return fmt.Errorf("%w: expired at %s", ErrCertExpired,
			time.Unix(cert.NotAfter, 0).UTC().Format(time.RFC3339))
	}

	sigBytes, err := hex.DecodeString(cert.CASignature)
	if err != nil {
		return fmt.Errorf("%w: failed to decode CA signature: %v", ErrCertSignature, err)
	}

	canonical := []byte(cert.canonicalString())
	if !ed25519.Verify(caPublicKey, canonical, sigBytes) {
		return ErrCertSignature
	}

	return nil
}

// VerifyBinary verifies a signed binary file at the given path.
// Returns nil if the binary is validly signed, or an error describing the failure.
func VerifyBinary(path string) error {
	caKeyBytes, err := getCAPublicKey()
	if err != nil {
		return err
	}

	return VerifyBinaryWithCA(path, caKeyBytes)
}

// VerifyBinaryWithCA verifies a signed binary against an explicit CA public key.
func VerifyBinaryWithCA(path string, caPublicKey ed25519.PublicKey) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read binary: %w", err)
	}

	return VerifyBinaryBytesWithCA(data, caPublicKey)
}

// VerifyBinaryBytesWithCA verifies signed binary bytes against an explicit CA public key.
func VerifyBinaryBytesWithCA(data []byte, caPublicKey ed25519.PublicKey) error {
	_, _, _, err := verifyTrailer(data, caPublicKey)
	return err
}

// VerifyReleaseVersion verifies a downloaded release binary against the
// embedded CA and returns the release version bound into its signature.
// Unlike VerifyBinary it fails when the CA key is missing or the signature
// carries no version.
func VerifyReleaseVersion(path string) (string, error) {
	caKeyBytes, err := getCAPublicKey()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("failed to read binary: %w", err)
	}
	return VerifyReleaseVersionBytesWithCA(data, caKeyBytes)
}

// VerifyReleaseVersionBytesWithCA is VerifyReleaseVersion with an explicit CA key.
func VerifyReleaseVersionBytesWithCA(data []byte, caPublicKey ed25519.PublicKey) (string, error) {
	trailer, releaseKey, hash, err := verifyTrailer(data, caPublicKey)
	if err != nil {
		return "", err
	}
	if trailer.Version == "" || trailer.VersionSignature == "" {
		return "", ErrNoVersion
	}
	sig, err := hex.DecodeString(trailer.VersionSignature)
	if err != nil || !ed25519.Verify(releaseKey, versionMessage(hash, trailer.Version), sig) {
		return "", fmt.Errorf("%w: version signature invalid", ErrBinarySignature)
	}
	return trailer.Version, nil
}

// verifyTrailer parses the trailer at the end of data, checks the release
// certificate against caPublicKey and the signature over the bytes before the
// trailer. It returns the parsed trailer, the certified release key and the
// SHA-256 of the original binary, so callers can check further signatures (the
// version binding) without hashing the file twice.
func verifyTrailer(data []byte, caPublicKey ed25519.PublicKey) (*BinaryTrailer, ed25519.PublicKey, []byte, error) {
	// Need at least magic (8) + trailer_len (4) + one byte of trailer.
	if len(data) < 13 {
		return nil, nil, nil, ErrNotSigned
	}

	// 1. Check magic (last 8 bytes)
	magic := string(data[len(data)-8:])
	if magic != BinaryMagic {
		return nil, nil, nil, ErrNotSigned
	}

	// 2. Read trailer length (4 bytes before magic, little-endian)
	trailerLenBytes := data[len(data)-12 : len(data)-8]
	trailerLen := binary.LittleEndian.Uint32(trailerLenBytes)

	// The length field is attacker controlled until the signature is checked.
	// Bound it by the file size (no out of range slice) and by 10 MiB (a real
	// trailer is a few hundred bytes of JSON).
	totalSuffixLen := int(trailerLen) + 4 + 8
	if totalSuffixLen > len(data) || trailerLen == 0 || trailerLen > 10*1024*1024 {
		return nil, nil, nil, fmt.Errorf("%w: trailer length %d is invalid", ErrInvalidTrailer, trailerLen)
	}

	// 3. Read and parse trailer JSON
	trailerStart := len(data) - totalSuffixLen
	trailerJSON := data[trailerStart : trailerStart+int(trailerLen)]

	var trailer BinaryTrailer
	if err := json.Unmarshal(trailerJSON, &trailer); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrInvalidTrailer, err)
	}

	// 4. Get original binary bytes
	binaryBytes := data[:trailerStart]

	// 5. The certificate must chain to the CA and carry purpose "release". The
	// trailer supplies its own key, so without this step anyone could sign a
	// binary with a key of their choosing.
	if err := VerifyCertificateWithCA(&trailer.Certificate, "release", caPublicKey); err != nil {
		return nil, nil, nil, err
	}

	// 6. Decode the release public key from certificate
	releaseKeyBytes, err := hex.DecodeString(trailer.Certificate.PublicKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to decode release public key: %v", err)
	}
	if len(releaseKeyBytes) != ed25519.PublicKeySize {
		return nil, nil, nil, fmt.Errorf("invalid release public key size: %d", len(releaseKeyBytes))
	}
	releaseKey := ed25519.PublicKey(releaseKeyBytes)

	// 7. Verify binary signature: sig is over SHA256(original binary)
	sigBytes, err := hex.DecodeString(trailer.Signature)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: failed to decode signature: %v", ErrBinarySignature, err)
	}

	hash := sha256.Sum256(binaryBytes)
	if !ed25519.Verify(releaseKey, hash[:], sigBytes) {
		return nil, nil, nil, ErrBinarySignature
	}

	return &trailer, releaseKey, hash[:], nil
}

// VerifySelf verifies the currently running binary. A development build gets
// ErrNoCAKey and a locally built, unsigned binary gets ErrNotSigned; callers
// decide whether that is fatal.
func VerifySelf() error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to find own binary: %w", err)
	}

	return VerifyBinary(exePath)
}

// ReleaseKeyFromSelf returns the release public key carried in the running
// binary's own trailer, after verifying that trailer against the embedded CA.
// Detached artifacts that a release ships alongside the binary are checked
// against this key, so such an artifact can only be as trusted as the binary
// that installs it. This edition does not install any detached artifacts
// itself; the function is kept because the trust model is shared with the
// commercial build.
func ReleaseKeyFromSelf() (ed25519.PublicKey, error) {
	caKey, err := getCAPublicKey()
	if err != nil {
		return nil, err
	}
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("failed to find own binary: %w", err)
	}
	data, err := os.ReadFile(exePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read own binary: %w", err)
	}
	return releaseKeyFromBytesWithCA(data, caKey)
}

func releaseKeyFromBytesWithCA(data []byte, caPublicKey ed25519.PublicKey) (ed25519.PublicKey, error) {
	_, releaseKey, _, err := verifyTrailer(data, caPublicKey)
	if err != nil {
		return nil, err
	}
	return releaseKey, nil
}

// VerifyDetached checks a raw 64-byte Ed25519 signature, as written by the
// release signing tool for checksum files, over data with key. The explicit
// size checks turn a truncated download into a clear error instead of a
// generic verification failure.
func VerifyDetached(data, sig []byte, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid key size %d", ErrDetachedSignature, len(key))
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature size %d", ErrDetachedSignature, len(sig))
	}
	if !ed25519.Verify(key, data, sig) {
		return ErrDetachedSignature
	}
	return nil
}

// getCAPublicKey returns the embedded CA public key. An empty key is
// ErrNoCAKey (a development build); a malformed one is a different error, so a
// broken release build is never mistaken for a deliberate development build.
func getCAPublicKey() (ed25519.PublicKey, error) {
	if CAPublicKey == "" {
		return nil, ErrNoCAKey
	}

	keyBytes, err := hex.DecodeString(CAPublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode CA public key: %v", err)
	}

	if len(keyBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid CA public key size: %d bytes", len(keyBytes))
	}

	return ed25519.PublicKey(keyBytes), nil
}

// SignBinaryFile reads a binary, signs it, and writes back with trailer appended.
// releaseKey is the Ed25519 private key for signing.
// cert is the release certificate (must have purpose "release").
// version, when non-empty, is bound into the signature so agents can refuse
// downgrades; agent releases must always pass it.
//
// The agent never calls this; it lives here so the signer and the verifier
// share one definition of the format. Holding a release private key and its
// CA-issued certificate is what makes a binary "official".
func SignBinaryFile(path string, releaseKey ed25519.PrivateKey, cert *Certificate, version string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read binary: %w", err)
	}

	// Re-signing replaces the old trailer rather than nesting a second one, so
	// the hash always covers exactly the executable image.
	data = StripSignature(data)

	hash := sha256.Sum256(data)
	sig := ed25519.Sign(releaseKey, hash[:])

	trailer := BinaryTrailer{
		Certificate: *cert,
		Signature:   hex.EncodeToString(sig),
	}
	if version != "" {
		trailer.Version = version
		trailer.VersionSignature = hex.EncodeToString(ed25519.Sign(releaseKey, versionMessage(hash[:], version)))
	}

	trailerJSON, err := json.Marshal(trailer)
	if err != nil {
		return fmt.Errorf("failed to marshal trailer: %w", err)
	}

	// Append: trailer JSON + trailer_len (4 bytes LE) + magic (8 bytes)
	trailerLen := make([]byte, 4)
	binary.LittleEndian.PutUint32(trailerLen, uint32(len(trailerJSON)))

	output := make([]byte, 0, len(data)+len(trailerJSON)+4+8)
	output = append(output, data...)
	output = append(output, trailerJSON...)
	output = append(output, trailerLen...)
	output = append(output, []byte(BinaryMagic)...)

	// Get original file permissions
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("failed to stat binary: %w", err)
	}

	// Write back
	if err := os.WriteFile(path, output, info.Mode()); err != nil {
		return fmt.Errorf("failed to write signed binary: %w", err)
	}

	return nil
}

// StripSignature removes an existing signature trailer from binary data.
// Returns original data if not signed.
func StripSignature(data []byte) []byte {
	if len(data) < 13 {
		return data
	}

	magic := string(data[len(data)-8:])
	if magic != BinaryMagic {
		return data
	}

	trailerLenBytes := data[len(data)-12 : len(data)-8]
	trailerLen := binary.LittleEndian.Uint32(trailerLenBytes)

	totalSuffixLen := int(trailerLen) + 4 + 8
	if totalSuffixLen > len(data) {
		return data
	}

	return data[:len(data)-totalSuffixLen]
}

// VerifyPlatformChallenge verifies a receiver's answer to the session
// challenge. The receiver signs "nonce|agent_id|timestamp" with a key certified
// for purpose "platform". The nonce is fresh random data chosen by the agent,
// so a valid answer cannot have been recorded earlier; agentID binds the answer
// to this server so it cannot be relayed into another agent's session; the
// timestamp is not checked here and is used by the caller as a reading of the
// platform's clock.
func VerifyPlatformChallenge(cert *Certificate, signature string, nonce, agentID string, timestamp int64) error {
	caKeyBytes, err := getCAPublicKey()
	if err != nil {
		return err
	}

	return VerifyPlatformChallengeWithCA(cert, signature, nonce, agentID, timestamp, caKeyBytes)
}

// VerifyPlatformChallengeWithCA verifies a platform auth response with an explicit CA key.
func VerifyPlatformChallengeWithCA(cert *Certificate, signature string, nonce, agentID string, timestamp int64, caPublicKey ed25519.PublicKey) error {
	// Verify certificate
	if err := VerifyCertificateWithCA(cert, "platform", caPublicKey); err != nil {
		return err
	}

	// Decode platform public key
	platformKeyBytes, err := hex.DecodeString(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to decode platform public key: %v", err)
	}
	if len(platformKeyBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid platform public key size: %d", len(platformKeyBytes))
	}
	platformKey := ed25519.PublicKey(platformKeyBytes)

	// Verify signature over "nonce|agent_id|timestamp"
	sigBytes, err := hex.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("failed to decode signature: %v", err)
	}

	message := fmt.Sprintf("%s|%s|%d", nonce, agentID, timestamp)
	if !ed25519.Verify(platformKey, []byte(message), sigBytes) {
		return fmt.Errorf("platform signature verification failed")
	}

	return nil
}
