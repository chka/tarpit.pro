// This file is the agent side of secret rotation. The platform side seals a
// new secret; the agent opens it here. The construction is AES-256-GCM under a
// key derived from the secret being replaced, so only a holder of the current
// secret (this agent and the platform) can read the new one, and receivers
// that relay the message learn nothing.

package cloud

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
)

// agentSecretPattern is the format the platform issues secrets in (32 base64url chars).
// Checking it after decryption is a last line of defence: a value that
// authenticated but is not a secret would otherwise be written to disk and lock
// the agent out on its next request.
var agentSecretPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)

// rotatedSecretKey derives the transport key for a re-issued secret from the current one:
// HMAC-SHA256 keyed with the current secret over a fixed, versioned label, giving a 32 byte
// AES-256 key. It must match the platform side of the rotation protocol byte for byte.
func rotatedSecretKey(currentSecret string) []byte {
	m := hmac.New(sha256.New, []byte(currentSecret))
	m.Write([]byte("tarpit-pro-token-rotate|v1"))
	return m.Sum(nil)
}

// OpenRotatedSecret decrypts a secret re-issued by the platform. The token and server IDs
// are authenticated, so a secret sealed for another server or token does not open.
//
// The sealed value is base64 of nonce || ciphertext || tag, with the standard 12 byte GCM
// nonce chosen by the platform. The associated data binds the label, token ID and server
// ID without encrypting them.
func OpenRotatedSecret(currentSecret, sealed, tokenID, serverID string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", fmt.Errorf("decode: %w", err)
	}
	block, err := aes.NewCipher(rotatedSecretKey(currentSecret))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("ciphertext too short")
	}
	aad := []byte("tarpit-pro-token-rotate|v1|" + tokenID + "|" + serverID)
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], aad)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	secret := string(plain)
	if !agentSecretPattern.MatchString(secret) {
		return "", fmt.Errorf("re-issued secret has an unexpected format")
	}
	return secret, nil
}
