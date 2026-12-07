package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testCA generates a fresh CA keypair for testing
func testCA(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// testCert issues a certificate signed by the CA
func testCert(t *testing.T, caPriv ed25519.PrivateKey, purpose string, days int) (*Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cert := &Certificate{
		KeyID:     fmt.Sprintf("%s-test", purpose),
		PublicKey: hex.EncodeToString(pub),
		Purpose:   purpose,
		NotAfter:  time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix(),
	}

	canonical := []byte(cert.canonicalString())
	sig := ed25519.Sign(caPriv, canonical)
	cert.CASignature = hex.EncodeToString(sig)

	return cert, priv
}

func TestVerifyCertificate(t *testing.T) {
	caPub, caPriv := testCA(t)

	t.Run("valid release cert", func(t *testing.T) {
		cert, _ := testCert(t, caPriv, "release", 365)
		if err := VerifyCertificateWithCA(cert, "release", caPub); err != nil {
			t.Fatalf("expected valid cert, got: %v", err)
		}
	})

	t.Run("valid platform cert", func(t *testing.T) {
		cert, _ := testCert(t, caPriv, "platform", 365)
		if err := VerifyCertificateWithCA(cert, "platform", caPub); err != nil {
			t.Fatalf("expected valid cert, got: %v", err)
		}
	})

	t.Run("wrong purpose", func(t *testing.T) {
		cert, _ := testCert(t, caPriv, "release", 365)
		err := VerifyCertificateWithCA(cert, "platform", caPub)
		if err == nil {
			t.Fatal("expected error for wrong purpose")
		}
	})

	t.Run("expired cert", func(t *testing.T) {
		cert, _ := testCert(t, caPriv, "release", -1)
		err := VerifyCertificateWithCA(cert, "release", caPub)
		if err == nil {
			t.Fatal("expected error for expired cert")
		}
	})

	t.Run("tampered cert", func(t *testing.T) {
		cert, _ := testCert(t, caPriv, "release", 365)
		cert.KeyID = "tampered"
		err := VerifyCertificateWithCA(cert, "release", caPub)
		if err == nil {
			t.Fatal("expected error for tampered cert")
		}
	})

	t.Run("wrong CA", func(t *testing.T) {
		otherPub, _ := testCA(t)
		cert, _ := testCert(t, caPriv, "release", 365)
		err := VerifyCertificateWithCA(cert, "release", otherPub)
		if err == nil {
			t.Fatal("expected error for wrong CA")
		}
	})
}

func TestVerifyBinary(t *testing.T) {
	caPub, caPriv := testCA(t)
	cert, releasePriv := testCert(t, caPriv, "release", 365)

	// Create a fake binary
	tmpDir := t.TempDir()
	binaryPath := filepath.Join(tmpDir, "test-binary")
	binaryContent := []byte("#!/bin/sh\necho hello world\n")
	if err := os.WriteFile(binaryPath, binaryContent, 0755); err != nil {
		t.Fatal(err)
	}

	t.Run("unsigned binary", func(t *testing.T) {
		err := VerifyBinaryWithCA(binaryPath, caPub)
		if err != ErrNotSigned {
			t.Fatalf("expected ErrNotSigned, got: %v", err)
		}
	})

	// Sign the binary
	if err := SignBinaryFile(binaryPath, releasePriv, cert, "1.50"); err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	t.Run("signed binary", func(t *testing.T) {
		if err := VerifyBinaryWithCA(binaryPath, caPub); err != nil {
			t.Fatalf("expected valid signed binary, got: %v", err)
		}
	})

	t.Run("signed version", func(t *testing.T) {
		data, _ := os.ReadFile(binaryPath)
		v, err := VerifyReleaseVersionBytesWithCA(data, caPub)
		if err != nil || v != "1.50" {
			t.Fatalf("got %q, %v; want 1.50", v, err)
		}
	})

	t.Run("version without binding is rejected", func(t *testing.T) {
		unversioned := filepath.Join(tmpDir, "unversioned")
		os.WriteFile(unversioned, binaryContent, 0755)
		if err := SignBinaryFile(unversioned, releasePriv, cert, ""); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(unversioned)
		if err := VerifyBinaryBytesWithCA(data, caPub); err != nil {
			t.Fatalf("legacy verification should still pass: %v", err)
		}
		if _, err := VerifyReleaseVersionBytesWithCA(data, caPub); err != ErrNoVersion {
			t.Fatalf("expected ErrNoVersion, got %v", err)
		}
	})

	t.Run("rewritten version is rejected", func(t *testing.T) {
		data, _ := os.ReadFile(binaryPath)
		forged := []byte(strings.Replace(string(data), `"version":"1.50"`, `"version":"9.99"`, 1))
		if _, err := VerifyReleaseVersionBytesWithCA(forged, caPub); err == nil {
			t.Fatal("expected forged version to fail")
		}
	})

	t.Run("tampered binary", func(t *testing.T) {
		// Read signed binary, tamper with content, write back
		data, _ := os.ReadFile(binaryPath)
		tampered := make([]byte, len(data))
		copy(tampered, data)
		tampered[0] = 'X' // Tamper with first byte
		tamperedPath := filepath.Join(tmpDir, "tampered")
		os.WriteFile(tamperedPath, tampered, 0755)

		err := VerifyBinaryWithCA(tamperedPath, caPub)
		if err != ErrBinarySignature {
			t.Fatalf("expected ErrBinarySignature, got: %v", err)
		}
	})

	t.Run("wrong CA key", func(t *testing.T) {
		otherPub, _ := testCA(t)
		err := VerifyBinaryWithCA(binaryPath, otherPub)
		if err == nil {
			t.Fatal("expected error for wrong CA")
		}
	})

	t.Run("re-sign idempotent", func(t *testing.T) {
		// Sign again (should strip old signature first)
		copyPath := filepath.Join(tmpDir, "re-sign")
		data, _ := os.ReadFile(binaryPath)
		os.WriteFile(copyPath, data, 0755)

		if err := SignBinaryFile(copyPath, releasePriv, cert, "1.50"); err != nil {
			t.Fatalf("re-sign failed: %v", err)
		}
		if err := VerifyBinaryWithCA(copyPath, caPub); err != nil {
			t.Fatalf("re-signed binary invalid: %v", err)
		}
	})
}

func TestStripSignature(t *testing.T) {
	original := []byte("hello world binary content")

	t.Run("unsigned", func(t *testing.T) {
		result := StripSignature(original)
		if string(result) != string(original) {
			t.Fatal("StripSignature changed unsigned data")
		}
	})

	t.Run("signed", func(t *testing.T) {
		trailer := []byte(`{"certificate":{},"signature":"abc"}`)
		lenBytes := make([]byte, 4)
		binary.LittleEndian.PutUint32(lenBytes, uint32(len(trailer)))

		signed := make([]byte, 0)
		signed = append(signed, original...)
		signed = append(signed, trailer...)
		signed = append(signed, lenBytes...)
		signed = append(signed, []byte(BinaryMagic)...)

		result := StripSignature(signed)
		if string(result) != string(original) {
			t.Fatalf("StripSignature didn't strip correctly: got %q", result)
		}
	})
}

func TestPlatformChallenge(t *testing.T) {
	caPub, caPriv := testCA(t)
	cert, platformPriv := testCert(t, caPriv, "platform", 365)

	nonce := "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
	agentID := "agent-123"
	timestamp := time.Now().Unix()

	// Sign the challenge
	message := fmt.Sprintf("%s|%s|%d", nonce, agentID, timestamp)
	sig := ed25519.Sign(platformPriv, []byte(message))
	sigHex := hex.EncodeToString(sig)

	t.Run("valid challenge", func(t *testing.T) {
		err := VerifyPlatformChallengeWithCA(cert, sigHex, nonce, agentID, timestamp, caPub)
		if err != nil {
			t.Fatalf("expected valid challenge, got: %v", err)
		}
	})

	t.Run("wrong nonce", func(t *testing.T) {
		err := VerifyPlatformChallengeWithCA(cert, sigHex, "wrong-nonce", agentID, timestamp, caPub)
		if err == nil {
			t.Fatal("expected error for wrong nonce")
		}
	})

	t.Run("wrong agent_id", func(t *testing.T) {
		err := VerifyPlatformChallengeWithCA(cert, sigHex, nonce, "wrong-agent", timestamp, caPub)
		if err == nil {
			t.Fatal("expected error for wrong agent_id")
		}
	})

	t.Run("expired cert", func(t *testing.T) {
		expiredCert, expiredPriv := testCert(t, caPriv, "platform", -1)
		msg := fmt.Sprintf("%s|%s|%d", nonce, agentID, timestamp)
		expiredSig := hex.EncodeToString(ed25519.Sign(expiredPriv, []byte(msg)))

		err := VerifyPlatformChallengeWithCA(expiredCert, expiredSig, nonce, agentID, timestamp, caPub)
		if err == nil {
			t.Fatal("expected error for expired cert")
		}
	})
}

func TestBinaryTrailerFormat(t *testing.T) {
	// Verify the trailer can be serialized and deserialized correctly
	cert := Certificate{
		KeyID:       "release-2026-03",
		PublicKey:   "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		Purpose:     "release",
		NotAfter:    1893456000,
		CASignature: "deadbeef",
	}

	trailer := BinaryTrailer{
		Certificate: cert,
		Signature:   "cafebabe",
	}

	data, err := json.Marshal(trailer)
	if err != nil {
		t.Fatal(err)
	}

	var decoded BinaryTrailer
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if decoded.Certificate.KeyID != cert.KeyID {
		t.Fatalf("key_id mismatch: %s != %s", decoded.Certificate.KeyID, cert.KeyID)
	}
	if decoded.Certificate.Purpose != cert.Purpose {
		t.Fatalf("purpose mismatch: %s != %s", decoded.Certificate.Purpose, cert.Purpose)
	}
}
