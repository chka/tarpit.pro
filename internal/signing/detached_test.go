package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyDetachedRejectsTamper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	tarball := bytes.Repeat([]byte("package"), 100)
	sum := sha256.Sum256(tarball)
	sig := ed25519.Sign(priv, sum[:])

	if err := VerifyDetached(sum[:], sig, pub); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}

	tampered := append([]byte(nil), tarball...)
	tampered[10] ^= 1
	tsum := sha256.Sum256(tampered)
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 1

	cases := map[string]struct {
		data, sig []byte
		key       ed25519.PublicKey
	}{
		"tampered tarball": {tsum[:], sig, pub},
		"flipped sig bit":  {sum[:], badSig, pub},
		"wrong key":        {sum[:], sig, otherPub},
		"short sig":        {sum[:], sig[:63], pub},
		"hex sig":          {sum[:], []byte("ab" + string(sig)), pub},
		"empty key":        {sum[:], sig, nil},
	}
	for name, c := range cases {
		if err := VerifyDetached(c.data, c.sig, c.key); !errors.Is(err, ErrDetachedSignature) {
			t.Errorf("%s: got %v, want ErrDetachedSignature", name, err)
		}
	}
}

func TestReleaseKeyFromSignedBytes(t *testing.T) {
	caPub, caPriv := testCA(t)
	cert, releasePriv := testCert(t, caPriv, "release", 365)
	path := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(path, []byte("binary body"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := releaseKeyFromBytesWithCA([]byte("binary body"), caPub); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("unsigned: got %v", err)
	}
	if err := SignBinaryFile(path, releasePriv, cert, "1.90"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	key, err := releaseKeyFromBytesWithCA(data, caPub)
	if err != nil {
		t.Fatal(err)
	}
	if !key.Equal(releasePriv.Public()) {
		t.Fatal("returned key is not the release key")
	}
	otherCA, _ := testCA(t)
	if _, err := releaseKeyFromBytesWithCA(data, otherCA); err == nil {
		t.Fatal("trailer accepted under a foreign CA")
	}
}
