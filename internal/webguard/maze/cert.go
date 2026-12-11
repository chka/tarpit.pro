package maze

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math/big"
	"os"
	"time"
)

const certFile = "maze_tls.pem"

// loadOrCreateCert keeps one certificate on disk. A scanner that records
// certificates would spot one that changed between visits. An RSA one from an
// earlier build is replaced once: P-256 handshakes cost a flood far less CPU.
func loadOrCreateCert(p, host string) (tls.Certificate, error) {
	raw, err := os.ReadFile(p)
	switch {
	case err == nil:
		c, perr := tls.X509KeyPair(raw, raw)
		if perr == nil && c.Leaf != nil && c.Leaf.Subject.CommonName == host {
			if _, ok := c.Leaf.PublicKey.(*ecdsa.PublicKey); ok {
				return c, nil
			}
		}
		if perr != nil {
			log.Printf("Maze: certificate %s unreadable, replacing it: %v", p, perr)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return tls.Certificate{}, fmt.Errorf("maze: certificate: %w", err)
	}

	pemBytes, err := generateCert(host)
	if err != nil {
		return tls.Certificate{}, err
	}
	c, err := tls.X509KeyPair(pemBytes, pemBytes)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFileAtomic(p, pemBytes); err != nil {
		log.Printf("Maze: certificate not saved, it will change on restart: %v", err)
	}
	return c, nil
}

// generateCert is a plain self-signed server certificate, which is what a
// forgotten internal web server would present.
func generateCert(host string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...), nil
}
