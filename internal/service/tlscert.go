package service

// The one self-signed certificate shared by every TLS persona (HTTPS, SMTPS,
// POP3S, IMAPS, MQTTS, SIP over TLS, RDP). Internet-wide scanners record the
// certificate they see on each address and port; a decoy whose certificate
// changed on every connection, or differed between its ports, or carried a
// name that disagreed with its other banners, would stand out in that data.
// So it is generated once, named after Hostname and persisted.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

// tlsCertPath is a variable so tests can point it at a temporary directory.
var tlsCertPath = func() string {
	return filepath.Join(config.ConfigDir(), "data", "https_selfsigned.pem")
}

var (
	tlsCertMu sync.Mutex
	tlsCert   *tls.Certificate
)

// selfSignedTLS is the server config for the TLS personas in this package.
// The certificate is generated once and kept on disk: one that changed between
// connections would give the box away to any scanner that records it. TLS 1.0
// and 1.1 are refused because current server software refuses them too; a
// decoy that still accepted them would look older than the banner it shows.
func selfSignedTLS() (*tls.Config, error) {
	cert, err := selfSignedCert()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		// Without h2 every client falls back to the HTTP/1.1 the engine speaks.
		NextProtos: []string{"http/1.1"},
	}, nil
}

// SelfSignedCertificate is the same persisted certificate, exported for a
// TLS listener outside this package (for example one that selects a
// certificate by SNI and needs a fallback for names it does not serve), so
// that the box still presents a single certificate. Nothing in this edition
// calls it.
func SelfSignedCertificate() (*tls.Certificate, error) { return selfSignedCert() }

func selfSignedCert() (*tls.Certificate, error) {
	tlsCertMu.Lock()
	defer tlsCertMu.Unlock()
	if tlsCert != nil {
		return tlsCert, nil
	}
	p := tlsCertPath()
	raw, err := os.ReadFile(p)
	switch {
	case err == nil:
		c, perr := tls.X509KeyPair(raw, raw)
		if perr == nil {
			tlsCert = &c
			return tlsCert, nil
		}
		log.Printf("HTTPS collector: certificate %s unreadable, replacing it: %v", p, perr)
	case !errors.Is(err, fs.ErrNotExist):
		// Failing here would take every TLS persona down until someone
		// fixes the file, so serve a pair from memory and leave the file be.
		log.Printf("HTTPS collector: certificate %s unreadable, using one that will change on restart: %v", p, err)
		pemBytes, gerr := generateSelfSigned()
		if gerr != nil {
			return nil, gerr
		}
		c, gerr := tls.X509KeyPair(pemBytes, pemBytes)
		if gerr != nil {
			return nil, gerr
		}
		tlsCert = &c
		return tlsCert, nil
	}

	pemBytes, err := generateSelfSigned()
	if err != nil {
		return nil, err
	}
	c, err := tls.X509KeyPair(pemBytes, pemBytes)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		log.Printf("HTTPS collector: certificate not saved, it will change on restart: %v", err)
	} else if err := os.WriteFile(p, pemBytes, 0o600); err != nil {
		log.Printf("HTTPS collector: certificate not saved, it will change on restart: %v", err)
	} else {
		// WriteFile keeps the mode of a file it replaces.
		os.Chmod(p, 0o600)
	}
	tlsCert = &c
	return tlsCert, nil
}

// generateSelfSigned returns the certificate and key as one PEM file, shaped
// like the snakeoil pair a stock distribution install ships with: RSA 2048,
// subject and SAN set to the host name, self-issued, valid for ten years. A
// 127-bit random serial keeps it positive and within the 20 octets RFC 5280
// allows, as real CA software does.
func generateSelfSigned() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	name := Hostname()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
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
