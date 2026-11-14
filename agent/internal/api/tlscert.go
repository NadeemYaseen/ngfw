package api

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
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// selfSignedValidity is the lifetime of bootstrap certificates. They are replaced by an
// operator-provided certificate (system.api.tls_cert) in production; the long lifetime avoids
// surprise expiry on appliances that never get one.
const selfSignedValidity = 10 * 365 * 24 * time.Hour

// LoadOrCreateCertificate loads the PEM pair at certPath/keyPath, or generates a self-signed
// ECDSA P-256 certificate for hosts when the files do not exist (or the existing self-signed
// certificate expires within 30 days). generated reports whether a new certificate was written.
func LoadOrCreateCertificate(certPath, keyPath string, hosts []string, now time.Time, log *slog.Logger) (cert tls.Certificate, generated bool, err error) {
	if log == nil {
		log = slog.Default()
	}
	cert, err = tls.LoadX509KeyPair(certPath, keyPath)
	switch {
	case err == nil:
		leaf, perr := x509.ParseCertificate(cert.Certificate[0])
		if perr != nil {
			return tls.Certificate{}, false, fmt.Errorf("api: parse %s: %w", certPath, perr)
		}
		selfSigned := leaf.Issuer.String() == leaf.Subject.String()
		if !selfSigned || now.Add(30*24*time.Hour).Before(leaf.NotAfter) {
			cert.Leaf = leaf
			return cert, false, nil
		}
		log.Warn("self-signed API certificate expires soon; regenerating", "not_after", leaf.NotAfter)
	case errors.Is(err, os.ErrNotExist):
		// generate below
	default:
		return tls.Certificate{}, false, fmt.Errorf("api: load TLS key pair: %w", err)
	}
	certPEM, keyPEM, err := generateSelfSigned(hosts, now)
	if err != nil {
		return tls.Certificate{}, false, err
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return tls.Certificate{}, false, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, false, fmt.Errorf("api: write %s: %w", keyPath, err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, false, fmt.Errorf("api: write %s: %w", certPath, err)
	}
	cert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, false, err
	}
	cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	log.Info("generated self-signed API certificate", "cert", certPath, "hosts", hosts, "not_after", cert.Leaf.NotAfter.Format(time.RFC3339))
	return cert, true, nil
}

func generateSelfSigned(hosts []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "gencore-ngfw", Organization: []string{"Gencore NGFW appliance"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(selfSignedValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	seen := map[string]bool{}
	for _, h := range append([]string{"localhost"}, hosts...) {
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// TLSConfig returns the server TLS policy: TLS 1.3 only (SEC-04), the given certificate.
func TLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
}
