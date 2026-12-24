package ipsec

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// SecretStore keeps the CA and server keys (secrets.Store).
type SecretStore interface {
	Get(id string) (string, error)
	Set(id, value string) error
}

// Secret ids of the remote-access PKI (ADR-0077 §5).
const (
	caKeyID     = "ipsec-ra-ca.key"
	caCertID    = "ipsec-ra-ca.crt"
	serverKeyID = "ipsec-ra-server.key"
	serverCrtID = "ipsec-ra-server.crt"
)

// RSA 3072 is accepted by every built-in client; Windows' IKEv2 machine store and older Android
// builds are pickier about ECDSA.
const rsaBits = 3072

var (
	// The IKE intermediate EKU (RFC 4945 §5.1.3.12): macOS and iOS look for it.
	oidIKEIntermediate = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 8, 2, 2}
	caLifetime         = 10 * 365 * 24 * time.Hour
	serverLifetime     = 2 * 365 * 24 * time.Hour
	renewBefore        = 30 * 24 * time.Hour
)

// pkiMu serialises CA creation and issuance (the API's CA download and the service).
var pkiMu sync.Mutex

// CACert returns the CA certificate (PEM) clients install, creating the CA on first use.
func CACert(store SecretStore) (string, error) {
	pkiMu.Lock()
	defer pkiMu.Unlock()
	_, cert, err := ensureCA(store)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), nil
}

func ensureCA(store SecretStore) (*rsa.PrivateKey, *x509.Certificate, error) {
	keyPEM, kerr := store.Get(caKeyID)
	certPEM, cerr := store.Get(caCertID)
	if kerr == nil && cerr == nil {
		key, cert, err := parsePair(keyPEM, certPEM)
		if err == nil && time.Until(cert.NotAfter) > renewBefore {
			return key, cert, nil
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Gencore NGFW VPN CA", Organization: []string{"Gencore"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	if err := store.Set(caKeyID, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(key)}))); err != nil {
		return nil, nil, err
	}
	if err := store.Set(caCertID, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))); err != nil {
		return nil, nil, err
	}
	return key, cert, nil
}

// ServerCredentials returns the server certificate (issued for name by the CA) and its key,
// issuing a new one when there is none, the name changed, the CA changed or it expires soon.
func ServerCredentials(store SecretStore, name string) (*Credentials, error) {
	return serverCredentials(store, name, serverKeyID, serverCrtID, []asn1.ObjectIdentifier{oidIKEIntermediate})
}

// OpenVPNServerCredentials is the OpenVPN server's certificate from the same CA (ADR-0113 §5):
// its own key, and server authentication only (clients check it with remote-cert-tls server).
func OpenVPNServerCredentials(store SecretStore, name string) (*Credentials, error) {
	return serverCredentials(store, name, "openvpn-server.key", "openvpn-server.crt", nil)
}

func serverCredentials(store SecretStore, name, keyID, crtID string, extraEKU []asn1.ObjectIdentifier) (*Credentials, error) {
	pkiMu.Lock()
	defer pkiMu.Unlock()
	caKey, ca, err := ensureCA(store)
	if err != nil {
		return nil, fmt.Errorf("VPN CA: %w", err)
	}
	keyPEM, kerr := store.Get(keyID)
	certPEM, cerr := store.Get(crtID)
	if kerr == nil && cerr == nil {
		if _, cert, err := parsePair(keyPEM, certPEM); err == nil && cert.CheckSignatureFrom(ca) == nil &&
			time.Until(cert.NotAfter) > renewBefore && cert.VerifyHostname(name) == nil {
			return &Credentials{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:       serial(),
		Subject:            pkix.Name{CommonName: name, Organization: []string{"Gencore"}},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(serverLifetime),
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		UnknownExtKeyUsage: extraEKU,
	}
	if ip := net.ParseIP(name); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	cred := &Credentials{
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(key)})),
	}
	if err := store.Set(keyID, cred.KeyPEM); err != nil {
		return nil, err
	}
	if err := store.Set(crtID, cred.CertPEM); err != nil {
		return nil, err
	}
	return cred, nil
}

// SiteCredentials returns the certificate the VPN CA issues for a site-to-site connection's
// local identity (ADR-0083), renewed like the server certificate. identity is an IP address, a
// host name or user@domain; a distinguished name needs an imported certificate.
func SiteCredentials(store SecretStore, conn, identity string) (*Credentials, error) {
	pkiMu.Lock()
	defer pkiMu.Unlock()
	caKey, ca, err := ensureCA(store)
	if err != nil {
		return nil, fmt.Errorf("ipsec CA: %w", err)
	}
	keyID, crtID := "ipsec-s2s-"+conn+".key", "ipsec-s2s-"+conn+".crt"
	keyPEM, kerr := store.Get(keyID)
	certPEM, cerr := store.Get(crtID)
	if kerr == nil && cerr == nil {
		if _, cert, err := parsePair(keyPEM, certPEM); err == nil && cert.CheckSignatureFrom(ca) == nil &&
			time.Until(cert.NotAfter) > renewBefore && certHasIdentity(cert, identity) {
			return &Credentials{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: identity, Organization: []string{"Gencore"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(serverLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		// Both ends of a site-to-site tunnel act as initiator and responder.
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidIKEIntermediate},
	}
	switch {
	case net.ParseIP(identity) != nil:
		tmpl.IPAddresses = []net.IP{net.ParseIP(identity)}
	case strings.Contains(identity, "="):
		return nil, fmt.Errorf("identity %q is a distinguished name: import a certificate for it", identity)
	case strings.Contains(identity, "@"):
		tmpl.EmailAddresses = []string{identity}
	default:
		tmpl.DNSNames = []string{identity}
	}
	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	cred := &Credentials{
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(key)})),
	}
	if err := store.Set(keyID, cred.KeyPEM); err != nil {
		return nil, err
	}
	if err := store.Set(crtID, cred.CertPEM); err != nil {
		return nil, err
	}
	return cred, nil
}

func certHasIdentity(c *x509.Certificate, id string) bool {
	if ip := net.ParseIP(id); ip != nil {
		for _, a := range c.IPAddresses {
			if a.Equal(ip) {
				return true
			}
		}
		return false
	}
	if strings.Contains(id, "@") {
		return slices.Contains(c.EmailAddresses, id)
	}
	return slices.Contains(c.DNSNames, id)
}

func parsePair(keyPEM, certPEM string) (*rsa.PrivateKey, *x509.Certificate, error) {
	kb, _ := pem.Decode([]byte(keyPEM))
	cb, _ := pem.Decode([]byte(certPEM))
	if kb == nil || cb == nil {
		return nil, nil, errors.New("not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("not an RSA key")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, errors.New("key does not match the certificate")
	}
	return key, cert, nil
}

func mustPKCS8(key *rsa.PrivateKey) []byte {
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err) // an RSA key always marshals
	}
	return b
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}
