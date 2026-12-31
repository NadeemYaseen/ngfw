// Package tlsproxy is the TLS inspection proxy (DPI-10, ADR-0181): it terminates the TLS of
// inspected client connections with certificates its inspection CA signs, applies the web
// policy to each request, and forwards it to the real server over a verified TLS connection.
// Connections it must not decrypt (by the ClientHello's server name, before any decryption) are
// passed through unchanged.
package tlsproxy

import (
	"container/list"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// caLifetime is how long a CA the appliance makes is valid: clients install it once.
	caLifetime = 5 * 365 * 24 * time.Hour
	// leafLifetime bounds a minted certificate; it never outlives the server's own.
	leafLifetime = 7 * 24 * time.Hour
	// leafCache is how many minted certificates are kept.
	leafCache = 4096
)

// CA is the inspection CA: a certificate clients trust and its key.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	// DER is Cert's encoding, sent after each minted leaf.
	DER []byte
	// Chain are the certificates above an imported sub-CA (DER), sent after it, so clients that
	// trust only the enterprise root still build the path.
	Chain [][]byte
}

// NewCA makes a CA for the appliance named name (ECDSA P-256, five years). Its key never leaves
// the appliance: the agent seals it in the secret store.
func NewCA(name string, now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	ski := sha256.Sum256(pub)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name + " TLS inspection CA", Organization: []string{"Gencore NGFW"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski[:20],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key, DER: der}, nil
}

// LoadCA reads a CA from PEM: its certificate and its private key (PKCS#8, EC or RSA). An
// imported enterprise sub-CA comes this way. It must be a CA that may sign certificates.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("inspection CA: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("inspection CA: the certificate is not a CA allowed to sign certificates")
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("inspection CA: unsupported key")
	}
	return &CA{Cert: cert, Key: signer, DER: pair.Certificate[0], Chain: pair.Certificate[1:]}, nil
}

// PEM returns the CA certificate and key in PEM (the key as PKCS#8).
func (c *CA) PEM() (certPEM, keyPEM []byte, err error) {
	k, err := x509.MarshalPKCS8PrivateKey(c.Key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER})
	for _, d := range c.Chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	return certPEM,
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), nil
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// Minter makes leaf certificates for servers, signed by the CA, and caches them. All leaves
// share one key, made at start: minting is then one signature.
type Minter struct {
	ca  *CA
	key *ecdsa.PrivateKey
	now func() time.Time

	mu    sync.Mutex
	lru   *list.List
	cache map[string]*list.Element
}

type leafEntry struct {
	key  string
	cert *tls.Certificate
}

// NewMinter returns a Minter for ca.
func NewMinter(ca *CA, now func() time.Time) (*Minter, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &Minter{ca: ca, key: key, now: now, lru: list.New(), cache: map[string]*list.Element{}}, nil
}

// Leaf returns a certificate standing in for upstream, the server's verified leaf: the same
// names (DNS and IP), valid at most until upstream expires and at most leafLifetime. Without
// upstream (a block page before any server was reached) it names host only.
func (m *Minter) Leaf(host string, upstream *x509.Certificate) (*tls.Certificate, error) {
	now := m.now()
	var dns []string
	var ips []net.IP
	notAfter := now.Add(leafLifetime)
	key := "h:" + strings.ToLower(host)
	if upstream != nil {
		dns, ips = upstream.DNSNames, upstream.IPAddresses
		if upstream.NotAfter.Before(notAfter) {
			notAfter = upstream.NotAfter
		}
		key = fmt.Sprintf("u:%x", sha256.Sum256(upstream.Raw))
	} else if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		dns = []string{host}
	}
	m.mu.Lock()
	if e, ok := m.cache[key]; ok {
		c := e.Value.(*leafEntry).cert
		if c.Leaf != nil && now.Add(time.Hour).Before(c.Leaf.NotAfter) {
			m.lru.MoveToFront(e)
			m.mu.Unlock()
			return c, nil
		}
		m.lru.Remove(e)
		delete(m.cache, key)
	}
	m.mu.Unlock()

	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	cn := host
	if len(dns) > 0 {
		cn = dns[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: cn},
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       notAfter,
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:       dns,
		IPAddresses:    ips,
		AuthorityKeyId: m.ca.Cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.ca.Cert, &m.key.PublicKey, m.ca.Key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: append([][]byte{der, m.ca.DER}, m.ca.Chain...), PrivateKey: m.key, Leaf: leaf}
	m.mu.Lock()
	m.cache[key] = m.lru.PushFront(&leafEntry{key: key, cert: c})
	for m.lru.Len() > leafCache {
		old := m.lru.Back()
		m.lru.Remove(old)
		delete(m.cache, old.Value.(*leafEntry).key)
	}
	m.mu.Unlock()
	return c, nil
}
