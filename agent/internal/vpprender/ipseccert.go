package vpprender

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

type fieldErr struct{ field, msg string }

func (e *fieldErr) Error() string { return e.msg }

// now is the clock certificate expiry is checked against (tests replace it).
var now = time.Now

// certAuth fills conn for X.509 authentication (ADR-0083): the peer's CA certificates and, when
// the connection imports one, the appliance's certificate chain and key.
func certAuth(conn *IKEConn, c appconfig.IPsecConnection, secret SecretFunc) *fieldErr {
	cas, err := pemCerts(c.PeerCA)
	if err != nil {
		return &fieldErr{"peer_ca", fmt.Sprintf("peer_ca: %v", err)}
	}
	var anyCA bool
	for _, ca := range cas {
		anyCA = anyCA || ca.IsCA
	}
	if !anyCA {
		return &fieldErr{"peer_ca", "peer_ca holds no CA certificate: give the authority that issued the peer's certificate, not the peer's own"}
	}
	for _, ca := range cas {
		conn.PeerCAs = append(conn.PeerCAs, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})))
	}
	conn.Cert = true
	if c.Certificate == "" {
		return nil // issued by the appliance's VPN CA when charon loads it
	}
	bundle, err := resolveSecret(secret, c.Certificate)
	if err != nil {
		return &fieldErr{"certificate", err.Error()}
	}
	certs, err := pemCerts(bundle)
	if err != nil {
		return &fieldErr{"certificate", fmt.Sprintf("certificate: %v", err)}
	}
	key, keyPEM, err := pemKey(bundle)
	if err != nil {
		return &fieldErr{"certificate", fmt.Sprintf("certificate: %v", err)}
	}
	// The leaf is the certificate of the key; the rest are intermediates, in any order.
	leaf := -1
	for i, ct := range certs {
		if pub, ok := ct.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok && pub.Equal(key.Public()) {
			leaf = i
			break
		}
	}
	if leaf < 0 {
		return &fieldErr{"certificate", "certificate: the private key belongs to none of the certificates in the bundle"}
	}
	if t := now(); t.After(certs[leaf].NotAfter) || t.Before(certs[leaf].NotBefore) {
		return &fieldErr{"certificate", fmt.Sprintf("certificate: not valid now (valid %s to %s)",
			certs[leaf].NotBefore.UTC().Format(time.DateOnly), certs[leaf].NotAfter.UTC().Format(time.DateOnly))}
	}
	enc := func(ct *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ct.Raw}))
	}
	conn.LocalCerts = append(conn.LocalCerts, enc(certs[leaf]))
	for i, ct := range certs {
		if i != leaf {
			conn.LocalCerts = append(conn.LocalCerts, enc(ct))
		}
	}
	conn.LocalKey = keyPEM
	return nil
}

func pemCerts(s string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no PEM certificate found")
	}
	return out, nil
}

// pemKey returns the bundle's private key (PKCS#8, PKCS#1 RSA or SEC 1 EC), re-encoded as
// PKCS#8 for charon.
func pemKey(s string) (crypto.Signer, string, error) {
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, "", fmt.Errorf("no private key in the bundle (PEM, unencrypted)")
		}
		var k any
		var err error
		switch b.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(b.Bytes)
		case "ENCRYPTED PRIVATE KEY":
			return nil, "", fmt.Errorf("the private key is encrypted: export it without a passphrase (it is kept in the secret store)")
		default:
			continue
		}
		if err != nil {
			return nil, "", err
		}
		switch k.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey:
		default:
			return nil, "", fmt.Errorf("unsupported key type %T", k)
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, "", err
		}
		return k.(crypto.Signer), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
	}
}
