package vpprender

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

type testPKI struct {
	caPEM, interPEM, leafPEM, keyPEM, otherKeyPEM string
}

func newTestPKI(t *testing.T, leafNotAfter time.Time) testPKI {
	t.Helper()
	mk := func(tmpl, parent *x509.Certificate, pub any, signer any) (*x509.Certificate, string) {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	caKey, interKey, leafKey, other := key(), key(), key(), key()
	start := time.Now().Add(-time.Hour)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: start,
		NotAfter: start.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca, caPEM := mk(caT, caT, &caKey.PublicKey, caKey)
	interT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "inter"}, NotBefore: start,
		NotAfter: start.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	inter, interPEM := mk(interT, ca, &interKey.PublicKey, caKey)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "hq.example.com"},
		DNSNames: []string{"hq.example.com"}, NotBefore: start, NotAfter: leafNotAfter}
	_, leafPEM := mk(leafT, inter, &leafKey.PublicKey, interKey)
	p8 := func(k *ecdsa.PrivateKey) string {
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	sec1, _ := x509.MarshalECPrivateKey(leafKey)
	_ = p8(leafKey)
	return testPKI{caPEM: caPEM, interPEM: interPEM, leafPEM: leafPEM,
		keyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})), otherKeyPEM: p8(other)}
}

// ADR-0083: certificate authentication, issued or imported.
func TestIPsecCertificates(t *testing.T) {
	pki := newTestPKI(t, time.Now().Add(24*time.Hour))
	bundles := map[string]string{
		// Intermediate first, then the key (SEC 1), then the leaf: order does not matter.
		"secret://good":  pki.interPEM + pki.keyPEM + pki.leafPEM,
		"secret://wrong": pki.leafPEM + pki.otherKeyPEM,
		"secret://nokey": pki.leafPEM,
		"secret://enc":   pki.leafPEM + "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
	}
	secrets := func(ref string) (string, error) {
		if b, ok := bundles[ref]; ok {
			return b, nil
		}
		return "", errors.New("no such secret")
	}
	certCfg := func(mut func(c *appconfig.IPsecConnection)) *appconfig.Config {
		cfg := ipsecConfig()
		c := &cfg.VPN.IPsec[0]
		c.Auth, c.PSK, c.PeerCA = "certificate", "", pki.caPEM
		mut(c)
		return cfg
	}

	// Issued by the appliance's CA: only the peer's CA is carried.
	st, probs := CompileWithSecrets(certCfg(func(*appconfig.IPsecConnection) {}), fwPorts, secrets)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	c := st.IPsec.Conns[0]
	if !c.Cert || len(c.PSK) != 0 || len(c.LocalCerts) != 0 || len(c.PeerCAs) != 1 || !strings.Contains(c.PeerCAs[0], "BEGIN CERTIFICATE") {
		t.Fatalf("issued: %+v", c)
	}

	// Imported: the leaf first, the intermediate after, the key re-encoded as PKCS#8.
	st, probs = CompileWithSecrets(certCfg(func(c *appconfig.IPsecConnection) { c.Certificate = "secret://good" }), fwPorts, secrets)
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	c = st.IPsec.Conns[0]
	if len(c.LocalCerts) != 2 || c.LocalCerts[0] != pki.leafPEM || c.LocalCerts[1] != pki.interPEM || !strings.HasPrefix(c.LocalKey, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("imported: certs %d, key %.30q", len(c.LocalCerts), c.LocalKey)
	}

	for name, mut := range map[string]func(c *appconfig.IPsecConnection){
		"key of another certificate": func(c *appconfig.IPsecConnection) { c.Certificate = "secret://wrong" },
		"no key":                     func(c *appconfig.IPsecConnection) { c.Certificate = "secret://nokey" },
		"encrypted key":              func(c *appconfig.IPsecConnection) { c.Certificate = "secret://enc" },
		"missing secret":             func(c *appconfig.IPsecConnection) { c.Certificate = "secret://none" },
		"peer leaf as CA":            func(c *appconfig.IPsecConnection) { c.PeerCA = pki.leafPEM },
		"peer CA not PEM":            func(c *appconfig.IPsecConnection) { c.PeerCA = "MIIB..." },
	} {
		if _, probs := CompileWithSecrets(certCfg(mut), fwPorts, secrets); !probs.HasErrors() {
			t.Errorf("%s: accepted", name)
		}
	}

	expired := newTestPKI(t, time.Now().Add(-time.Minute))
	bundles["secret://expired"] = expired.leafPEM + expired.keyPEM
	if _, probs := CompileWithSecrets(certCfg(func(c *appconfig.IPsecConnection) { c.Certificate = "secret://expired" }), fwPorts, secrets); !probs.HasErrors() {
		t.Error("expired certificate accepted")
	}
}
