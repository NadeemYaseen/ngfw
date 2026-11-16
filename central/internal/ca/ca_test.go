package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/enroll"
)

func csrPEM(t *testing.T, key any, cn string) string {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestCA(t *testing.T) {
	dir := t.TempDir()
	c, err := Init(dir, "Gencore")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, "Gencore"); !errors.Is(err, ErrExists) {
		t.Fatalf("second init: %v", err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatal(err)
	}
	id := "6f1c2a3e-1b2c-4d5e-8f90-123456789abc"
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// The CSR's own subject is ignored.
	iss, err := c.SignDevice(csrPEM(t, key, "evil-other-device"), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(iss.PEM))
	cert, _ := x509.ParseCertificate(b.Bytes)
	if got, err := enroll.DeviceIDFromCert(cert); err != nil || got != id || cert.Subject.CommonName != id {
		t.Fatalf("identity: %q %v %q", got, err, cert.Subject.CommonName)
	}
	if SerialHex(cert) != iss.Serial || time.Until(cert.NotAfter) < 89*24*time.Hour {
		t.Fatalf("serial/lifetime: %s %v", iss.Serial, cert.NotAfter)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: c.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := c.SignDevice(csrPEM(t, weak, "x"), id, 0); err == nil {
		t.Fatal("RSA-2048 accepted")
	}
	if _, err := c.SignDevice("garbage", id, 0); err == nil {
		t.Fatal("garbage csr accepted")
	}
	if _, err := c.SignDevice(csrPEM(t, key, "x"), "nope", 0); err == nil {
		t.Fatal("bad device id accepted")
	}
	srv, err := c.ServerCertificate([]string{"central.example.com", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Leaf.Verify(x509.VerifyOptions{Roots: c.Pool(), DNSName: "central.example.com"}); err != nil {
		t.Fatal(err)
	}
}
