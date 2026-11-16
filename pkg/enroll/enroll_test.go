package enroll

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net/url"
	"strings"
	"testing"
)

func cert(t *testing.T, uris ...*url.URL) *x509.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), URIs: uris}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestDeviceIdentity(t *testing.T) {
	id := "6f1c2a3e-1b2c-4d5e-8f90-123456789abc"
	if DeviceURI(id).String() != "urn:gencore:device:"+id {
		t.Fatal(DeviceURI(id))
	}
	if got, err := DeviceIDFromCert(cert(t, DeviceURI(id))); err != nil || got != id {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := DeviceIDFromCert(cert(t, DeviceURI(id), DeviceURI("6f1c2a3e-1b2c-4d5e-8f90-000000000000"))); err == nil {
		t.Fatal("two device SANs accepted")
	}
	if _, err := DeviceIDFromCert(cert(t)); err == nil {
		t.Fatal("no SAN accepted")
	}
	if ValidDeviceID(strings.ToUpper(id)) {
		t.Fatal("upper-case id accepted")
	}
}

func TestFingerprint(t *testing.T) {
	c := cert(t)
	fp := Fingerprint(c)
	hexPart := strings.TrimPrefix(fp, "sha256:")
	var colons []string
	for i := 0; i < len(hexPart); i += 2 {
		colons = append(colons, strings.ToUpper(hexPart[i:i+2]))
	}
	for _, ok := range []string{fp, hexPart, strings.Join(colons, ":")} {
		if err := CheckFingerprint(c, ok); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	if CheckFingerprint(c, "sha256:"+strings.Repeat("0", 64)) == nil || CheckFingerprint(c, "") == nil {
		t.Fatal("wrong fingerprint accepted")
	}
}
