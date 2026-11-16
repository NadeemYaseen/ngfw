package alerting

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/ca"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/enroll"
)

func signer(t *testing.T) store.Signer {
	authority, err := ca.Init(t.TempDir(), "Gencore")
	if err != nil {
		t.Fatal(err)
	}
	return func(csr, id string) (ca.Issued, error) { return authority.SignDevice(csr, id, 0) }
}

func enrollReq(t *testing.T, st *store.Store, dev string) enroll.Request {
	_, tok, err := st.CreateEnrollToken(t.Context(), "t", nil, 1, time.Hour, true, "test")
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	return enroll.Request{Token: tok, DeviceID: dev, CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))}
}

func heartbeat() enroll.Heartbeat { return enroll.Heartbeat{AgentVersion: "t", Healthy: true} }
