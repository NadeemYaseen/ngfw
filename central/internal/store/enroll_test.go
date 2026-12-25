package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/ca"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newCSR(t *testing.T) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func serialOf(t *testing.T, certPEM string) string {
	b, _ := pem.Decode([]byte(certPEM))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return ca.SerialHex(c)
}

func TestEnrollmentLifecycle(t *testing.T) {
	s := newTestStore(t)
	ctx := tenancy.Default(context.Background())
	authority, err := ca.Init(t.TempDir(), "Gencore")
	if err != nil {
		t.Fatal(err)
	}
	sign := func(_ context.Context, csr, id string) (ca.Issued, error) { return authority.SignDevice(csr, id, 0) }
	g, _ := s.CreateGroup(ctx, "branches", "")

	// Manual approval: pending until approved; polling with the same token delivers the cert.
	_, manual, err := s.CreateEnrollToken(ctx, "manual", &g.ID, 1, time.Hour, false, "admin")
	if err != nil {
		t.Fatal(err)
	}
	id := "6f1c2a3e-1b2c-4d5e-8f90-123456789abc"
	csr := newCSR(t)
	req := enroll.Request{Token: manual, DeviceID: id, Name: "bo-fw-1", Serial: "SN1", CSR: csr, Version: "1.0"}
	r, err := s.Enroll(ctx, req, sign)
	if err != nil || r.CertPEM != "" || !r.Device.AwaitingApproval || *r.Device.GroupID != g.ID {
		t.Fatalf("pending enroll: %+v %v", r, err)
	}
	if r, err = s.Enroll(ctx, req, sign); err != nil || r.CertPEM != "" {
		t.Fatalf("poll while pending: %+v %v", r, err)
	}
	if _, err := s.DeviceByCertificate(ctx, id, "00"); !errors.Is(err, ErrDenied) {
		t.Fatalf("pending device authorised: %v", err)
	}
	d, err := s.ApproveDevice(ctx, id, sign)
	if err != nil || d.Status != "active" || d.CertSerial == nil || d.AwaitingApproval {
		t.Fatalf("approve: %+v %v", d, err)
	}
	if r, err = s.Enroll(ctx, req, sign); err != nil || r.CertPEM == "" {
		t.Fatalf("poll after approval: %+v %v", r, err)
	}
	first := serialOf(t, r.CertPEM)
	// A different key cannot collect the certificate; a second device cannot reuse the token.
	if _, err := s.Enroll(ctx, enroll.Request{Token: manual, DeviceID: id, CSR: newCSR(t)}, sign); !errors.Is(err, ErrConflict) {
		t.Fatalf("other key: %v", err)
	}
	if _, err := s.Enroll(ctx, enroll.Request{Token: manual, DeviceID: "6f1c2a3e-1b2c-4d5e-8f90-000000000002", CSR: newCSR(t)}, sign); !errors.Is(err, ErrDenied) {
		t.Fatalf("token reuse: %v", err)
	}

	// mTLS authorisation and renewal with the previous-serial grace window.
	if _, err := s.DeviceByCertificate(ctx, id, first); err != nil {
		t.Fatal(err)
	}
	renewed, err := s.RenewCertificate(ctx, id, first, newCSR(t), sign)
	if err != nil {
		t.Fatal(err)
	}
	second := serialOf(t, renewed)
	if _, err := s.DeviceByCertificate(ctx, id, first); err != nil {
		t.Fatalf("previous serial before first use of the new one: %v", err)
	}
	if _, err := s.DeviceByCertificate(ctx, id, second); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeviceByCertificate(ctx, id, first); !errors.Is(err, ErrDenied) {
		t.Fatalf("previous serial after the new one was used: %v", err)
	}
	if err := s.RecordHeartbeat(ctx, id, enroll.Heartbeat{AgentVersion: "1.1", RunningVersion: 7, Hostname: "bo-fw-1", Healthy: false, Checks: map[string]string{"vpp": "down"}}); err != nil {
		t.Fatal(err)
	}
	d, _ = s.GetDevice(ctx, id)
	if d.LastSeen == nil || d.RunningVersion != 7 || d.Health.Checks["vpp"] != "down" || d.HA != nil {
		t.Fatalf("heartbeat: %+v", d)
	}
	// An HA node reports its part in the pair (ADR-0122); a heartbeat without it: standalone.
	since := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if err := s.RecordHeartbeat(ctx, id, enroll.Heartbeat{AgentVersion: "1.1", RunningVersion: 7, Hostname: "bo-fw-1", Healthy: true,
		HA: &enroll.HAState{Role: "secondary", State: "standby", Peer: "10.0.1.2", Since: since, InSync: true}}); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.GetDevice(ctx, id); d.HA == nil || d.HA.Role != "secondary" || d.HA.State != "standby" || !d.HA.Since.Equal(since) || !d.HA.InSync {
		t.Fatalf("ha: %+v", d.HA)
	}
	if err := s.RecordHeartbeat(ctx, id, enroll.Heartbeat{AgentVersion: "1.1", RunningVersion: 7, Hostname: "bo-fw-1", Healthy: true}); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.GetDevice(ctx, id); d.HA != nil {
		t.Fatalf("standalone again: %+v", d.HA)
	}

	// Disable cuts access at once; reset requires a fresh token.
	disabled := "disabled"
	if _, err := s.UpdateDevice(ctx, id, DevicePatch{Status: &disabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeviceByCertificate(ctx, id, second); !errors.Is(err, ErrDenied) {
		t.Fatalf("disabled device authorised: %v", err)
	}
	if _, err := s.ResetEnrollment(ctx, id); err != nil {
		t.Fatal(err)
	}
	_, auto, _ := s.CreateEnrollToken(ctx, "auto", nil, 5, time.Hour, true, "admin")
	if _, err := s.Enroll(ctx, enroll.Request{Token: auto, DeviceID: id, Serial: "WRONG", CSR: newCSR(t)}, sign); !errors.Is(err, ErrDenied) {
		t.Fatalf("serial mismatch: %v", err)
	}
	r, err = s.Enroll(ctx, enroll.Request{Token: auto, DeviceID: id, Serial: "SN1", CSR: newCSR(t)}, sign)
	if err != nil || r.CertPEM == "" || r.Device.Status != "active" {
		t.Fatalf("auto re-enroll: %+v %v", r, err)
	}
	if _, err := s.DeviceByCertificate(ctx, id, second); !errors.Is(err, ErrDenied) {
		t.Fatal("certificate from before the reset still accepted")
	}

	// Auto-approved new device; name collision gets a suffix; expired and revoked tokens fail.
	r, err = s.Enroll(ctx, enroll.Request{Token: auto, DeviceID: "6f1c2a3e-1b2c-4d5e-8f90-000000000003", Name: "bo-fw-1", CSR: newCSR(t)}, sign)
	if err != nil || r.Device.Name != "bo-fw-1-6f1c2a3e" {
		t.Fatalf("auto new device: %+v %v", r.Device, err)
	}
	tok, short, _ := s.CreateEnrollToken(ctx, "short", nil, 1, time.Millisecond, true, "admin")
	time.Sleep(5 * time.Millisecond)
	if _, err := s.Enroll(ctx, enroll.Request{Token: short, DeviceID: "6f1c2a3e-1b2c-4d5e-8f90-000000000004", CSR: newCSR(t)}, sign); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired token: %v", err)
	}
	_ = s.RevokeEnrollToken(ctx, tok.ID)
	if list, _ := s.ListEnrollTokens(ctx); len(list) != 2 {
		t.Fatalf("token list: %+v", list)
	}
	if _, err := s.Enroll(ctx, enroll.Request{Token: "gce_nope", DeviceID: id, CSR: newCSR(t)}, sign); !errors.Is(err, ErrDenied) {
		t.Fatalf("unknown token: %v", err)
	}
}

// TestEnrollOneConnection: with a one-connection pool, a Signer reading through the store (the
// licence check) and a held leader lock must not wait for a second connection.
func TestEnrollOneConnection(t *testing.T) {
	cfg := pgtest.Migrated(t).Config()
	cfg.MaxConns, cfg.MinConns = 1, 0
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := New(pool)
	ctx, cancel := context.WithTimeout(tenancy.Default(context.Background()), 10*time.Second)
	defer cancel()
	release, leader, err := s.TryLeader(ctx, 4242)
	if err != nil || !leader {
		t.Fatalf("leader: %v %v", leader, err)
	}
	defer release()
	authority, err := ca.Init(t.TempDir(), "Gencore")
	if err != nil {
		t.Fatal(err)
	}
	checked := false
	sign := func(ctx context.Context, csr, id string) (ca.Issued, error) {
		if _, err := s.DeviceManaged(ctx, id); err != nil {
			return ca.Issued{}, err
		}
		if _, err := s.ManagedDevices(ctx); err != nil {
			return ca.Issued{}, err
		}
		if _, err := s.ListLicenses(ctx); err != nil {
			return ca.Issued{}, err
		}
		checked = true
		return authority.SignDevice(csr, id, 0)
	}
	_, tok, err := s.CreateEnrollToken(ctx, "auto", nil, 1, time.Hour, true, "admin")
	if err != nil {
		t.Fatal(err)
	}
	id := "6f1c2a3e-1b2c-4d5e-8f90-0000000000c1"
	r, err := s.Enroll(ctx, enroll.Request{Token: tok, DeviceID: id, CSR: newCSR(t)}, sign)
	if err != nil || r.CertPEM == "" || !checked {
		t.Fatalf("enrol: %v (checked %v)", err, checked)
	}
	if _, err := s.RenewCertificate(ctx, id, serialOf(t, r.CertPEM), newCSR(t), sign); err != nil {
		t.Fatalf("renew: %v", err)
	}
}
