package store

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/gencore/ngfw/central/internal/ca"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/enroll"
)

// ErrDenied is returned when an enrolment or device credential is not acceptable.
var ErrDenied = errors.New("store: denied")

// Signer issues a device certificate from a CSR. ctx is scoped to the device's tenant (its
// licence capacity is checked there) and carries the store's transaction: the Signer may read
// through the store's methods on ctx, but must not begin another transaction or use a
// connection of its own (see inTx).
type Signer func(ctx context.Context, csrPEM, deviceID string) (ca.Issued, error)

// EnrollToken is an enrolment token (the secret is only returned on creation).
type EnrollToken struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	GroupID     *string    `json:"group_id"`
	MaxUses     int        `json:"max_uses"`
	Uses        int        `json:"uses"`
	AutoApprove bool       `json:"auto_approve"`
	ExpiresAt   time.Time  `json:"expires_at"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	TenantID    string     `json:"tenant_id"`
}

const enrollTokenCols = `id::text, name, group_id::text, max_uses, uses, auto_approve, expires_at, created_by, created_at, revoked_at, tenant_id::text`

func scanEnrollToken(r pgx.Row) (EnrollToken, error) {
	var t EnrollToken
	err := r.Scan(&t.ID, &t.Name, &t.GroupID, &t.MaxUses, &t.Uses, &t.AutoApprove, &t.ExpiresAt, &t.CreatedBy, &t.CreatedAt, &t.RevokedAt, &t.TenantID)
	return t, mapErr(err)
}

// CreateEnrollToken issues an enrolment token; ttl is capped at 30 days.
func (s *Store) CreateEnrollToken(ctx context.Context, name string, groupID *string, maxUses int, ttl time.Duration, autoApprove bool, createdBy string) (EnrollToken, string, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return EnrollToken{}, "", err
	}
	if ttl <= 0 || ttl > 30*24*time.Hour {
		return EnrollToken{}, "", fmt.Errorf("%w: ttl must be between 1 second and 30 days", ErrInvalid)
	}
	if maxUses <= 0 {
		maxUses = 1
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return EnrollToken{}, "", err
	}
	secret := enroll.TokenPrefix + hex.EncodeToString(raw)
	t, err := scanEnrollToken(s.pool.QueryRow(ctx, `INSERT INTO enrollment_tokens (name, token_hash, group_id, max_uses, auto_approve, expires_at, created_by, tenant_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING `+enrollTokenCols, name, hashToken(secret), groupID, maxUses, autoApprove, time.Now().Add(ttl), createdBy, tid))
	return t, secret, err
}

// ListEnrollTokens returns tokens that are neither revoked nor expired for more than a day.
func (s *Store) ListEnrollTokens(ctx context.Context) ([]EnrollToken, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+enrollTokenCols+` FROM enrollment_tokens
		WHERE revoked_at IS NULL AND expires_at > now() - interval '1 day' AND `+tenantCond("tenant_id", 1)+` ORDER BY created_at DESC`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EnrollToken{}
	for rows.Next() {
		t, err := scanEnrollToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeEnrollToken revokes a token; devices still waiting on it can no longer collect a certificate.
func (s *Store) RevokeEnrollToken(ctx context.Context, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE enrollment_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL AND `+tenantCond("tenant_id", 2), id, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// EnrollResult is the outcome of an enrolment attempt.
type EnrollResult struct {
	Device  Device
	CertPEM string // empty while pending approval
}

func samePublicKey(certPEM, csrPEM string) bool {
	cb, _ := pem.Decode([]byte(certPEM))
	if cb == nil {
		return false
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return false
	}
	csr, err := ca.ParseCSR(csrPEM)
	if err != nil {
		return false
	}
	pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(csr.PublicKey)
}

// Enroll processes an enrolment request (ADR-0015 §3). Re-sending the same request polls: it
// returns the certificate once the device is approved. No scope: the enrolment token names the
// tenant, and a new device joins it; a device registered in another tenant is refused.
func (s *Store) Enroll(ctx context.Context, req enroll.Request, sign Signer) (EnrollResult, error) {
	if !enroll.ValidDeviceID(req.DeviceID) {
		return EnrollResult{}, fmt.Errorf("%w: device_id must be a lower-case UUID", ErrInvalid)
	}
	if _, err := ca.ParseCSR(req.CSR); err != nil {
		return EnrollResult{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var res EnrollResult
	var tenant string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var tokID string
		var groupID *string
		var maxUses, uses int
		var auto, expired, revoked bool
		err := tx.QueryRow(ctx, `SELECT id::text, group_id::text, max_uses, uses, auto_approve, expires_at <= now(), revoked_at IS NOT NULL, tenant_id::text
			FROM enrollment_tokens WHERE token_hash = $1 FOR UPDATE`, hashToken(req.Token)).
			Scan(&tokID, &groupID, &maxUses, &uses, &auto, &expired, &revoked, &tenant)
		if errors.Is(err, pgx.ErrNoRows) || revoked {
			return fmt.Errorf("%w: unknown or revoked enrolment token", ErrDenied)
		}
		if err != nil {
			return err
		}
		var serial, status, devTenant string
		var certSerial, certPEM, pendingCSR, via *string
		err = tx.QueryRow(ctx, `SELECT serial, status, cert_serial, cert_pem, pending_csr, enrolled_via::text, tenant_id::text FROM devices WHERE id = $1 FOR UPDATE`, req.DeviceID).
			Scan(&serial, &status, &certSerial, &certPEM, &pendingCSR, &via, &devTenant)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if exists && devTenant != tenant {
			return fmt.Errorf("%w: the device is registered in another tenant", ErrDenied)
		}
		sameToken := via != nil && *via == tokID
		switch {
		case exists && status == "disabled":
			return fmt.Errorf("%w: device is disabled", ErrDenied)
		case exists && certSerial != nil:
			// Already enrolled: deliver the certificate again only to the same token and key
			// (a lost response while polling); otherwise an admin must reset the enrolment.
			if sameToken && certPEM != nil && samePublicKey(*certPEM, req.CSR) {
				res.CertPEM = *certPEM
				return nil
			}
			return fmt.Errorf("%w: device is already enrolled; an admin must reset its enrolment first", ErrConflict)
		case exists && pendingCSR != nil && sameToken:
			// Polling while pending: accept a replacement CSR (the agent may have regenerated its key).
			_, err := tx.Exec(ctx, `UPDATE devices SET pending_csr = $2 WHERE id = $1`, req.DeviceID, req.CSR)
			return err
		case exists && pendingCSR != nil:
			return fmt.Errorf("%w: device is awaiting approval of another enrolment", ErrConflict)
		}
		// A new use of the token.
		if expired {
			return fmt.Errorf("%w: enrolment token expired", ErrDenied)
		}
		if uses >= maxUses {
			return fmt.Errorf("%w: enrolment token already used", ErrDenied)
		}
		if exists && serial != "" && serial != req.Serial {
			return fmt.Errorf("%w: serial does not match the pre-registered device", ErrDenied)
		}
		if _, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET uses = uses + 1 WHERE id = $1`, tokID); err != nil {
			return err
		}
		if !exists {
			name := req.Name
			if name == "" {
				name = "device-" + req.DeviceID[:8]
			}
			var taken bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE tenant_id = $2 AND name = $1)`, name, tenant).Scan(&taken); err != nil {
				return err
			}
			if taken {
				name = name + "-" + req.DeviceID[:8]
			}
			if _, err := tx.Exec(ctx, `INSERT INTO devices (id, name, serial, group_id, tenant_id) VALUES ($1, $2, $3, $4, $5)`, req.DeviceID, name, req.Serial, groupID, tenant); err != nil {
				return mapErr(err)
			}
		} else if groupID != nil {
			if _, err := tx.Exec(ctx, `UPDATE devices SET group_id = coalesce(group_id, $2::uuid) WHERE id = $1`, req.DeviceID, groupID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET enrolled_via = $2, agent_version = $3, serial = CASE WHEN serial = '' THEN $4 ELSE serial END, updated_at = now() WHERE id = $1`,
			req.DeviceID, tokID, req.Version, req.Serial); err != nil {
			return err
		}
		if !auto {
			_, err := tx.Exec(ctx, `UPDATE devices SET pending_csr = $2, status = 'pending' WHERE id = $1`, req.DeviceID, req.CSR)
			return err
		}
		pemCert, err := issue(ctx, tx, req.DeviceID, req.CSR, "enroll", sign)
		res.CertPEM = pemCert
		return err
	})
	if err != nil {
		return EnrollResult{}, mapErr(err)
	}
	d, err := s.GetDevice(tenancy.Tenant(ctx, tenant), req.DeviceID)
	res.Device = d
	return res, err
}

// issue signs csr, makes it the device's current certificate and activates the device.
func issue(ctx context.Context, tx pgx.Tx, deviceID, csr, reason string, sign Signer) (string, error) {
	var tid string
	if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM devices WHERE id = $1`, deviceID).Scan(&tid); err != nil {
		return "", err
	}
	iss, err := sign(inTx(tenancy.Tenant(ctx, tid), tx), csr, deviceID)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET cert_pem = $2, cert_serial = $3, cert_not_after = $4, prev_cert_serial = NULL,
		pending_csr = NULL, status = 'active', enrolled_at = now(), updated_at = now() WHERE id = $1`, deviceID, iss.PEM, iss.Serial, iss.NotAfter); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_certificates (serial, device_id, reason, not_after) VALUES ($1, $2, $3, $4)`, iss.Serial, deviceID, reason, iss.NotAfter); err != nil {
		return "", err
	}
	return iss.PEM, nil
}

// ApproveDevice issues the certificate for a device awaiting approval.
func (s *Store) ApproveDevice(ctx context.Context, id string, sign Signer) (Device, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Device{}, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var csr *string
		if err := tx.QueryRow(ctx, `SELECT pending_csr FROM devices WHERE id = $1 AND `+tenantCond("tenant_id", 2)+` FOR UPDATE`, id, ta).Scan(&csr); err != nil {
			return err
		}
		if csr == nil {
			return fmt.Errorf("%w: device is not awaiting approval", ErrConflict)
		}
		_, err := issue(ctx, tx, id, *csr, "approve", sign)
		return err
	})
	if err != nil {
		return Device{}, mapErr(err)
	}
	return s.GetDevice(ctx, id)
}

// ResetEnrollment invalidates the device's certificate so it must enrol again with a new token.
func (s *Store) ResetEnrollment(ctx context.Context, id string) (Device, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Device{}, err
	}
	return scanDevice(s.pool.QueryRow(ctx, `UPDATE devices SET cert_pem = NULL, cert_serial = NULL, prev_cert_serial = NULL, cert_not_after = NULL,
		pending_csr = NULL, enrolled_via = NULL, enrolled_at = NULL, status = 'pending', updated_at = now() WHERE id = $1 AND `+tenantCond("tenant_id", 2)+` RETURNING `+deviceCols, id, ta))
}

// DeviceByCertificate authorises a device-channel call: the device must be active and the
// presented serial its current certificate, or the previous one until the current is first used.
// No scope: the certificate identifies the device, whose tenant then scopes the call.
func (s *Store) DeviceByCertificate(ctx context.Context, id, serial string) (Device, error) {
	var status string
	var cur, prev *string
	err := s.pool.QueryRow(ctx, `SELECT status, cert_serial, prev_cert_serial FROM devices WHERE id = $1`, id).Scan(&status, &cur, &prev)
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, fmt.Errorf("%w: unknown device", ErrDenied)
	}
	if err != nil {
		return Device{}, err
	}
	switch {
	case status != "active":
		return Device{}, fmt.Errorf("%w: device is %s", ErrDenied, status)
	case cur != nil && *cur == serial:
		if prev != nil {
			if _, err := s.pool.Exec(ctx, `UPDATE devices SET prev_cert_serial = NULL WHERE id = $1 AND cert_serial = $2`, id, serial); err != nil {
				return Device{}, err
			}
		}
	case prev != nil && *prev == serial:
	default:
		return Device{}, fmt.Errorf("%w: certificate is not current for this device", ErrDenied)
	}
	return s.GetDevice(tenancy.AllTenants(ctx), id)
}

// RenewCertificate issues a new certificate; presented is the serial the device authenticated with.
func (s *Store) RenewCertificate(ctx context.Context, id, presented, csr string, sign Signer) (string, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return "", err
	}
	var out string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM devices WHERE id = $1 AND `+tenantCond("tenant_id", 2)+` FOR UPDATE`, id, ta).Scan(&status); err != nil {
			return err
		}
		if status != "active" {
			return fmt.Errorf("%w: device is %s", ErrDenied, status)
		}
		iss, err := sign(inTx(ctx, tx), csr, id)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET cert_pem = $2, cert_serial = $3, cert_not_after = $4, prev_cert_serial = $5, updated_at = now() WHERE id = $1`,
			id, iss.PEM, iss.Serial, iss.NotAfter, presented); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_certificates (serial, device_id, reason, not_after) VALUES ($1, $2, 'renew', $3)`, iss.Serial, id, iss.NotAfter); err != nil {
			return err
		}
		out = iss.PEM
		return nil
	})
	return out, mapErr(err)
}

// RecordHeartbeat stores reported device state.
func (s *Store) RecordHeartbeat(ctx context.Context, id string, hb enroll.Heartbeat) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	health, _ := json.Marshal(Health{Healthy: hb.Healthy, Checks: hb.Checks})
	var installed *string // nil keeps the stored value (agents without an updater send none)
	if hb.Installed != nil {
		b, _ := json.Marshal(hb.Installed)
		v := string(b)
		installed = &v
	}
	var override *string // a heartbeat without one means the override is off (ADR-0023)
	if hb.LocalOverride != nil {
		b, _ := json.Marshal(hb.LocalOverride)
		v := string(b)
		override = &v
	}
	var ha *string // a heartbeat without one: standalone (ADR-0122)
	if hb.HA != nil {
		b, _ := json.Marshal(hb.HA)
		v := string(b)
		ha = &v
	}
	_, err = s.pool.Exec(ctx, `UPDATE devices SET last_seen = now(), agent_version = $2, running_version = $3, hostname = $4, health = $5::jsonb,
		running_hash = CASE WHEN $6 <> '' THEN $6 ELSE running_hash END, installed = COALESCE($7::jsonb, installed), local_override = $8::jsonb, ha = $9::jsonb
		WHERE id = $1 AND `+tenantCond("tenant_id", 10),
		id, hb.AgentVersion, hb.RunningVersion, hb.Hostname, string(health), hb.RunningHash, installed, override, ha, ta)
	return mapErr(err)
}
