package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// SettingJSON reads a JSON setting into v; it reports whether the key exists.
func (s *Store) SettingJSON(ctx context.Context, key string, v any) (bool, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(raw, v)
}

// SetSettingJSON writes a JSON setting.
func (s *Store) SetSettingJSON(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, $2::jsonb)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, string(b))
	return err
}

// Compliance summarises access hygiene and fleet state for compliance reviews (CEN-08).
type Compliance struct {
	Users             int  `json:"users"`
	DisabledUsers     int  `json:"disabled_users"`
	AdminsWithoutMFA  int  `json:"admins_without_mfa" jsonschema:"description=Enabled local users with an admin binding and no TOTP"`
	RequireAdminMFA   bool `json:"require_admin_mfa"`
	TokensNoExpiry    int  `json:"api_tokens_without_expiry"`
	AutoApproveTokens int  `json:"auto_approve_enrollment_tokens" jsonschema:"description=Live enrolment tokens that issue certificates without approval"`
	Changes30d        int  `json:"changes_30d" jsonschema:"description=Successful audited changes in the last 30 days"`
	Denied30d         int  `json:"denied_30d"`
	Devices           int  `json:"devices"`
	DevicesDrift      int  `json:"devices_with_drift"`
	DevicesFailed     int  `json:"devices_with_failed_config"`
	CertsExpiring30d  int  `json:"device_certs_expiring_30d"`
	DevicesOffline24h int  `json:"devices_offline_24h" jsonschema:"description=Active devices without a heartbeat for 24 hours"`
	AuditEntries      int  `json:"audit_entries"`
}

// ComplianceSummary computes the summary in one round trip.
func (s *Store) ComplianceSummary(ctx context.Context) (Compliance, error) {
	var c Compliance
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM users),
		(SELECT count(*) FROM users WHERE disabled),
		(SELECT count(DISTINCT u.id) FROM users u JOIN role_bindings b ON b.user_id = u.id
		   WHERE b.role = 'admin' AND NOT u.disabled AND u.source = 'local' AND u.totp_sealed IS NULL
		     AND NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)),
		coalesce((SELECT value::boolean FROM settings WHERE key = 'require_admin_mfa'), false),
		(SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL AND expires_at IS NULL),
		(SELECT count(*) FROM enrollment_tokens WHERE revoked_at IS NULL AND expires_at > now() AND auto_approve AND uses < max_uses),
		(SELECT count(*) FROM audit_log WHERE ts > now() - interval '30 days' AND result = 'success'),
		(SELECT count(*) FROM audit_log WHERE ts > now() - interval '30 days' AND result = 'denied'),
		(SELECT count(*) FROM devices),
		(SELECT count(*) FROM devices WHERE applied_version > 0 AND running_hash <> '' AND running_hash <> applied_hash),
		(SELECT count(*) FROM devices WHERE apply_status = 'failed'),
		(SELECT count(*) FROM devices WHERE cert_not_after < now() + interval '30 days'),
		(SELECT count(*) FROM devices WHERE status = 'active' AND (last_seen IS NULL OR last_seen < now() - interval '24 hours')),
		(SELECT count(*) FROM audit_log)`).Scan(
		&c.Users, &c.DisabledUsers, &c.AdminsWithoutMFA, &c.RequireAdminMFA, &c.TokensNoExpiry, &c.AutoApproveTokens,
		&c.Changes30d, &c.Denied30d, &c.Devices, &c.DevicesDrift, &c.DevicesFailed, &c.CertsExpiring30d, &c.DevicesOffline24h, &c.AuditEntries)
	return c, err
}
