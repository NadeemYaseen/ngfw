package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/gencore/ngfw/pkg/license"
)

// StoredLicense is a licence file Central holds (DOC-04, ADR-0132).
type StoredLicense struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind" jsonschema:"enum=appliance,enum=fleet"`
	Customer   string    `json:"customer"`
	Tier       string    `json:"tier"`
	Appliances int       `json:"appliances"`
	DeviceIDs  []string  `json:"device_ids"`
	Features   []string  `json:"features"`
	IssuedAt   time.Time `json:"issued_at"`
	NotBefore  time.Time `json:"not_before"`
	ExpiresAt  time.Time `json:"expires_at"`
	GraceDays  int       `json:"grace_days"`
	Dev        bool      `json:"dev"`
	DevKey     bool      `json:"dev_key"`
	KeyID      string    `json:"key_id"`
	SHA256     string    `json:"sha256"`
	UploadedAt time.Time `json:"uploaded_at"`
	UploadedBy string    `json:"uploaded_by"`
	// Assigned counts the devices the licence is assigned to.
	Assigned int    `json:"assigned"`
	Raw      string `json:"-"`
}

// License rebuilds the verified licence from its stored fields (for state evaluation).
func (l StoredLicense) License() *license.License {
	return &license.License{Payload: license.Payload{ID: l.ID, Customer: l.Customer, Kind: l.Kind, Tier: l.Tier, Appliances: l.Appliances,
		DeviceIDs: l.DeviceIDs, Features: l.Features, IssuedAt: l.IssuedAt, NotBefore: l.NotBefore, ExpiresAt: l.ExpiresAt,
		GraceDays: l.GraceDays, Dev: l.Dev}, KeyID: l.KeyID, DevKey: l.DevKey, SHA256: l.SHA256}
}

// LicenseAssignment is one device's licence.
type LicenseAssignment struct {
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	LicenseID  string    `json:"license_id"`
	AssignedAt time.Time `json:"assigned_at"`
	AssignedBy string    `json:"assigned_by"`
}

const licenseCols = `l.id, l.kind, l.customer, l.tier, l.appliances, l.device_ids, l.features, l.issued_at, l.not_before, l.expires_at,
	l.grace_days, l.dev, l.dev_key, l.key_id, l.sha256, l.uploaded_at, l.uploaded_by, l.raw,
	(SELECT count(*) FROM license_assignments a WHERE a.license_id = l.id)`

func scanLicense(row pgx.Row) (StoredLicense, error) {
	var l StoredLicense
	err := row.Scan(&l.ID, &l.Kind, &l.Customer, &l.Tier, &l.Appliances, &l.DeviceIDs, &l.Features, &l.IssuedAt, &l.NotBefore, &l.ExpiresAt,
		&l.GraceDays, &l.Dev, &l.DevKey, &l.KeyID, &l.SHA256, &l.UploadedAt, &l.UploadedBy, &l.Raw, &l.Assigned)
	return l, mapErr(err)
}

// AddLicense stores a verified licence. The same file again is answered with the stored one;
// another file with the same licence id is a conflict.
func (s *Store) AddLicense(ctx context.Context, l *license.License, by string) (StoredLicense, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return StoredLicense{}, err
	}
	ids := l.DeviceIDs
	if ids == nil {
		ids = []string{}
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO licenses (id, kind, customer, tier, appliances, device_ids, features, issued_at, not_before, expires_at,
			grace_days, dev, dev_key, key_id, sha256, raw, uploaded_by, tenant_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
		l.ID, l.Kind, l.Customer, l.Tier, l.Appliances, ids, l.Features, l.IssuedAt, l.NotBefore, l.ExpiresAt,
		l.GraceDays, l.Dev, l.DevKey, l.KeyID, l.SHA256, string(l.Raw), by, tid)
	if err != nil {
		err = mapErr(err)
		if errors.Is(err, ErrConflict) {
			if cur, gerr := s.GetLicense(ctx, l.ID); gerr == nil && cur.SHA256 == l.SHA256 {
				return cur, nil
			}
			// Licence ids are unique across the installation: a licence belongs to one tenant.
			return StoredLicense{}, fmt.Errorf("%w: another licence file with id %s is stored", ErrConflict, l.ID)
		}
		return StoredLicense{}, err
	}
	return s.GetLicense(ctx, l.ID)
}

// ListLicenses lists the stored licences, newest expiry first.
func (s *Store) ListLicenses(ctx context.Context) ([]StoredLicense, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q(ctx).Query(ctx, `SELECT `+licenseCols+` FROM licenses l WHERE `+tenantCond("l.tenant_id", 1)+` ORDER BY l.expires_at DESC, l.id`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StoredLicense{}
	for rows.Next() {
		l, err := scanLicense(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// GetLicense returns one licence.
func (s *Store) GetLicense(ctx context.Context, id string) (StoredLicense, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return StoredLicense{}, err
	}
	return scanLicense(s.pool.QueryRow(ctx, `SELECT `+licenseCols+` FROM licenses l WHERE l.id = $1 AND `+tenantCond("l.tenant_id", 2), id, ta))
}

// DeleteLicense removes a licence no device is assigned.
func (s *Store) DeleteLicense(ctx context.Context, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM licenses WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta)
	if err != nil {
		err = mapErr(err)
		if errors.Is(err, ErrInvalid) { // foreign key: still assigned
			return fmt.Errorf("%w: licence %s is assigned to devices; unassign it first", ErrConflict, id)
		}
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// AssignLicense assigns the licence to the device, replacing the device's previous one. An
// appliance licence goes to one device, a fleet licence to at most its number of appliances; a
// bound licence only to the devices it names; a licence past its grace period to none. Licence
// and device must be of the same tenant (the scope's).
func (s *Store) AssignLicense(ctx context.Context, deviceID, licenseID, by string, now time.Time) (LicenseAssignment, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return LicenseAssignment{}, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM devices WHERE id = $1 AND `+tenantCond("tenant_id", 2), deviceID, ta).Scan(&tid); err != nil {
			return err
		}
		l, err := scanLicense(tx.QueryRow(ctx, `SELECT `+licenseCols+` FROM licenses l WHERE l.id = $1 AND l.tenant_id = $2 FOR UPDATE`, licenseID, tid))
		if err != nil {
			return err
		}
		if l.License().StateAt(now) == license.StateExpired {
			return fmt.Errorf("%w: licence %s expired on %s and its grace period has ended", ErrConflict, l.ID, l.ExpiresAt.Format(time.DateOnly))
		}
		if len(l.DeviceIDs) > 0 && !slices.Contains(l.DeviceIDs, deviceID) {
			return fmt.Errorf("%w: licence %s is bound to other appliances", ErrConflict, l.ID)
		}
		var others int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM license_assignments WHERE license_id = $1 AND device_id <> $2`, licenseID, deviceID).Scan(&others); err != nil {
			return err
		}
		if others >= l.Appliances {
			return fmt.Errorf("%w: licence %s covers %d appliance(s), all assigned", ErrConflict, l.ID, l.Appliances)
		}
		_, err = tx.Exec(ctx, `INSERT INTO license_assignments (device_id, license_id, assigned_by, tenant_id) VALUES ($1, $2, $3, $4)
			ON CONFLICT (device_id) DO UPDATE SET license_id = EXCLUDED.license_id, assigned_at = now(), assigned_by = EXCLUDED.assigned_by`,
			deviceID, licenseID, by, tid)
		return err
	})
	if err != nil {
		return LicenseAssignment{}, mapErr(err)
	}
	return s.DeviceLicenseAssignment(ctx, deviceID)
}

// UnassignLicense removes the device's licence.
func (s *Store) UnassignLicense(ctx context.Context, deviceID string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM license_assignments WHERE device_id = $1 AND `+tenantCond("tenant_id", 2), deviceID, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const assignmentCols = `a.device_id::text, d.name, a.license_id, a.assigned_at, a.assigned_by`

// DeviceLicenseAssignment is the device's assignment (ErrNotFound: none).
func (s *Store) DeviceLicenseAssignment(ctx context.Context, deviceID string) (LicenseAssignment, error) {
	var a LicenseAssignment
	ta, err := tenantArg(ctx)
	if err != nil {
		return a, err
	}
	err = s.pool.QueryRow(ctx, `SELECT `+assignmentCols+` FROM license_assignments a JOIN devices d ON d.id = a.device_id
		WHERE a.device_id = $1 AND `+tenantCond("a.tenant_id", 2), deviceID, ta).
		Scan(&a.DeviceID, &a.DeviceName, &a.LicenseID, &a.AssignedAt, &a.AssignedBy)
	return a, mapErr(err)
}

// LicenseAssignments lists every assignment, by device name.
func (s *Store) LicenseAssignments(ctx context.Context) ([]LicenseAssignment, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.q(ctx).Query(ctx, `SELECT `+assignmentCols+` FROM license_assignments a JOIN devices d ON d.id = a.device_id
		WHERE `+tenantCond("a.tenant_id", 1)+` ORDER BY d.name`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LicenseAssignment{}
	for rows.Next() {
		var a LicenseAssignment
		if err := rows.Scan(&a.DeviceID, &a.DeviceName, &a.LicenseID, &a.AssignedAt, &a.AssignedBy); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeviceLicenseFile is the raw licence file assigned to the device and its SHA-256
// (ErrNotFound: none).
func (s *Store) DeviceLicenseFile(ctx context.Context, deviceID string) (raw, sha string, err error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return "", "", err
	}
	err = s.pool.QueryRow(ctx, `SELECT l.raw, l.sha256 FROM license_assignments a JOIN licenses l ON l.id = a.license_id AND l.tenant_id = a.tenant_id
		WHERE a.device_id = $1 AND `+tenantCond("a.tenant_id", 2), deviceID, ta).
		Scan(&raw, &sha)
	return raw, sha, mapErr(err)
}

// ManagedDevices counts the devices Central manages: enrolled (a certificate was issued) and
// not disabled, in scope. A tenant's fleet licences are compared with its own count.
func (s *Store) ManagedDevices(ctx context.Context) (int, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return 0, err
	}
	var n int
	err = s.q(ctx).QueryRow(ctx, `SELECT count(*) FROM devices WHERE cert_serial IS NOT NULL AND status <> 'disabled' AND `+tenantCond("tenant_id", 1), ta).Scan(&n)
	return n, err
}

// DeviceManaged reports whether the device in scope already holds a certificate (counted already).
func (s *Store) DeviceManaged(ctx context.Context, deviceID string) (bool, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return false, err
	}
	var ok bool
	err = s.q(ctx).QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND cert_serial IS NOT NULL AND status <> 'disabled' AND `+tenantCond("tenant_id", 2)+`)`,
		deviceID, ta).Scan(&ok)
	return ok, err
}
