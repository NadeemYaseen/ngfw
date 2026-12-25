package store

import (
	"context"
	"fmt"
	"time"
)

var sprintf = fmt.Sprintf

// Secret is a value Central distributes to the devices whose configuration references it
// as secret://<name> (ADR-0106). The value itself never leaves the store unsealed through
// this type.
type Secret struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Version     int       `json:"version" jsonschema:"description=Counts the writes of the value"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedBy   string    `json:"updated_by"`
	// Devices is the number of devices whose desired configuration references the secret.
	Devices int `json:"devices"`
}

// SealedSecret is a stored value, still sealed, with its change counter.
type SealedSecret struct {
	Name   string
	Sealed string
	Epoch  int64
}

// desiredDocs is the latest deployable (not_before passed) document of every device of the
// tenant bound at $1 (tenantArg).
const desiredDocs = `SELECT DISTINCT ON (c.device_id) c.device_id, c.document FROM device_configs c JOIN devices dd ON dd.id = c.device_id
	WHERE c.not_before <= now() AND ($1::uuid IS NULL OR dd.tenant_id = $1::uuid) ORDER BY c.device_id, c.version DESC`

// refsOf lists the secret names a document references (strings starting secret://).
const refsOf = `SELECT DISTINCT substr(r #>> '{}', 10) AS name
	FROM jsonb_path_query(%s, 'strict $.** ? (@.type() == "string" && @ starts with "secret://")') AS r`

// ListSecrets lists the secrets without their values, with how many devices use each.
func (s *Store) ListSecrets(ctx context.Context) ([]Secret, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `WITH d AS (`+desiredDocs+`),
		u AS (SELECT r.name, count(*) AS n FROM d, LATERAL (`+sprintf(refsOf, "d.document")+`) r GROUP BY r.name)
		SELECT s.name, s.description, s.version, s.updated_at, s.updated_by, COALESCE(u.n, 0)
		FROM central_secrets s LEFT JOIN u ON u.name = s.name WHERE `+tenantCond("s.tenant_id", 1)+` ORDER BY s.name`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Secret{}
	for rows.Next() {
		var x Secret
		if err := rows.Scan(&x.Name, &x.Description, &x.Version, &x.UpdatedAt, &x.UpdatedBy, &x.Devices); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// PutSecret creates or replaces a secret's sealed value; every write moves its epoch so the
// devices using it fetch it again.
func (s *Store) PutSecret(ctx context.Context, name, sealed, description, by string) (Secret, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return Secret{}, err
	}
	var x Secret
	err = s.pool.QueryRow(ctx, `INSERT INTO central_secrets (name, sealed, description, updated_by, tenant_id) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, name) DO UPDATE SET sealed = EXCLUDED.sealed, description = EXCLUDED.description,
			version = central_secrets.version + 1, epoch = nextval('central_secrets_epoch'), updated_at = now(), updated_by = EXCLUDED.updated_by
		RETURNING name, description, version, updated_at, updated_by`, name, sealed, description, by, tid).
		Scan(&x.Name, &x.Description, &x.Version, &x.UpdatedAt, &x.UpdatedBy)
	return x, mapErr(err)
}

// SecretUsers lists the devices (names) whose desired configuration references the secret.
func (s *Store) SecretUsers(ctx context.Context, name string) ([]string, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `WITH d AS (`+desiredDocs+`)
		SELECT dev.name FROM d JOIN devices dev ON dev.id = d.device_id
		WHERE EXISTS (SELECT 1 FROM (`+sprintf(refsOf, "d.document")+`) r WHERE r.name = $2) ORDER BY dev.name`, ta, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DeleteSecret removes a secret.
func (s *Store) DeleteSecret(ctx context.Context, name string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM central_secrets WHERE name = $1 AND `+tenantCond("tenant_id", 2), name, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeviceSecrets returns the Central secrets the device's desired configuration references,
// sealed. Names the document references that Central does not hold are left out: they are
// the appliance's own (set locally). Only the device's own tenant's secrets are returned.
func (s *Store) DeviceSecrets(ctx context.Context, deviceID string) ([]SealedSecret, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `WITH dev AS (SELECT id, tenant_id FROM devices WHERE id = $1 AND `+tenantCond("tenant_id", 2)+`),
		d AS (SELECT c.document, dev.tenant_id FROM device_configs c JOIN dev ON dev.id = c.device_id WHERE c.not_before <= now()
			ORDER BY c.version DESC LIMIT 1)
		SELECT s.name, s.sealed, s.epoch FROM d, LATERAL (`+sprintf(refsOf, "d.document")+`) r
		JOIN central_secrets s ON s.name = r.name WHERE s.tenant_id = d.tenant_id ORDER BY s.name`, deviceID, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SealedSecret{}
	for rows.Next() {
		var x SealedSecret
		if err := rows.Scan(&x.Name, &x.Sealed, &x.Epoch); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
