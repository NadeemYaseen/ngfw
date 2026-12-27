package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Template is a config template: a (partial or full) appliance document with ${variables}.
type Template struct {
	ID          string          `json:"id"`
	Name        string          `json:"name" jsonschema:"required"`
	Description string          `json:"description"`
	Document    json.RawMessage `json:"document" jsonschema:"required,description=Appliance configuration document (pkg/appconfig) with ${variable} placeholders"`
	Defaults    map[string]any  `json:"defaults" jsonschema:"description=Default variable values"`
	Revision    int             `json:"revision"`
	UpdatedBy   string          `json:"updated_by"`
	UpdatedAt   time.Time       `json:"updated_at"`
	CreatedAt   time.Time       `json:"created_at"`
}

// PolicyPackage is a reusable security policy (pkg/policy document).
type PolicyPackage struct {
	ID          string          `json:"id"`
	Name        string          `json:"name" jsonschema:"required"`
	Description string          `json:"description"`
	Document    json.RawMessage `json:"document" jsonschema:"required,description=Security policy document (pkg/policy)"`
	// Libraries are the shared object libraries the package uses, in order (ADR-0161).
	Libraries []string  `json:"libraries"`
	Revision  int       `json:"revision"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedAt time.Time `json:"created_at"`
}

// TemplateInput creates or replaces a template.
type TemplateInput struct {
	Name        string          `json:"name" jsonschema:"required"`
	Description string          `json:"description,omitempty"`
	Document    json.RawMessage `json:"document" jsonschema:"required"`
	Defaults    map[string]any  `json:"defaults,omitempty"`
}

// PackageInput creates or replaces a policy package.
type PackageInput struct {
	Name        string          `json:"name" jsonschema:"required"`
	Description string          `json:"description,omitempty"`
	Document    json.RawMessage `json:"document" jsonschema:"required"`
	Libraries   []string        `json:"libraries,omitempty" jsonschema:"maxItems=16,uniqueItems=true,description=Object library ids in order; the package's own objects override theirs"`
	// BaseRevision, when set, is the revision the edit started from: a newer stored revision
	// is a conflict rather than a lost update (ADR-0162).
	BaseRevision int `json:"base_revision,omitempty" jsonschema:"minimum=0"`
}

func jsonOrEmpty(m map[string]any) string {
	if m == nil {
		return "{}"
	}
	b, _ := json.Marshal(m)
	return string(b)
}

const templateCols = `id::text, name, description, document, defaults, revision, updated_by, updated_at, created_at`

func scanTemplate(r pgx.Row) (Template, error) {
	var t Template
	var doc, defs []byte
	if err := r.Scan(&t.ID, &t.Name, &t.Description, &doc, &defs, &t.Revision, &t.UpdatedBy, &t.UpdatedAt, &t.CreatedAt); err != nil {
		return t, mapErr(err)
	}
	t.Document = doc
	t.Defaults = map[string]any{}
	return t, json.Unmarshal(defs, &t.Defaults)
}

const packageCols = `id::text, name, description, document, revision, updated_by, updated_at, created_at,
	ARRAY(SELECT library_id::text FROM policy_package_libraries l WHERE l.package_id = policy_packages.id ORDER BY position)`

func scanPackage(r pgx.Row) (PolicyPackage, error) {
	var p PolicyPackage
	var doc []byte
	if err := r.Scan(&p.ID, &p.Name, &p.Description, &doc, &p.Revision, &p.UpdatedBy, &p.UpdatedAt, &p.CreatedAt, &p.Libraries); err != nil {
		return p, mapErr(err)
	}
	p.Document = doc
	return p, nil
}

// ListTemplates returns all templates.
func (s *Store) ListTemplates(ctx context.Context) ([]Template, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+templateCols+` FROM config_templates WHERE `+tenantCond("tenant_id", 1)+` ORDER BY name`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Template{}
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetTemplate returns one template.
func (s *Store) GetTemplate(ctx context.Context, id string) (Template, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Template{}, err
	}
	return scanTemplate(s.pool.QueryRow(ctx, `SELECT `+templateCols+` FROM config_templates WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta))
}

// CreateTemplate stores a template.
func (s *Store) CreateTemplate(ctx context.Context, in TemplateInput, by string) (Template, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return Template{}, err
	}
	return scanTemplate(s.pool.QueryRow(ctx, `INSERT INTO config_templates (name, description, document, defaults, updated_by, tenant_id)
		VALUES ($1, $2, $3::jsonb, $4::jsonb, $5, $6) RETURNING `+templateCols, in.Name, in.Description, string(in.Document), jsonOrEmpty(in.Defaults), by, tid))
}

// UpdateTemplate replaces a template and bumps its revision.
func (s *Store) UpdateTemplate(ctx context.Context, id string, in TemplateInput, by string) (Template, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Template{}, err
	}
	return scanTemplate(s.pool.QueryRow(ctx, `UPDATE config_templates SET name = $2, description = $3, document = $4::jsonb, defaults = $5::jsonb,
		revision = revision + 1, updated_by = $6, updated_at = now() WHERE id = $1 AND `+tenantCond("tenant_id", 7)+` RETURNING `+templateCols,
		id, in.Name, in.Description, string(in.Document), jsonOrEmpty(in.Defaults), by, ta))
}

func (s *Store) deleteAssignable(ctx context.Context, table, column, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	var used int
	if err := s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT (SELECT count(*) FROM devices WHERE %[1]s = $1) + (SELECT count(*) FROM device_groups WHERE %[1]s = $1)`, column), id).Scan(&used); err != nil {
		return mapErr(err)
	}
	if used > 0 {
		return fmt.Errorf("%w: still assigned to %d devices or groups", ErrConflict, used)
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM `+table+` WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteTemplate removes an unassigned template.
func (s *Store) DeleteTemplate(ctx context.Context, id string) error {
	return s.deleteAssignable(ctx, "config_templates", "template_id", id)
}

// ListPackages returns all policy packages.
func (s *Store) ListPackages(ctx context.Context) ([]PolicyPackage, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+packageCols+` FROM policy_packages WHERE `+tenantCond("tenant_id", 1)+` ORDER BY name`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PolicyPackage{}
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetPackage returns one policy package.
func (s *Store) GetPackage(ctx context.Context, id string) (PolicyPackage, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return PolicyPackage{}, err
	}
	return scanPackage(s.pool.QueryRow(ctx, `SELECT `+packageCols+` FROM policy_packages WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta))
}

// CreatePackage stores a policy package.
func (s *Store) CreatePackage(ctx context.Context, in PackageInput, by string) (PolicyPackage, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return PolicyPackage{}, err
	}
	var id string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO policy_packages (name, description, document, updated_by, tenant_id)
			VALUES ($1, $2, $3::jsonb, $4, $5) RETURNING id::text`, in.Name, in.Description, string(in.Document), by, tid).Scan(&id); err != nil {
			return err
		}
		return setPackageLibraries(ctx, tx, tid, id, in.Libraries)
	})
	if err != nil {
		return PolicyPackage{}, mapErr(err)
	}
	return s.GetPackage(ctx, id)
}

// setPackageLibraries replaces a package's library list.
func setPackageLibraries(ctx context.Context, tx pgx.Tx, tenantID, packageID string, libs []string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM policy_package_libraries WHERE package_id = $1`, packageID); err != nil {
		return err
	}
	for i, l := range libs {
		if _, err := tx.Exec(ctx, `INSERT INTO policy_package_libraries (tenant_id, package_id, library_id, position) VALUES ($1, $2, $3, $4)`,
			tenantID, packageID, l, i); err != nil {
			return err
		}
	}
	return nil
}

// UpdatePackage replaces a policy package and bumps its revision.
func (s *Store) UpdatePackage(ctx context.Context, id string, in PackageInput, by string) (PolicyPackage, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return PolicyPackage{}, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var tid string
		var stored int
		if err := tx.QueryRow(ctx, `SELECT revision FROM policy_packages WHERE id = $1 AND `+tenantCond("tenant_id", 2)+` FOR UPDATE`, id, ta).Scan(&stored); err != nil {
			return err
		}
		if in.BaseRevision != 0 && in.BaseRevision != stored {
			return fmt.Errorf("%w: the package is at revision %d, the edit started from %d", ErrConflict, stored, in.BaseRevision)
		}
		if err := tx.QueryRow(ctx, `UPDATE policy_packages SET name = $2, description = $3, document = $4::jsonb,
			revision = revision + 1, updated_by = $5, updated_at = now() WHERE id = $1 AND `+tenantCond("tenant_id", 6)+` RETURNING tenant_id::text`,
			id, in.Name, in.Description, string(in.Document), by, ta).Scan(&tid); err != nil {
			return err
		}
		return setPackageLibraries(ctx, tx, tid, id, in.Libraries)
	})
	if err != nil {
		return PolicyPackage{}, mapErr(err)
	}
	return s.GetPackage(ctx, id)
}

// DeletePackage removes an unassigned policy package.
func (s *Store) DeletePackage(ctx context.Context, id string) error {
	return s.deleteAssignable(ctx, "policy_packages", "package_id", id)
}

// ConfigAssignment is what a group or device uses to build its configuration.
type ConfigAssignment struct {
	TemplateID *string         `json:"template_id"`
	PackageID  *string         `json:"package_id"`
	Variables  map[string]any  `json:"variables"`
	Overrides  json.RawMessage `json:"overrides,omitempty" jsonschema:"description=Device only: RFC 7386 merge patch applied after template and package"`
}

// GroupConfig returns a group's assignment.
func (s *Store) GroupConfig(ctx context.Context, groupID string) (ConfigAssignment, error) {
	var a ConfigAssignment
	ta, err := tenantArg(ctx)
	if err != nil {
		return a, err
	}
	var vars []byte
	err = s.pool.QueryRow(ctx, `SELECT template_id::text, package_id::text, variables FROM device_groups WHERE id = $1 AND `+tenantCond("tenant_id", 2), groupID, ta).
		Scan(&a.TemplateID, &a.PackageID, &vars)
	if err != nil {
		return a, mapErr(err)
	}
	a.Variables = map[string]any{}
	return a, json.Unmarshal(vars, &a.Variables)
}

// SetGroupConfig replaces a group's assignment.
func (s *Store) SetGroupConfig(ctx context.Context, groupID string, a ConfigAssignment) (ConfigAssignment, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return a, err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE device_groups SET template_id = $2, package_id = $3, variables = $4::jsonb WHERE id = $1 AND `+tenantCond("tenant_id", 5),
		groupID, a.TemplateID, a.PackageID, jsonOrEmpty(a.Variables), ta)
	if err != nil {
		return a, mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return a, ErrNotFound
	}
	return s.GroupConfig(ctx, groupID)
}

// DeviceConfig returns a device's own assignment (not the inherited one).
func (s *Store) DeviceConfig(ctx context.Context, deviceID string) (ConfigAssignment, error) {
	var a ConfigAssignment
	ta, err := tenantArg(ctx)
	if err != nil {
		return a, err
	}
	var vars, ov []byte
	err = s.pool.QueryRow(ctx, `SELECT template_id::text, package_id::text, variables, overrides FROM devices WHERE id = $1 AND `+tenantCond("tenant_id", 2), deviceID, ta).
		Scan(&a.TemplateID, &a.PackageID, &vars, &ov)
	if err != nil {
		return a, mapErr(err)
	}
	a.Overrides = ov
	a.Variables = map[string]any{}
	return a, json.Unmarshal(vars, &a.Variables)
}

// SetDeviceConfig replaces a device's assignment.
func (s *Store) SetDeviceConfig(ctx context.Context, deviceID string, a ConfigAssignment) (ConfigAssignment, error) {
	ov := string(a.Overrides)
	if len(a.Overrides) == 0 || ov == "null" {
		ov = "{}"
	}
	ta, err := tenantArg(ctx)
	if err != nil {
		return a, err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE devices SET template_id = $2, package_id = $3, variables = $4::jsonb, overrides = $5::jsonb, updated_at = now()
		WHERE id = $1 AND `+tenantCond("tenant_id", 6), deviceID, a.TemplateID, a.PackageID, jsonOrEmpty(a.Variables), ov, ta)
	if err != nil {
		return a, mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return a, ErrNotFound
	}
	return s.DeviceConfig(ctx, deviceID)
}

// Layers are the resolved inputs for compiling one device.
type Layers struct {
	Device    Device
	GroupName string
	Template  *Template
	Package   *PolicyPackage
	// Libraries are the package's object libraries, in its order.
	Libraries  []ObjectLibrary
	GroupVars  map[string]any
	DeviceVars map[string]any
	Overrides  json.RawMessage
}

// CompileLayers resolves the effective template and package (device first, then group).
func (s *Store) CompileLayers(ctx context.Context, deviceID string) (Layers, error) {
	d, err := s.GetDevice(ctx, deviceID)
	if err != nil {
		return Layers{}, err
	}
	own, err := s.DeviceConfig(ctx, deviceID)
	if err != nil {
		return Layers{}, err
	}
	l := Layers{Device: d, DeviceVars: own.Variables, Overrides: own.Overrides, GroupVars: map[string]any{}}
	tplID, pkgID := own.TemplateID, own.PackageID
	if d.GroupID != nil {
		gc, err := s.GroupConfig(ctx, *d.GroupID)
		if err != nil {
			return Layers{}, err
		}
		if err := s.pool.QueryRow(ctx, `SELECT name FROM device_groups WHERE id = $1 AND tenant_id = $2`, *d.GroupID, d.TenantID).Scan(&l.GroupName); err != nil {
			return Layers{}, mapErr(err)
		}
		l.GroupVars = gc.Variables
		if tplID == nil {
			tplID = gc.TemplateID
		}
		if pkgID == nil {
			pkgID = gc.PackageID
		}
	}
	if tplID != nil {
		t, err := s.GetTemplate(ctx, *tplID)
		if err != nil {
			return Layers{}, err
		}
		l.Template = &t
	}
	if pkgID != nil {
		p, err := s.GetPackage(ctx, *pkgID)
		if err != nil {
			return Layers{}, err
		}
		l.Package = &p
		if l.Libraries, err = s.GetLibraries(ctx, p.Libraries); err != nil {
			return Layers{}, err
		}
	}
	return l, nil
}

// ConfigVersion is one deployed device configuration.
type ConfigVersion struct {
	DeviceID    string          `json:"device_id"`
	Version     int             `json:"version"`
	Document    json.RawMessage `json:"document,omitempty"`
	ContentHash string          `json:"content_hash"`
	Author      string          `json:"author"`
	Message     string          `json:"message"`
	TemplateID  *string         `json:"template_id"`
	TemplateRev int             `json:"template_rev"`
	PackageID   *string         `json:"package_id"`
	PackageRev  int             `json:"package_rev"`
	RedeployOf  *int            `json:"redeploy_of"`
	NotBefore   time.Time       `json:"not_before"`
	CreatedAt   time.Time       `json:"created_at"`
}

// NewConfigVersion is what a deploy stores.
type NewConfigVersion struct {
	Document                 json.RawMessage
	ContentHash, Author, Msg string
	TemplateID, PackageID    *string
	TemplateRev, PackageRev  int
	RedeployOf               *int
	NotBefore                time.Time
}

// CreateConfigVersion stores the next version and makes it the device's desired version.
func (s *Store) CreateConfigVersion(ctx context.Context, deviceID string, v NewConfigVersion) (ConfigVersion, error) {
	if v.NotBefore.IsZero() {
		v.NotBefore = time.Now()
	}
	ta, err := tenantArg(ctx)
	if err != nil {
		return ConfigVersion{}, err
	}
	var n int
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `UPDATE devices SET desired_version = desired_version + 1, apply_status = 'pending', apply_error = ''
			WHERE id = $1 AND `+tenantCond("tenant_id", 2)+` RETURNING desired_version`, deviceID, ta).Scan(&n); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_configs (device_id, version, document, content_hash, author, message, template_id, template_rev, package_id, package_rev, redeploy_of, not_before)
			VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			deviceID, n, string(v.Document), v.ContentHash, v.Author, v.Msg, v.TemplateID, v.TemplateRev, v.PackageID, v.PackageRev, v.RedeployOf, v.NotBefore)
		return err
	})
	if err != nil {
		return ConfigVersion{}, mapErr(err)
	}
	return s.GetConfigVersion(ctx, deviceID, n, false)
}

const configVersionCols = `device_id::text, version, content_hash, author, message, template_id::text, template_rev, package_id::text, package_rev, redeploy_of, not_before, created_at`

func scanConfigVersion(r pgx.Row, withDoc bool) (ConfigVersion, error) {
	var v ConfigVersion
	dest := []any{&v.DeviceID, &v.Version, &v.ContentHash, &v.Author, &v.Message, &v.TemplateID, &v.TemplateRev, &v.PackageID, &v.PackageRev, &v.RedeployOf, &v.NotBefore, &v.CreatedAt}
	var doc []byte
	if withDoc {
		dest = append(dest, &doc)
	}
	if err := r.Scan(dest...); err != nil {
		return v, mapErr(err)
	}
	if withDoc {
		v.Document = doc
	}
	return v, nil
}

// GetConfigVersion returns one version, with its document when withDoc.
func (s *Store) GetConfigVersion(ctx context.Context, deviceID string, n int, withDoc bool) (ConfigVersion, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return ConfigVersion{}, err
	}
	cols := configVersionCols
	if withDoc {
		cols += ", document"
	}
	return scanConfigVersion(s.pool.QueryRow(ctx, `SELECT `+cols+` FROM device_configs WHERE device_id = $1 AND version = $2 AND `+deviceInScope("device_id", 3),
		deviceID, n, ta), withDoc)
}

// ListConfigVersions returns a device's versions, newest first (without documents).
func (s *Store) ListConfigVersions(ctx context.Context, deviceID string) ([]ConfigVersion, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+configVersionCols+` FROM device_configs WHERE device_id = $1 AND `+deviceInScope("device_id", 2)+`
		ORDER BY version DESC LIMIT 200`, deviceID, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigVersion{}
	for rows.Next() {
		v, err := scanConfigVersion(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DesiredConfig returns the newest version whose not_before has passed (ErrNotFound if none).
func (s *Store) DesiredConfig(ctx context.Context, deviceID string, withDoc bool) (ConfigVersion, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return ConfigVersion{}, err
	}
	cols := configVersionCols
	if withDoc {
		cols += ", document"
	}
	return scanConfigVersion(s.pool.QueryRow(ctx, `SELECT `+cols+` FROM device_configs WHERE device_id = $1 AND not_before <= now() AND `+deviceInScope("device_id", 2)+`
		ORDER BY version DESC LIMIT 1`, deviceID, ta), withDoc)
}

// ApplyReport is the agent's outcome for a version.
type ApplyReport struct {
	Version     int    `json:"version" jsonschema:"required"`
	Applied     bool   `json:"applied"`
	Error       string `json:"error,omitempty" jsonschema:"maxLength=4096"`
	RunningHash string `json:"running_hash" jsonschema:"description=Content hash of the running configuration after the attempt"`
}

// ErrStaleReport is returned for reports about versions the device was never given.
var ErrStaleReport = errors.New("store: report for an unknown version")

// RecordApply stores an agent's apply report.
func (s *Store) RecordApply(ctx context.Context, deviceID string, r ApplyReport) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	var hash string
	if err := s.pool.QueryRow(ctx, `SELECT content_hash FROM device_configs WHERE device_id = $1 AND version = $2 AND `+deviceInScope("device_id", 3),
		deviceID, r.Version, ta).Scan(&hash); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrStaleReport
		}
		return err
	}
	errText := r.Error
	if len(errText) > 4096 {
		errText = errText[:4096]
	}
	if r.Applied {
		_, err = s.pool.Exec(ctx, `UPDATE devices SET applied_version = $2, applied_hash = $3, running_hash = $4, apply_error = '', apply_reported_at = now(),
			apply_status = CASE WHEN desired_version = $2 THEN 'applied' ELSE apply_status END WHERE id = $1`, deviceID, r.Version, hash, r.RunningHash)
	} else {
		_, err = s.pool.Exec(ctx, `UPDATE devices SET apply_error = $3, running_hash = $4, apply_reported_at = now(),
			apply_status = CASE WHEN desired_version = $2 THEN 'failed' ELSE apply_status END WHERE id = $1`, deviceID, r.Version, errText, r.RunningHash)
	}
	return err
}
