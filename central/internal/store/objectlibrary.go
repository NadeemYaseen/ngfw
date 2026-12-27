package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ObjectLibrary holds address, service and application objects and schedules that policy
// packages share (CEN-04, ADR-0161).
type ObjectLibrary struct {
	ID          string          `json:"id"`
	Name        string          `json:"name" jsonschema:"required"`
	Description string          `json:"description"`
	Document    json.RawMessage `json:"document" jsonschema:"required,description=address_objects\\, service_objects\\, app_objects and schedules (pkg/policy)"`
	Revision    int             `json:"revision"`
	UpdatedBy   string          `json:"updated_by"`
	UpdatedAt   time.Time       `json:"updated_at"`
	CreatedAt   time.Time       `json:"created_at"`
}

// LibraryInput creates or replaces an object library.
type LibraryInput struct {
	Name        string          `json:"name" jsonschema:"required"`
	Description string          `json:"description,omitempty"`
	Document    json.RawMessage `json:"document" jsonschema:"required"`
}

const libraryCols = `id::text, name, description, document, revision, updated_by, updated_at, created_at`

func scanLibrary(r pgx.Row) (ObjectLibrary, error) {
	var l ObjectLibrary
	var doc []byte
	if err := r.Scan(&l.ID, &l.Name, &l.Description, &doc, &l.Revision, &l.UpdatedBy, &l.UpdatedAt, &l.CreatedAt); err != nil {
		return l, mapErr(err)
	}
	l.Document = doc
	return l, nil
}

// ListLibraries returns the tenant's object libraries.
func (s *Store) ListLibraries(ctx context.Context) ([]ObjectLibrary, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+libraryCols+` FROM object_libraries WHERE `+tenantCond("tenant_id", 1)+` ORDER BY name`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ObjectLibrary{}
	for rows.Next() {
		l, err := scanLibrary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// GetLibrary returns one object library.
func (s *Store) GetLibrary(ctx context.Context, id string) (ObjectLibrary, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return ObjectLibrary{}, err
	}
	return scanLibrary(s.pool.QueryRow(ctx, `SELECT `+libraryCols+` FROM object_libraries WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta))
}

// GetLibraries returns the libraries in the order of ids; ErrNotFound when one is missing.
func (s *Store) GetLibraries(ctx context.Context, ids []string) ([]ObjectLibrary, error) {
	out := make([]ObjectLibrary, 0, len(ids))
	for _, id := range ids {
		l, err := s.GetLibrary(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("object library %s: %w", id, err)
		}
		out = append(out, l)
	}
	return out, nil
}

// CreateLibrary stores an object library.
func (s *Store) CreateLibrary(ctx context.Context, in LibraryInput, by string) (ObjectLibrary, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return ObjectLibrary{}, err
	}
	return scanLibrary(s.pool.QueryRow(ctx, `INSERT INTO object_libraries (name, description, document, updated_by, tenant_id)
		VALUES ($1, $2, $3::jsonb, $4, $5) RETURNING `+libraryCols, in.Name, in.Description, string(in.Document), by, tid))
}

// UpdateLibrary replaces an object library and bumps its revision. Packages that use it pick
// it up at their next deploy.
func (s *Store) UpdateLibrary(ctx context.Context, id string, in LibraryInput, by string) (ObjectLibrary, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return ObjectLibrary{}, err
	}
	return scanLibrary(s.pool.QueryRow(ctx, `UPDATE object_libraries SET name = $2, description = $3, document = $4::jsonb,
		revision = revision + 1, updated_by = $5, updated_at = now() WHERE id = $1 AND `+tenantCond("tenant_id", 6)+` RETURNING `+libraryCols,
		id, in.Name, in.Description, string(in.Document), by, ta))
}

// DeleteLibrary removes a library no package uses; ErrConflict otherwise.
func (s *Store) DeleteLibrary(ctx context.Context, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	var used int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM policy_package_libraries WHERE library_id = $1`, id).Scan(&used); err != nil {
		return mapErr(err)
	}
	if used > 0 {
		return fmt.Errorf("%w: used by %d policy packages", ErrConflict, used)
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM object_libraries WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// PackagesUsingLibrary returns the packages that use a library.
func (s *Store) PackagesUsingLibrary(ctx context.Context, id string) ([]PolicyPackage, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+packageCols+` FROM policy_packages WHERE id IN (SELECT package_id FROM policy_package_libraries WHERE library_id = $1)
		AND `+tenantCond("tenant_id", 2)+` ORDER BY name`, id, ta)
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
