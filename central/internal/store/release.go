package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// releaseLock serialises imports and snapshot/timestamp signing across replicas.
const releaseLock int64 = 0x67637265_6c656173 // "gcreleas"

// TUFDoc is one stored metadata version.
type TUFDoc struct {
	Role      string    `json:"role"`
	Version   int64     `json:"version"`
	Data      []byte    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

// SetReleaseKey stores the sealed online key; it fails with ErrConflict if one exists.
func (s *Store) SetReleaseKey(ctx context.Context, keyID, sealed string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO release_online_key (id, key_id, seed_sealed) VALUES (1, $1, $2)`, keyID, sealed)
	return mapErr(err)
}

// ReleaseKey returns the online key id and sealed seed.
func (s *Store) ReleaseKey(ctx context.Context) (keyID, sealed string, err error) {
	err = s.pool.QueryRow(ctx, `SELECT key_id, seed_sealed FROM release_online_key WHERE id = 1`).Scan(&keyID, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return keyID, sealed, err
}

// TUFDocument returns one version of a role.
func (s *Store) TUFDocument(ctx context.Context, role string, version int64) (TUFDoc, error) {
	d := TUFDoc{Role: role, Version: version}
	err := s.pool.QueryRow(ctx, `SELECT data, expires_at, created_at, created_by FROM tuf_metadata WHERE role = $1 AND version = $2`, role, version).
		Scan(&d.Data, &d.ExpiresAt, &d.CreatedAt, &d.CreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// LatestTUF returns the newest version of every role.
func (s *Store) LatestTUF(ctx context.Context) (map[string]TUFDoc, error) {
	return latestTUF(ctx, s.pool)
}

func latestTUF(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}) (map[string]TUFDoc, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT ON (role) role, version, data, expires_at, created_at, created_by
		FROM tuf_metadata ORDER BY role, version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]TUFDoc{}
	for rows.Next() {
		var d TUFDoc
		if err := rows.Scan(&d.Role, &d.Version, &d.Data, &d.ExpiresAt, &d.CreatedAt, &d.CreatedBy); err != nil {
			return nil, err
		}
		out[d.Role] = d
	}
	return out, rows.Err()
}

// ReleaseTx is a transaction holding the release lock.
type ReleaseTx struct{ tx pgx.Tx }

// Latest returns the newest version of every role inside the transaction.
func (t ReleaseTx) Latest(ctx context.Context) (map[string]TUFDoc, error) {
	return latestTUF(ctx, t.tx)
}

// Insert stores one new metadata version.
func (t ReleaseTx) Insert(ctx context.Context, d TUFDoc) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO tuf_metadata (role, version, data, expires_at, created_by) VALUES ($1, $2, $3, $4, $5)`,
		d.Role, d.Version, d.Data, d.ExpiresAt, d.CreatedBy)
	return mapErr(err)
}

// WithRelease runs fn in a transaction holding the cluster-wide release lock and commits when fn
// returns nil.
func (s *Store) WithRelease(ctx context.Context, fn func(ReleaseTx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, releaseLock); err != nil {
		return err
	}
	if err := fn(ReleaseTx{tx}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
