// Package pgtest gives each test its own throwaway PostgreSQL database on the server named by
// GENCORE_PG_URL, so packages can run in parallel. Tests skip when the variable is unset.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/gencore/ngfw/central/internal/db"
	"github.com/gencore/ngfw/central/migrations"
)

// URL returns the URL of a fresh, empty database dropped when the test ends.
func URL(t *testing.T) string {
	t.Helper()
	base := os.Getenv("GENCORE_PG_URL")
	if base == "" {
		t.Skip("GENCORE_PG_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "gc_test_" + hex.EncodeToString(b)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	_ = admin.Close(ctx)
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), base)
		if err != nil {
			return
		}
		defer c.Close(context.Background())
		_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// Migrated returns a pool on a fresh database with all migrations applied.
func Migrated(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := db.Open(ctx, URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migs, err := db.Load(migrations.Postgres, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx, pool, migs, nil); err != nil {
		t.Fatal(err)
	}
	return pool
}
