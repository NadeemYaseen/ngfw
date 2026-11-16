package db_test

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/gencore/ngfw/central/internal/db"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/migrations"
)

func TestLoadEmbedded(t *testing.T) {
	migs, err := db.Load(migrations.Postgres, "postgres")
	if err != nil || len(migs) == 0 || migs[0].Version != 1 {
		t.Fatalf("load: %v %+v", err, migs)
	}
	if _, err := db.Load(fstest.MapFS{"m/1_bad.sql": {}}, "m"); err == nil {
		t.Fatal("bad name accepted")
	}
	if _, err := db.Load(fstest.MapFS{"m/001_a.sql": {}, "m/001_b.sql": {}}, "m"); err == nil {
		t.Fatal("duplicate version accepted")
	}
}

// TestMigrateIntegration runs against a real PostgreSQL when GENCORE_PG_URL is set.
func TestMigrateIntegration(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	migs, err := db.Load(migrations.Postgres, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	done, err := db.Migrate(ctx, pool, migs, nil)
	if err != nil || len(done) != len(migs) {
		t.Fatalf("first migrate: %v %v", done, err)
	}
	if done, err := db.Migrate(ctx, pool, migs, nil); err != nil || len(done) != 0 {
		t.Fatalf("second migrate not a no-op: %v %v", done, err)
	}
	changed := append([]db.Migration(nil), migs...)
	changed[0].Checksum = "x"
	if _, err := db.Migrate(ctx, pool, changed, nil); !errors.Is(err, db.ErrChecksum) {
		t.Fatalf("modified migration: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_log (actor, method, action, result, prev_hash, hash) VALUES ('a','m','x','success','', 'h')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM audit_log`); err == nil {
		t.Fatal("audit_log delete allowed")
	}
}
