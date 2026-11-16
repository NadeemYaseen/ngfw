package chmigrate

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/migrations"
)

func TestStatements(t *testing.T) {
	got := Statements("-- c\nCREATE TABLE a (x UInt8);\n\nSELECT\n 1;\n-- trailing\n")
	if len(got) != 2 || !strings.HasPrefix(got[0], "CREATE TABLE a") || !strings.Contains(got[1], "SELECT") {
		t.Fatalf("%q", got)
	}
}

// TestMigrateIntegration runs against GENCORE_CH_URL (it drops the gencore database).
func TestMigrateIntegration(t *testing.T) {
	u := os.Getenv("GENCORE_CH_URL")
	if u == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	ctx := context.Background()
	cfg := Config{URL: u}
	if _, err := cfg.exec(ctx, "DROP DATABASE IF EXISTS gencore SYNC"); err != nil {
		t.Fatal(err)
	}
	done, err := Migrate(ctx, cfg, migrations.ClickHouse, "clickhouse", nil)
	if err != nil || len(done) < 3 {
		t.Fatalf("first run: %v %v", done, err)
	}
	if done, err := Migrate(ctx, cfg, migrations.ClickHouse, "clickhouse", nil); err != nil || len(done) != 0 {
		t.Fatalf("second run not a no-op: %v %v", done, err)
	}
	out, _ := cfg.exec(ctx, "SELECT count() FROM system.tables WHERE database = 'gencore' AND name IN ('flows','sessions','ids_alerts','client_stats_1m_mv')")
	if strings.TrimSpace(out) != "4" {
		t.Fatalf("tables: %q", out)
	}
}
