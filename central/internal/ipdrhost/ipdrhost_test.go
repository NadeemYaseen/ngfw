package ipdrhost

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/chmigrate"
	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/chquery"
	"github.com/gencore/ngfw/pkg/chtest"
)

// TestRetainIntegration lengthens short retentions and never shortens one.
func TestRetainIntegration(t *testing.T) {
	url := os.Getenv("GENCORE_CH_URL")
	if url == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, url)
	ctx := context.Background()
	cfg := chmigrate.Config{URL: url, Username: os.Getenv("GENCORE_CH_USER"), Password: os.Getenv("GENCORE_CH_PASSWORD")}
	if _, err := chmigrate.Migrate(ctx, cfg, migrations.ClickHouse, "clickhouse", slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	q := &chquery.ClickHouse{URL: cfg.URL, Username: cfg.Username, Password: cfg.Password}
	ttl := func(table string) string {
		t.Helper()
		var rows []struct {
			E string `json:"engine_full"`
		}
		if err := q.Query(ctx, `SELECT engine_full FROM system.tables WHERE database = 'gencore' AND name = {t:String}`, map[string]string{"t": table}, &rows); err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v %v", table, rows, err)
		}
		return rows[0].E
	}
	if err := Retain(ctx, cfg, q, 731); err != nil {
		t.Fatal(err)
	}
	if err := Retain(ctx, cfg, q, 30); err != nil {
		t.Fatal(err)
	}
	for table := range tables {
		if e := ttl(table); !strings.Contains(e, "toIntervalDay(731)") {
			t.Errorf("%s: %s", table, e)
		}
	}
	if e := ttl("flows"); strings.Contains(e, "toIntervalDay(731)") {
		t.Errorf("flows changed: %s", e)
	}
}
