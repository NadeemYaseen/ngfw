package chmigrate

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/db"
	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/chschema"
	"github.com/gencore/ngfw/pkg/chtest"
)

func TestStatements(t *testing.T) {
	got := chschema.Statements("-- c\nCREATE TABLE a (x UInt8);\n\nSELECT\n 1;\n-- trailing\n")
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
	chtest.Lock(t, u)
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

// Every shipped migration statement must have a cluster rewrite (ADR-0107).
func TestClusterRewritesEveryMigration(t *testing.T) {
	migs, err := db.Load(migrations.ClickHouse, "clickhouse")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migs {
		for i, stmt := range chschema.Statements(m.SQL) {
			out, err := chschema.ClusterStatements(stmt, "gc")
			if err != nil {
				t.Errorf("%s statement %d: %v", m.Name, i+1, err)
			}
			for _, s := range out {
				if strings.Contains(s, "gencore.") && !strings.Contains(s, "ON CLUSTER gc") && !strings.HasPrefix(s, "INSERT") {
					t.Errorf("%s statement %d: not ON CLUSTER: %.100s", m.Name, i+1, s)
				}
			}
		}
	}
}

func TestClusterStatements(t *testing.T) {
	got, err := chschema.ClusterStatements("CREATE TABLE IF NOT EXISTS gencore.client_identity\n(\n    device_id     LowCardinality(String),\n    updated_at DateTime64(3)\n)\nENGINE = ReplacingMergeTree(updated_at)\nORDER BY (device_id)", "gc")
	if err != nil || len(got) != 2 {
		t.Fatalf("%q %v", got, err)
	}
	if !strings.HasPrefix(got[0], "CREATE TABLE IF NOT EXISTS gencore_local.client_identity ON CLUSTER gc") ||
		!strings.Contains(got[0], "ENGINE = ReplicatedReplacingMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}', updated_at)\nORDER BY (device_id)") {
		t.Errorf("local: %s", got[0])
	}
	if got[1] != "CREATE TABLE IF NOT EXISTS gencore.client_identity ON CLUSTER gc AS gencore_local.client_identity ENGINE = Distributed(gc, gencore_local, client_identity, cityHash64(device_id))" {
		t.Errorf("distributed: %s", got[1])
	}
	got, _ = chschema.ClusterStatements("CREATE TABLE IF NOT EXISTS gencore.perf_runs\n(\n    test String\n)\nENGINE = MergeTree ORDER BY test", "gc")
	if !strings.Contains(got[0], "ReplicatedMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}') ORDER BY test") || !strings.HasSuffix(got[1], "rand())") {
		t.Errorf("no device_id: %q", got)
	}
	got, _ = chschema.ClusterStatements("CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.a_mv TO gencore.a AS SELECT x FROM gencore.flows", "gc")
	if got[0] != "CREATE MATERIALIZED VIEW IF NOT EXISTS gencore_local.a_mv ON CLUSTER gc TO gencore_local.a AS SELECT x FROM gencore_local.flows" {
		t.Errorf("mv: %s", got[0])
	}
	if got, _ = chschema.ClusterStatements("ALTER TABLE gencore.flows ADD COLUMN IF NOT EXISTS x UInt8", "gc"); len(got) != 2 {
		t.Errorf("column alter must reach the Distributed table: %q", got)
	}
	if got, _ = chschema.ClusterStatements("ALTER TABLE gencore.flows ADD INDEX IF NOT EXISTS i x TYPE minmax", "gc"); len(got) != 1 {
		t.Errorf("index alter is storage-only: %q", got)
	}
	if _, err := chschema.ClusterStatements("CREATE TABLE IF NOT EXISTS gencore.x (a UInt8) ENGINE = Memory", "gc"); err == nil {
		t.Error("a non-MergeTree table must be refused")
	}
	if _, err := chschema.ClusterStatements("RENAME TABLE gencore.a TO gencore.b", "gc"); err == nil {
		t.Error("an unknown statement kind must be refused")
	}
}

// TestMigrateClusterIntegration runs against GENCORE_CH_CLUSTER_URL, a node of cluster
// GENCORE_CH_CLUSTER (tools/ch-cluster/ch-cluster.sh up), and checks sharding and replication.
func TestMigrateClusterIntegration(t *testing.T) {
	u, c := os.Getenv("GENCORE_CH_CLUSTER_URL"), os.Getenv("GENCORE_CH_CLUSTER")
	if u == "" || c == "" {
		t.Skip("GENCORE_CH_CLUSTER_URL / GENCORE_CH_CLUSTER not set")
	}
	chtest.Lock(t, u)
	ctx := context.Background()
	cfg := Config{URL: u, Cluster: c}
	for _, d := range []string{"gencore", chschema.LocalDB} {
		if _, err := cfg.exec(ctx, "DROP DATABASE IF EXISTS "+d+" ON CLUSTER "+c+" SYNC"); err != nil {
			t.Fatal(err)
		}
	}
	done, err := Migrate(ctx, cfg, migrations.ClickHouse, "clickhouse", nil)
	if err != nil || len(done) < 9 {
		t.Fatalf("first run: %v %v", done, err)
	}
	if done, err := Migrate(ctx, cfg, migrations.ClickHouse, "clickhouse", nil); err != nil || len(done) != 0 {
		t.Fatalf("second run not a no-op: %v %v", done, err)
	}
	q := func(sql string) string {
		t.Helper()
		out, err := cfg.exec(ctx, sql)
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return strings.TrimSpace(out)
	}
	// Every node has every table.
	nodes := q("SELECT count() FROM system.clusters WHERE cluster = '" + c + "'")
	if got := q("SELECT count() FROM clusterAllReplicas('" + c + "', system.tables) WHERE database = 'gencore_local' AND name IN ('flows','sessions','app_stats_1m','client_stats_1m_mv')"); got != fmt.Sprint(4*atoi(nodes)) {
		t.Fatalf("local tables on %s nodes: %s", nodes, got)
	}
	// 40 devices spread over the shards; each device's rows on exactly one shard, on both of
	// its replicas; the materialized view aggregated on the shard.
	q("INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, direction, src_addr, dst_addr, nat_src_addr, nat_dst_addr, verdict, app, bytes, packets) " +
		"SELECT now64(3), now64(3), now64(3), 'dev-' || toString(number % 40), 'fwd', toIPv6('::ffff:10.0.0.1'), toIPv6('::ffff:1.1.1.1'), toIPv6('::'), toIPv6('::'), 'allow', 'TLS', 100, 1 FROM numbers(400)")
	if got := q("SELECT count() FROM gencore.flows"); got != "400" {
		t.Fatalf("distributed count: %s", got)
	}
	if got := q("SELECT uniqExact(shard_num) FROM (SELECT _shard_num AS shard_num, device_id FROM gencore.flows)"); got == "1" && atoi(q("SELECT max(shard_num) FROM system.clusters WHERE cluster = '"+c+"'")) > 1 {
		t.Fatalf("all rows on one shard")
	}
	if got := q("SELECT count() FROM (SELECT device_id FROM gencore.flows GROUP BY device_id HAVING uniqExact(_shard_num) > 1)"); got != "0" {
		t.Fatalf("devices split over shards: %s", got)
	}
	q("SYSTEM SYNC REPLICA ON CLUSTER " + c + " gencore_local.flows")
	if got := q("SELECT sum(c) FROM (SELECT count() AS c FROM clusterAllReplicas('" + c + "', gencore_local.flows))"); got != "800" {
		t.Fatalf("rows over all replicas (2 copies of 400 expected): %s", got)
	}
	if got := q("SELECT sum(bytes) FROM gencore.app_stats_1m"); got != "40000" {
		t.Fatalf("materialized view through the Distributed table: %s", got)
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}
