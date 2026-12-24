package chmigrate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/gencore/ngfw/pkg/chschema"
)

// Required session settings on a cluster (the Central user's profile): correlation joins
// Distributed tables (each shard joins its own rows), inserts are acknowledged once stored on
// a shard (the ingest gateway's retries rely on it), and one Central instance reads the replica
// it writes to.
var clusterSettings = map[string]string{
	"distributed_product_mode":      "local",
	"distributed_foreground_insert": "1",
	"load_balancing":                "in_order",
}

// CheckCluster verifies that cluster c exists and the session settings Central relies on are
// in effect for its user.
func CheckCluster(ctx context.Context, cfg Config, c string) error {
	if !chschema.ReIdent.MatchString(c) {
		return fmt.Errorf("cluster name %q is not a plain identifier", c)
	}
	out, err := cfg.exec(ctx, fmt.Sprintf("SELECT count() FROM system.clusters WHERE cluster = '%s'", c))
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) == "0" {
		return fmt.Errorf("clickhouse has no cluster %q (remote_servers)", c)
	}
	var bad []string
	for name, want := range clusterSettings {
		got, err := cfg.exec(ctx, fmt.Sprintf("SELECT getSetting('%s')", name))
		if err != nil {
			return err
		}
		if g := strings.TrimSpace(got); g != want && (want != "1" || g != "true") {
			bad = append(bad, fmt.Sprintf("%s = %s (is %s)", name, want, strings.TrimSpace(got)))
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return fmt.Errorf("the ClickHouse user's profile must set %s; see central/deploy/clickhouse-cluster", strings.Join(bad, ", "))
	}
	return nil
}
