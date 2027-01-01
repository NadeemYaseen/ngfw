// Package chmigrate applies Central's embedded ClickHouse migrations over the HTTP interface.
// Applied versions and checksums are recorded in gencore.schema_migrations; every statement is
// idempotent, so replicas starting together are safe without a lock.
package chmigrate

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/db"
	"github.com/gencore/ngfw/pkg/chschema"
)

// Config locates ClickHouse.
type Config struct {
	URL, Username, Password string
	// Cluster, when set, applies the schema to a sharded, replicated cluster of that name
	// (remote_servers) instead of one server (ADR-0107).
	Cluster string
	Client  *http.Client
}

func (c Config) exec(ctx context.Context, sql string) (string, error) {
	u, err := url.Parse(strings.TrimRight(c.URL, "/") + "/")
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(sql))
	if err != nil {
		return "", err
	}
	if c.Username != "" {
		req.Header.Set("X-ClickHouse-User", c.Username)
		req.Header.Set("X-ClickHouse-Key", c.Password)
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("clickhouse %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return string(body), nil
}

// Exec runs one schema statement, rewritten for the cluster when there is one.
func Exec(ctx context.Context, cfg Config, stmt string) error {
	all := []string{stmt}
	if cfg.Cluster != "" {
		var err error
		if all, err = chschema.ClusterStatements(stmt, cfg.Cluster); err != nil {
			return err
		}
	}
	for _, q := range all {
		if _, err := cfg.exec(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// Migrate applies pending migrations from fsys/dir and returns the versions it applied.
func Migrate(ctx context.Context, cfg Config, fsys fs.FS, dir string, log *slog.Logger) ([]int, error) {
	migs, err := db.Load(fsys, dir)
	if err != nil {
		return nil, err
	}
	statements := func(stmt string) ([]string, error) { return []string{stmt}, nil }
	ledger := `CREATE TABLE IF NOT EXISTS gencore.schema_migrations
		(version UInt32, name String, checksum String, applied_at DateTime DEFAULT now())
		ENGINE = ReplacingMergeTree ORDER BY version`
	if cfg.Cluster != "" {
		if err := CheckCluster(ctx, cfg, cfg.Cluster); err != nil {
			return nil, err
		}
		statements = func(stmt string) ([]string, error) { return chschema.ClusterStatements(stmt, cfg.Cluster) }
		// The ledger is one replica set spanning every node (no shard), so any node answers.
		ledger = `CREATE TABLE IF NOT EXISTS gencore.schema_migrations ON CLUSTER ` + cfg.Cluster + `
		(version UInt32, name String, checksum String, applied_at DateTime DEFAULT now())
		ENGINE = ReplicatedReplacingMergeTree('/clickhouse/tables/{uuid}/all', '{replica}') ORDER BY version`
	}
	create, err := statements("CREATE DATABASE IF NOT EXISTS gencore")
	if err != nil {
		return nil, err
	}
	for _, stmt := range append(create, ledger) {
		if _, err := cfg.exec(ctx, stmt); err != nil {
			return nil, err
		}
	}
	out, err := cfg.exec(ctx, "SELECT version, checksum FROM gencore.schema_migrations FINAL FORMAT TSV")
	if err != nil {
		return nil, err
	}
	applied := map[int]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if f := strings.Split(line, "\t"); len(f) == 2 {
			v, _ := strconv.Atoi(f[0])
			applied[v] = f[1]
		}
	}
	var done []int
	for _, m := range migs {
		if sum, ok := applied[m.Version]; ok {
			if sum != m.Checksum {
				return done, fmt.Errorf("%w: clickhouse %s", db.ErrChecksum, m.Name)
			}
			continue
		}
		for i, stmt := range chschema.Statements(m.SQL) {
			rewritten, err := statements(stmt)
			if err != nil {
				return done, fmt.Errorf("clickhouse migration %s statement %d: %w", m.Name, i+1, err)
			}
			for _, s := range rewritten {
				if _, err := cfg.exec(ctx, s); err != nil {
					return done, fmt.Errorf("clickhouse migration %s statement %d: %w", m.Name, i+1, err)
				}
			}
		}
		var ins bytes.Buffer
		fmt.Fprintf(&ins, "INSERT INTO gencore.schema_migrations (version, name, checksum) VALUES (%d, '%s', '%s')", m.Version, m.Name, m.Checksum)
		if _, err := cfg.exec(ctx, ins.String()); err != nil {
			return done, err
		}
		if log != nil {
			log.Info("clickhouse migration applied", "version", m.Version, "name", m.Name)
		}
		done = append(done, m.Version)
	}
	return done, nil
}
