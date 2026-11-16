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
)

// Config locates ClickHouse.
type Config struct {
	URL, Username, Password string
	Client                  *http.Client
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

// Statements splits a migration into statements: comment lines are dropped and a statement ends
// at a line ending with ';'.
func Statements(sql string) []string {
	var out []string
	var cur strings.Builder
	for _, line := range strings.Split(sql, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "--") {
			continue
		}
		cur.WriteString(line + "\n")
		if strings.HasSuffix(trim, ";") {
			if stmt := strings.TrimSuffix(strings.TrimSpace(cur.String()), ";"); strings.TrimSpace(stmt) != "" {
				out = append(out, stmt)
			}
			cur.Reset()
		}
	}
	if stmt := strings.TrimSpace(cur.String()); stmt != "" {
		out = append(out, stmt)
	}
	return out
}

// Migrate applies pending migrations from fsys/dir and returns the versions it applied.
func Migrate(ctx context.Context, cfg Config, fsys fs.FS, dir string, log *slog.Logger) ([]int, error) {
	migs, err := db.Load(fsys, dir)
	if err != nil {
		return nil, err
	}
	if _, err := cfg.exec(ctx, "CREATE DATABASE IF NOT EXISTS gencore"); err != nil {
		return nil, err
	}
	if _, err := cfg.exec(ctx, `CREATE TABLE IF NOT EXISTS gencore.schema_migrations
		(version UInt32, name String, checksum String, applied_at DateTime DEFAULT now())
		ENGINE = ReplacingMergeTree ORDER BY version`); err != nil {
		return nil, err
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
		for i, stmt := range Statements(m.SQL) {
			if _, err := cfg.exec(ctx, stmt); err != nil {
				return done, fmt.Errorf("clickhouse migration %s statement %d: %w", m.Name, i+1, err)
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
