// Package chschema holds the pure parts of Gencore's ClickHouse schema handling: splitting a
// migration into statements and rewriting them for a sharded, replicated cluster (ADR-0107).
// Central applies migrations with it (central/internal/chmigrate); tests use it directly.
package chschema

import (
	"fmt"
	"regexp"
	"strings"
)

// Cluster mode (CEN-06, ADR-0107). The migrations are written for one server; on a cluster each
// statement is rewritten:
//
//   - tables live in gencore_local as Replicated*MergeTree, created ON CLUSTER;
//   - gencore.<table> is a Distributed table over them, sharded by cityHash64(device_id), so a
//     device's rows, aggregates and sessions all live on one shard and every query and insert
//     keeps using gencore.<table> unchanged;
//   - materialized views read and write the local tables on each shard.
//
// A statement of a kind not handled here fails the migration, so a new migration cannot
// silently diverge between single-server and cluster installs.

// LocalDB holds the replicated shard-local tables in cluster mode.
const LocalDB = "gencore_local"

var (
	reCreateDB    = regexp.MustCompile(`^CREATE DATABASE IF NOT EXISTS gencore$`)
	reCreateTable = regexp.MustCompile(`(?s)^CREATE TABLE IF NOT EXISTS gencore\.(\w+)(\s*\(.*)$`)
	reEngine      = regexp.MustCompile(`ENGINE\s*=\s*(\w*)MergeTree(\s*\(([^)]*)\))?`)
	reCreateMV    = regexp.MustCompile(`(?s)^CREATE MATERIALIZED VIEW IF NOT EXISTS gencore\.(\w+)(\s.*)$`)
	reAlter       = regexp.MustCompile(`(?s)^ALTER TABLE gencore\.(\w+)\s+(.*)$`)
	reDrop        = regexp.MustCompile(`^DROP (VIEW|TABLE) IF EXISTS gencore\.(\w+)$`)
	reInsert      = regexp.MustCompile(`(?s)^INSERT INTO gencore\.\w+`)
	reDeviceCol   = regexp.MustCompile(`(?m)^\s*device_id\s`)
	// ReIdent is a plain identifier, the accepted syntax of a cluster name.
	ReIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	// Column changes apply to the Distributed table too; indexes, TTLs and settings only to
	// the storage tables.
	reColumnAlter = regexp.MustCompile(`^(ADD|DROP|MODIFY|RENAME|COMMENT) COLUMN\b`)
)

// ClusterStatements rewrites one single-server statement for cluster c.
func ClusterStatements(stmt, c string) ([]string, error) {
	stmt = strings.TrimSpace(stmt)
	on := " ON CLUSTER " + c
	switch {
	case reCreateDB.MatchString(stmt):
		return []string{"CREATE DATABASE IF NOT EXISTS gencore" + on, "CREATE DATABASE IF NOT EXISTS " + LocalDB + on}, nil
	case reCreateTable.MatchString(stmt):
		m := reCreateTable.FindStringSubmatch(stmt)
		table, body := m[1], m[2]
		e := reEngine.FindStringSubmatchIndex(body)
		if e == nil {
			return nil, fmt.Errorf("cluster mode: table %s: only MergeTree-family engines can be replicated", table)
		}
		variant := body[e[2]:e[3]]
		args := ""
		if e[6] >= 0 {
			args = strings.TrimSpace(body[e[6]:e[7]])
		}
		engine := fmt.Sprintf("ENGINE = Replicated%sMergeTree('/clickhouse/tables/{uuid}/{shard}', '{replica}'", variant)
		if args != "" {
			engine += ", " + args
		}
		engine += ")"
		local := "CREATE TABLE IF NOT EXISTS " + LocalDB + "." + table + on + body[:e[0]] + engine + body[e[1]:]
		key := "rand()"
		if reDeviceCol.MatchString(body[:e[0]]) {
			key = "cityHash64(device_id)"
		}
		dist := fmt.Sprintf("CREATE TABLE IF NOT EXISTS gencore.%s%s AS %s.%s ENGINE = Distributed(%s, %s, %s, %s)", table, on, LocalDB, table, c, LocalDB, table, key)
		return []string{local, dist}, nil
	case reCreateMV.MatchString(stmt):
		m := reCreateMV.FindStringSubmatch(stmt)
		rest := strings.ReplaceAll(m[2], "gencore.", LocalDB+".")
		return []string{"CREATE MATERIALIZED VIEW IF NOT EXISTS " + LocalDB + "." + m[1] + on + rest}, nil
	case reAlter.MatchString(stmt):
		m := reAlter.FindStringSubmatch(stmt)
		out := []string{"ALTER TABLE " + LocalDB + "." + m[1] + on + " " + m[2]}
		if reColumnAlter.MatchString(m[2]) {
			out = append(out, "ALTER TABLE gencore."+m[1]+on+" "+m[2])
		}
		return out, nil
	case reDrop.MatchString(stmt):
		m := reDrop.FindStringSubmatch(stmt)
		out := []string{"DROP " + m[1] + " IF EXISTS " + LocalDB + "." + m[2] + on + " SYNC"}
		if m[1] == "TABLE" {
			out = append(out, "DROP TABLE IF EXISTS gencore."+m[2]+on+" SYNC")
		}
		return out, nil
	case reInsert.MatchString(stmt):
		// Backfills go through the Distributed tables: rows land on their device's shard.
		return []string{stmt}, nil
	}
	first, _, _ := strings.Cut(stmt, "\n")
	return nil, fmt.Errorf("cluster mode: statement not supported (add a rewrite to pkg/chschema): %.80s", first)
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
