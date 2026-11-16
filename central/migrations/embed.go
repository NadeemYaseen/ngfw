// Package migrations embeds Gencore Central's database migrations.
package migrations

import "embed"

// Postgres holds postgres/NNN_name.sql, applied in order by central/internal/db.
//
//go:embed postgres/*.sql
var Postgres embed.FS
