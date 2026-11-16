-- TEL-06: server-side ingestion time for exactly-once incremental correlation (ADR-0013).
-- The correlation engine processes flows by ingested_at windows, so rows replayed late from the
-- agent's disk buffer are still counted exactly once. The minmax skip index keeps window scans
-- cheap because ingested_at closely follows ts (the ORDER BY key).
ALTER TABLE gencore.flows ADD COLUMN IF NOT EXISTS ingested_at DateTime64(3, 'UTC') DEFAULT now64(3) CODEC(DoubleDelta, ZSTD(1));
ALTER TABLE gencore.flows ADD INDEX IF NOT EXISTS idx_flows_ingested_at ingested_at TYPE minmax GRANULARITY 4;
