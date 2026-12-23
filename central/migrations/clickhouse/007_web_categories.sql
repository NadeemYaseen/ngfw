-- URL categories of the site a flow went to (TEL-14, ADR-0089): the UT1 categories of its SNI or
-- HTTP host, set by the agent when it records the flow. Empty for flows without a site name or
-- when no rule names web categories. Rows written before keep it empty and age out with the TTL.
ALTER TABLE gencore.flows ADD COLUMN IF NOT EXISTS web_categories Array(LowCardinality(String)) AFTER sni;
