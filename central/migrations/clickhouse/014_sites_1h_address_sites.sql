-- Fix: sites_1h named a flow's site with cutToFirstSignificantSubdomain alone, which makes "0.10"
-- of the address 10.2.0.10 (an HTTP Host header or SNI that is an address) and '' of an IPv6
-- address or a single label such as "printer" (lab 2026-12-25, TEL-07). An address or a name
-- without a registrable domain is now its own site, as in the agent's web view
-- (agent/internal/analytics/web.go siteExpr).
DROP VIEW IF EXISTS gencore.sites_1h_mv;

CREATE MATERIALIZED VIEW IF NOT EXISTS gencore.sites_1h_mv TO gencore.sites_1h AS
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr,
       if(isIPv4String(sni) OR isIPv6String(trim(BOTH '[]' FROM sni)) OR cutToFirstSignificantSubdomain(sni) = '', sni, cutToFirstSignificantSubdomain(sni)) AS site,
       arraySort(web_categories) AS categories,
       sum(bytes) AS bytes, count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
WHERE sni != ''
GROUP BY ts, device_id, zone, user, client_addr, site, categories;

-- Rows the old view wrote wrongly have a site that is '' or two numeric labels ("0.10"). No
-- real name gives either (top-level domains are not numeric, RFC 3696 section 2), so those rows
-- are exactly the misnamed ones. The hours whose flows are still kept are rebuilt from them:
-- first the flows the old view misnamed, ingested before the new view existed (later ones the
-- new view counts), and only in an hour that still has a misnamed row. Then those rows are
-- deleted (flows of the second the view was replaced in are left out: its creation time has a
-- resolution of one second; leaving them out cannot count a flow twice). Running the file again finds no misnamed row in those hours and adds nothing. Older
-- hours keep their misnamed rows; they age out with the table's TTL.
INSERT INTO gencore.sites_1h
SELECT toStartOfHour(toDateTime(ts)) AS ts, device_id, if(direction = 'fwd', in_zone, out_zone) AS zone, client_user AS user,
       if(direction = 'fwd', src_addr, dst_addr) AS client_addr,
       sni AS site,
       arraySort(web_categories) AS categories,
       sum(bytes) AS bytes, count() AS flows, countIf(verdict IN ('deny', 'reject')) AS denied
FROM gencore.flows
WHERE sni != ''
  AND (isIPv4String(sni) OR isIPv6String(trim(BOTH '[]' FROM sni)) OR cutToFirstSignificantSubdomain(sni) = '')
  AND ingested_at < (SELECT min(metadata_modification_time) FROM system.tables WHERE database IN ('gencore', 'gencore_local') AND name = 'sites_1h_mv')
  AND (device_id, toStartOfHour(toDateTime(ts))) GLOBAL IN
      (SELECT DISTINCT device_id, ts FROM gencore.sites_1h WHERE site = '' OR match(site, '^[0-9]+\\.[0-9]+$'))
GROUP BY ts, device_id, zone, user, client_addr, site, categories;

ALTER TABLE gencore.sites_1h DELETE
WHERE (site = '' OR match(site, '^[0-9]+\\.[0-9]+$'))
  AND ts >= (SELECT if(count() = 0, toDateTime('2106-01-01 00:00:00', 'UTC'), toStartOfHour(toDateTime(min(ts)))) FROM gencore.flows)
SETTINGS mutations_sync = 2, allow_nondeterministic_mutations = 1;
