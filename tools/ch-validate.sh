#!/usr/bin/env bash
# Apply ClickHouse migrations to a throwaway container and run smoke queries (TEL-04 acceptance).
set -euo pipefail
name=gencore-ch-validate
img=${CH_IMAGE:-clickhouse/clickhouse-server:26.8.75.5}
docker rm -f $name >/dev/null 2>&1 || true
docker run -d --name $name --ulimit nofile=262144:262144 -e CLICKHOUSE_SKIP_USER_SETUP=1 $img >/dev/null
trap 'docker rm -f $name >/dev/null' EXIT
for i in $(seq 1 30); do docker exec $name clickhouse-client -q 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
for f in $(ls central/migrations/clickhouse/*.sql | sort); do
  echo "applying $f"; docker exec -i $name clickhouse-client -n < "$f"
done
docker exec $name clickhouse-client -q "SELECT name, engine FROM system.tables WHERE database='gencore' ORDER BY name FORMAT PrettyCompact"
docker exec $name clickhouse-client -n -q "
INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, session_id, vrf, in_if, out_if, in_zone, out_zone, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, nat_src_addr, nat_dst_addr, nat_src_port, nat_dst_port, tcp_flags, packets, bytes, tos, rule_id, verdict, app, app_category, app_confidence, sni, ja4, dpi_risks, src_country, dst_country, src_asn, dst_asn, exporter)
VALUES (now64(3), now64(3), now64(3), 'dev-1', 42, 0, 'eth0', 'eth1', 'lan', 'wan', 'fwd', 4, 6, toIPv6('192.168.1.10'), toIPv6('1.1.1.1'), 51000, 443, toIPv6('203.0.113.5'), toIPv6('1.1.1.1'), 40000, 443, 24, 10, 5000, 0, 'r1', 'allow', 'TLS.Cloudflare', 'Network', 90, 'one.one.one.one', 't13d', ['NONE'], 'PK', 'US', 0, 13335, 'vpp');
SELECT count() FROM gencore.flows;
INSERT INTO gencore.nat_events (ts, device_id, event, ip_version, proto, vrf, src_addr, src_port, nat_src_addr, nat_src_port, dst_addr, dst_port, nat_dst_addr, nat_dst_port, pool_id, limit, exporter)
VALUES (now64(3), 'dev-1', 'create', 4, 6, 0, toIPv6('192.168.1.10'), 51000, toIPv6('203.0.113.5'), 40000, toIPv6('::'), 0, toIPv6('::'), 0, 0, 0, 'vpp');
SELECT src_addr, src_port FROM gencore.nat_events WHERE nat_src_addr = toIPv6('203.0.113.5') AND nat_src_port = 40000;
SELECT app, sum(bytes) FROM gencore.app_stats_1m GROUP BY app;
INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, client_user, exporter)
VALUES (now64(3), now64(3), now64(3), 'dev-1', 'rev', 4, 6, toIPv6('1.1.1.1'), toIPv6('192.168.1.10'), 443, 51000, 8, 9000, 'allow', 'TLS.Cloudflare', 'alice', 'vpp');
SELECT user, IPv6NumToString(client_addr), sum(bytes) FROM gencore.user_stats_1m GROUP BY user, client_addr;
"
# client_traffic_1h: both directions attributed to the client, upload and download apart; the
# history backfill in 006 adds nothing when the file is applied again (every upgrade does).
docker exec $name clickhouse-client -n -q "
SELECT IPv6NumToString(client_addr), sum(bytes_up), sum(bytes_down) FROM gencore.client_traffic_1h GROUP BY client_addr;"
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/006_client_traffic_1h.sql
got=$(docker exec $name clickhouse-client -q "SELECT sum(bytes_up), sum(bytes_down) FROM gencore.client_traffic_1h WHERE client_addr = toIPv6('192.168.1.10')")
[ "$got" = "$(printf '5000\t9000')" ] || { echo "client_traffic_1h: got '$got', want 5000 and 9000 once"; exit 1; }
# Backfill: an appliance upgraded with 30 days of flows gets them, once (empty table first).
docker exec $name clickhouse-client -n -q "
INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, exporter)
VALUES (now64(3) - INTERVAL 2 DAY, now64(3), now64(3), 'dev-1', 'rev', 4, 6, toIPv6('1.1.1.1'), toIPv6('192.168.1.11'), 443, 51000, 8, 7000, 'allow', 'TLS.Cloudflare', 'vpp');
TRUNCATE TABLE gencore.client_traffic_1h;"
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/006_client_traffic_1h.sql
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/006_client_traffic_1h.sql
got=$(docker exec $name clickhouse-client -q "SELECT sum(bytes_down) FROM gencore.client_traffic_1h WHERE client_addr = toIPv6('192.168.1.11')")
[ "$got" = 7000 ] || { echo "client_traffic_1h backfill: got '$got', want 7000 once"; exit 1; }
# Hourly summaries (010): the client's zone and both directions; a second run adds nothing; the
# backfill brings in the 2-day-old flow; sites by registrable domain and web category.
docker exec $name clickhouse-client -n -q "
INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, in_zone, out_zone, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, sni, web_categories, exporter)
VALUES (now64(3), now64(3), now64(3), 'dev-1', 'wan', 'guest', 'rev', 4, 6, toIPv6('8.8.8.8'), toIPv6('10.9.0.5'), 443, 51000, 8, 3000, 'allow', 'TLS.YouTube', 'www.youtube.com', ['streaming','video'], 'vpp'),
       (now64(3), now64(3), now64(3), 'dev-1', 'guest', 'wan', 'fwd', 4, 6, toIPv6('10.9.0.5'), toIPv6('8.8.8.8'), 51001, 443, 1, 60, 'deny', 'TLS.YouTube', 'm.youtube.com', [], 'vpp');"
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/010_hourly_summaries.sql
got=$(docker exec $name clickhouse-client -q "SELECT zone, sum(bytes_up), sum(bytes_down), sum(flows), sum(denied) FROM gencore.usage_1h WHERE client_addr = toIPv6('10.9.0.5') GROUP BY zone")
[ "$got" = "$(printf 'guest\t60\t3000\t2\t1')" ] || { echo "usage_1h: got '$got'"; exit 1; }
got=$(docker exec $name clickhouse-client -q "SELECT sum(bytes_down) FROM gencore.usage_1h WHERE client_addr = toIPv6('192.168.1.11')")
[ "$got" = 7000 ] || { echo "usage_1h backfill: got '$got', want 7000 once"; exit 1; }
got=$(docker exec $name clickhouse-client -q "SELECT site, sum(bytes), sum(denied) FROM gencore.sites_1h WHERE client_addr = toIPv6('10.9.0.5') GROUP BY site FORMAT TSV")
[ "$got" = "$(printf 'youtube.com\t3060\t1')" ] || { echo "sites_1h: got '$got'"; exit 1; }
got=$(docker exec $name clickhouse-client -q "SELECT arrayJoin(categories) AS c, sum(bytes) FROM gencore.sites_1h WHERE client_addr = toIPv6('10.9.0.5') GROUP BY c ORDER BY c FORMAT TSV")
[ "$got" = "$(printf 'streaming\t3000\nvideo\t3000')" ] || { echo "sites_1h categories: got '$got'"; exit 1; }
# Rule hits (015): a connection's repeated records count once, a denied attempt as denied;
# a second run adds nothing.
docker exec $name clickhouse-client -n -q "
INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, in_zone, out_zone, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, rule_id, exporter)
VALUES (now64(3), toDateTime64('2026-12-25 10:00:00', 3), now64(3), 'dev-r', 'lan', 'wan', 'fwd', 4, 6, toIPv6('10.0.1.5'), toIPv6('8.8.8.8'), 50000, 443, 5, 500, 'allow', 'r-out', 'vpp'),
       (now64(3), toDateTime64('2026-12-25 10:00:00', 3), now64(3), 'dev-r', 'lan', 'wan', 'fwd', 4, 6, toIPv6('10.0.1.5'), toIPv6('8.8.8.8'), 50000, 443, 5, 500, 'allow', 'r-out', 'vpp'),
       (now64(3), toDateTime64('2026-12-25 10:00:00', 3), now64(3), 'dev-r', 'wan', 'lan', 'rev', 4, 6, toIPv6('8.8.8.8'), toIPv6('10.0.1.5'), 443, 50000, 9, 9000, 'allow', 'r-out', 'vpp'),
       (now64(3), now64(3), now64(3), 'dev-r', 'lan', 'wan', 'fwd', 4, 6, toIPv6('10.0.1.5'), toIPv6('8.8.8.8'), 50001, 23, 1, 60, 'deny', 'r-telnet', 'vpp');"
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/015_rule_hits_1h.sql
got=$(docker exec $name clickhouse-client -q "SELECT rule_id, uniqMerge(connections), uniqMerge(denied), sum(bytes) FROM gencore.rule_hits_1h WHERE device_id = 'dev-r' GROUP BY rule_id ORDER BY rule_id FORMAT TSV")
[ "$got" = "$(printf 'r-out\t1\t0\t10000\nr-telnet\t0\t1\t60')" ] || { echo "rule_hits_1h: got '$got'"; exit 1; }
# Countries (016): the far end's country, forward and reverse records alike, the client's
# for an inbound connection; flows without a public address are not counted; a second run of
# the file adds nothing.
docker exec $name clickhouse-client -n -q "
INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, in_zone, out_zone, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, src_country, dst_country, exporter)
VALUES (now64(3), now64(3), now64(3), 'dev-c', 'lan', 'wan', 'fwd', 4, 6, toIPv6('10.0.1.5'), toIPv6('8.8.8.8'), 50000, 443, 5, 500, 'allow', '', 'US', 'vpp'),
       (now64(3), now64(3), now64(3), 'dev-c', 'wan', 'lan', 'rev', 4, 6, toIPv6('8.8.8.8'), toIPv6('10.0.1.5'), 443, 50000, 9, 9000, 'allow', 'US', '', 'vpp'),
       (now64(3), now64(3), now64(3), 'dev-c', 'wan', 'dmz', 'fwd', 4, 6, toIPv6('81.2.69.1'), toIPv6('10.0.3.5'), 40000, 443, 2, 200, 'allow', 'GB', '', 'vpp'),
       (now64(3), now64(3), now64(3), 'dev-c', 'lan', 'dmz', 'fwd', 4, 6, toIPv6('10.0.1.5'), toIPv6('10.0.3.5'), 40001, 22, 2, 777, 'allow', '', '', 'vpp');"
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/016_country_stats_1m.sql
got=$(docker exec $name clickhouse-client -q "SELECT country, sum(bytes), sum(flows) FROM gencore.country_stats_1m WHERE device_id = 'dev-c' GROUP BY country ORDER BY country FORMAT TSV")
[ "$got" = "$(printf 'GB\t200\t1\nUS\t9500\t1')" ] || { echo "country_stats_1m: got '$got'"; exit 1; }
# email_events (017): a row as the agent writes it (eve.EmailRow, JSONEachRow).
echo '{"ts":"2026-12-26T23:52:34.865Z","device_id":"dev-m","session_id":0,"flow_id":7,"src_addr":"::ffff:192.168.1.20","src_port":40556,"dst_addr":"::ffff:203.0.113.25","dst_port":25,"helo":"ws12","mail_from":"alice@corp.example","rcpt_to":["bob@partner.example"],"hdr_from":"Alice <alice@corp.example>","hdr_to":["bob@partner.example"],"hdr_cc":[],"subject":"Q4","message_id":"","attachments":["q4.pdf"],"status":"PARSE_DONE"}' |
  docker exec -i $name clickhouse-client -q "INSERT INTO gencore.email_events FORMAT JSONEachRow"
got=$(docker exec $name clickhouse-client -q "SELECT mail_from, rcpt_to[1], subject, attachments[1] FROM gencore.email_events WHERE device_id = 'dev-m' AND src_addr = toIPv6('192.168.1.20') FORMAT TSV")
[ "$got" = "$(printf 'alice@corp.example\tbob@partner.example\tQ4\tq4.pdf')" ] || { echo "email_events: got '$got'"; exit 1; }
# file_events (018): a row as the agent writes it (eve.FileRow, JSONEachRow).
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/018_file_events.sql
echo '{"ts":"2026-12-27T00:49:05.823Z","device_id":"dev-f","session_id":0,"flow_id":7,"src_addr":"::ffff:203.0.113.80","src_port":80,"dst_addr":"::ffff:192.168.1.20","dst_port":48002,"proto":"TCP","app_proto":"http","filename":"/report.pdf","magic":"PDF document, version 1.4","size":31,"state":"CLOSED","gaps":0,"sha256":"360f7d69ec96e0d588db7c9d877dbdb6dd71b7f922ada0027a8eabf19476b285","host":"files.example","url":"/report.pdf","content_type":"application/pdf","mail_from":""}' |
  docker exec -i $name clickhouse-client -q "INSERT INTO gencore.file_events FORMAT JSONEachRow"
got=$(docker exec $name clickhouse-client -q "SELECT filename, size, state, substring(sha256, 1, 8) FROM gencore.file_events WHERE device_id = 'dev-f' AND dst_addr = toIPv6('192.168.1.20') FORMAT TSV")
[ "$got" = "$(printf '/report.pdf\t31\tCLOSED\t360f7d69')" ] || { echo "file_events: got '$got'"; exit 1; }
# dns_blocks (019): a row as the agent writes it (dnsfilter.Row, JSONEachRow).
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/019_dns_blocks.sql
echo '{"ts":"2026-12-27 02:01:15.123","device_id":"dev-d","client":"::ffff:10.0.1.20","qname":"x.bad.example","qtype":"A","list_kind":"feed","list":"kids","rule":"*.bad.example","action":"nxdomain"}' |
  docker exec -i $name clickhouse-client -q "INSERT INTO gencore.dns_blocks FORMAT JSONEachRow"
got=$(docker exec $name clickhouse-client -q "SELECT qname, list, action FROM gencore.dns_blocks WHERE device_id = 'dev-d' AND client = toIPv6('10.0.1.20') FORMAT TSV")
[ "$got" = "$(printf 'x.bad.example\tkids\tnxdomain')" ] || { echo "dns_blocks: got '$got'"; exit 1; }
# web_requests (021): a row as the agent writes it (tlsproxy.WebRow, JSONEachRow).
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/021_web_requests.sql
echo '{"ts":"2026-12-29 14:30:00.000","device_id":"dev-w","client":"::ffff:10.0.1.20","client_port":51000,"server":"::ffff:198.51.100.1","server_port":443,"sni":"test.example","action":"decrypt","reason":"","category":"","method":"GET","url":"https://test.example/inspected?q=1","status":200,"bytes":2048}' |
  docker exec -i $name clickhouse-client -q "INSERT INTO gencore.web_requests FORMAT JSONEachRow"
got=$(docker exec $name clickhouse-client -q "SELECT url, status, bytes FROM gencore.web_requests WHERE device_id = 'dev-w' AND client = toIPv6('10.0.1.20') FORMAT TSV")
[ "$got" = "$(printf 'https://test.example/inspected?q=1\t200\t2048')" ] || { echo "web_requests: got '$got'"; exit 1; }
# IPDR (022): a login rewritten as it goes on is one row with its latest state; a mapping, a port
# block, a gap and a translation with its user, as the agent writes them (pkg/ipdr rows.go). The
# file runs twice without harm.
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/022_ipdr.sql
docker exec -i $name clickhouse-client -n < central/migrations/clickhouse/022_ipdr.sql
printf '%s\n' '{"device_id":"dev-i","login_id":"s1","user":"alice","mac":"02:00:00:00:00:01","addr":"::ffff:100.64.0.10","source":"pppoe","start_ts":"2027-01-01 08:00:00.000","stop_ts":"1970-01-01 00:00:00.000","last_seen":"2027-01-01 08:05:00.000","updated_at":"2027-01-01 08:05:00.000"}' \
  '{"device_id":"dev-i","login_id":"s1","user":"alice","mac":"02:00:00:00:00:01","addr":"::ffff:100.64.0.10","source":"pppoe","start_ts":"2027-01-01 08:00:00.000","stop_ts":"2027-01-01 09:00:00.000","last_seen":"2027-01-01 09:00:00.000","updated_at":"2027-01-01 09:00:00.000"}' |
  docker exec -i $name clickhouse-client -q "INSERT INTO gencore.logins FORMAT JSONEachRow"
got=$(docker exec $name clickhouse-client -q "SELECT user, toString(stop_ts, 'UTC') FROM gencore.logins FINAL WHERE device_id = 'dev-i' FORMAT TSV")
[ "$got" = "$(printf 'alice\t2027-01-01 09:00:00.000')" ] || { echo "logins: got '$got'"; exit 1; }
echo '{"device_id":"dev-i","name":"cgn","host_first":"::ffff:100.64.0.0","host_last":"::ffff:100.64.0.255","public_ranges":"203.0.113.0-203.0.113.15","port_first":1024,"port_last":65535,"block_size":4032,"start_ts":"2027-01-01 08:00:00.000","stop_ts":"1970-01-01 00:00:00.000","updated_at":"2027-01-01 08:00:00.000"}' |
  docker exec -i $name clickhouse-client -q "INSERT INTO gencore.nat_mappings FORMAT JSONEachRow"
echo '{"device_id":"dev-i","kind":"lost","start_ts":"2027-01-01 08:00:00.000","end_ts":"2027-01-01 08:01:00.000","lost":6,"detail":"x"}' |
  docker exec -i $name clickhouse-client -q "INSERT INTO gencore.ipdr_gaps FORMAT JSONEachRow"
got=$(docker exec $name clickhouse-client -q "SELECT (SELECT count() FROM gencore.nat_mappings FINAL WHERE device_id = 'dev-i' AND block_size = 4032), (SELECT sum(lost) FROM gencore.ipdr_gaps), (SELECT count() FROM system.columns WHERE database = 'gencore' AND table = 'nat_events' AND name = 'user') FORMAT TSV")
[ "$got" = "$(printf '1\t6\t1')" ] || { echo "ipdr: got '$got'"; exit 1; }
echo "ClickHouse schema OK"
