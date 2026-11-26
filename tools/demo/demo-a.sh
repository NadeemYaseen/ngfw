#!/usr/bin/env bash
# Demo A: Gencore Central manages a VPP firewall appliance end to end, on one machine.
#
#   tools/demo/demo-a.sh up <dir with the dataplane.yml VPP .debs>
#   tools/demo/demo-a.sh traffic     # run the scripted traffic and show what passed or was blocked
#   tools/demo/demo-a.sh flows       # show the flow records the appliance exported
#   tools/demo/demo-a.sh rules       # per-rule hit counters from the data plane
#   tools/demo/demo-a.sh connections # live connections with NAT translations; closes one to show it
#   tools/demo/demo-a.sh apps        # TLS/HTTP sessions classified by gdpi (nDPI in VPP), in the flows
#   tools/demo/demo-a.sh ids         # attacks from the LAN detected by Suricata on the VPP mirror
#   tools/demo/demo-a.sh allow-smtp  # change the policy in Central, push it, show the effect
#   tools/demo/demo-a.sh block-smtp  # and back
#   tools/demo/demo-a.sh status      # Central's view of the appliance
#   tools/demo/demo-a.sh down        # stop and remove everything
#
# Topology (tools/vpp-dev container: VPP 26.10 with af_packet ports and two host namespaces):
#
#   h1 "LAN client + web server"      VPP firewall            h2 "Internet server"
#   192.168.10.10 ── veth ── eth1 192.168.10.1 | eth2 198.51.100.1 ── veth ── 198.51.100.10
#                        zone lan                   zone wan        (no route back to the LAN)
#
# Central (PostgreSQL in a container) enrols the real gencore-agent, then pushes the policy:
# LAN → WAN allowed except SMTP, masquerade behind the WAN address, WAN:80 forwarded to the LAN
# web server, everything else from the WAN blocked. Flow records go from VPP flowprobe through
# the agent's collector to ClickHouse: GENCORE_DEMO_CLICKHOUSE=http://host:8123 to use an existing
# one; otherwise the demo starts a pinned ClickHouse with the Gencore schema, or, on a CPU that
# cannot run it (no PCLMULQDQ), falls back to tools/demo/flowsink.py, which only records INSERTs.
#
# Needs: docker, go, python3, curl, root (VPP container, netns); Node 22 + pnpm to build the web
# UI if web/dist is empty (otherwise the UIs are not served). State: $GENCORE_DEMO_DIR
# (default ~/.cache/gencore-demo-a).
set -euo pipefail
trap 'echo "demo-a: failed at line $LINENO; see ${W:-~/.cache/gencore-demo-a}/*.log" >&2' ERR

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
W="${GENCORE_DEMO_DIR:-$HOME/.cache/gencore-demo-a}"
CENTRAL=http://127.0.0.1:18080
DEVICE_LISTEN=127.0.0.1:18443
AGENT_API=http://127.0.0.1:18082
AGENT_HEALTH=127.0.0.1:19101
SINK_PORT=18124
PG=gc-demo-pg
PG_PORT=55433
CH=gc-demo-ch
CH_PORT=18125
CH_IMAGE=clickhouse/clickhouse-server:25.8.33.6
ADMIN_PASSWORD='demo-admin-password-42'
VPP="docker exec gc-vpp vppctl -s /run/vpp/cli.sock"

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die() { echo "demo-a: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "$1 is required"; }
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
h() { docker exec gc-vpp ip netns exec "$@"; }

api() { # method path [body]: Central API with the demo admin token
	curl -sf -X "$1" -H "Authorization: Bearer $(cat "$W/central.token")" -H 'Content-Type: application/json' \
		${3:+--data "$3"} "$CENTRAL$2"
}

wait_for() { # seconds description command...
	local n=$1 what=$2
	shift 2
	for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
	die "timed out waiting for $what"
}

kill_pidfile() {
	[ -f "$1" ] || return 0
	local pid
	pid=$(cat "$1")
	kill "$pid" 2>/dev/null || true
	rm -f "$1"
}

up() {
	local debs=${1:?usage: demo-a.sh up <dir with VPP .debs>}
	need docker; need go; need python3; need curl
	[ "$(id -u)" = 0 ] || die "run as root (VPP container and network namespaces)"
	down quiet
	mkdir -p "$W/bin" "$W/agent" "$W/ca" "$W/flows"

	# The web UIs are embedded at Go build time from web/dist, which is not committed.
	if [ ! -f "$repo/web/dist/central.html" ]; then
		if command -v pnpm >/dev/null; then
			say "Building the web UI"
			(cd "$repo/web" && pnpm install --frozen-lockfile >/dev/null && pnpm build >/dev/null)
		else
			say "web/dist is empty and pnpm is missing: the binaries will have no web UI (API and demo still work)"
		fi
	fi
	say "Building gencore-central and gencore-agent"
	(cd "$repo" && go build -o "$W/bin/gencore-central" ./central/cmd/gencore-central && go build -o "$W/bin/gencore-agent" ./agent/cmd/gencore-agent)

	say "Starting VPP 26.10 and the two hosts"
	"$repo/tools/vpp-dev/vpp-dev.sh" "$debs" | tail -1
	docker exec gc-vpp sh -c '
		ip -n h1 addr add 192.168.10.10/24 dev veth-ap; ip -n h1 route add default via 192.168.10.1
		ip -n h2 addr add 198.51.100.10/24 dev veth-bp
		# Wire-like hosts: no segmentation offload, so no frame exceeds the 1500-byte MTU. A veth
		# otherwise hands VPP GSO super-frames, which the IDS mirror TAP cannot carry (ADR-0033).
		for n in h1:veth-ap h2:veth-bp; do ip netns exec ${n%%:*} ethtool -K ${n#*:} tso off gso off gro off >/dev/null 2>&1 || true; done
		serve() { ip netns exec $1 sh -c "(while :; do echo \"$3\" | nc -l -N -n -v -p $2 2>>/tmp/$1-$2.log >/dev/null; done) &"; }
		serve h1 80 "hello from the LAN web server"
		serve h2 443 "hello from the internet (https)"
		serve h2 25 "220 mail.example ESMTP"
		serve h2 22 "SSH-2.0-OpenSSH_9.9"'

	say "Starting PostgreSQL and Gencore Central"
	docker run -d --rm --name "$PG" -e POSTGRES_PASSWORD=demo -p "127.0.0.1:$PG_PORT:5432" postgres:18-alpine >/dev/null
	# pg_isready also answers during first-boot initialisation (a temporary, socket-only server
	# that then restarts), so wait for a real query over TCP.
	wait_for 60 PostgreSQL docker exec "$PG" psql -h 127.0.0.1 -U postgres -tAc 'SELECT 1'
	python3 -I -c 'import secrets; print(secrets.token_hex(32))' > "$W/secrets.key"
	chmod 600 "$W/secrets.key"
	cat > "$W/central.env" <<EOF
export GENCORE_CENTRAL_DB_URL="postgres://postgres:demo@127.0.0.1:$PG_PORT/postgres?sslmode=disable"
export GENCORE_CENTRAL_CA_DIR="$W/ca" GENCORE_CENTRAL_SECRETS_KEY_FILE="$W/secrets.key"
export GENCORE_CENTRAL_LISTEN=127.0.0.1:18080 GENCORE_CENTRAL_DEVICE_LISTEN=$DEVICE_LISTEN GENCORE_CENTRAL_DEVICE_HOSTNAMES=127.0.0.1
export GENCORE_CENTRAL_HEARTBEAT_INTERVAL=10s
EOF
	# shellcheck disable=SC1091
	(. "$W/central.env"
		"$W/bin/gencore-central" migrate >> "$W/central.log" 2>&1
		"$W/bin/gencore-central" init-ca > "$W/ca.fingerprint"
		printf '%s\n' "$ADMIN_PASSWORD" | "$W/bin/gencore-central" create-user -name admin -display-name "Demo admin" >/dev/null
		"$W/bin/gencore-central" create-token -name demo-script -role admin > "$W/central.token"
		setsid "$W/bin/gencore-central" serve >> "$W/central.log" 2>&1 & echo $! > "$W/central.pid")
	wait_for 30 Central curl -sf "$CENTRAL/healthz"

	if [ -n "${GENCORE_DEMO_CLICKHOUSE:-}" ]; then
		clickhouse="$GENCORE_DEMO_CLICKHOUSE"
		echo "$clickhouse" > "$W/clickhouse.url"
	elif grep -qw pclmulqdq /proc/cpuinfo; then
		say "Starting ClickHouse $CH_IMAGE with the Gencore schema"
		docker run -d --rm --name "$CH" --ulimit nofile=262144:262144 -e CLICKHOUSE_SKIP_USER_SETUP=1 \
			-p "127.0.0.1:$CH_PORT:8123" "$CH_IMAGE" >/dev/null
		wait_for 60 ClickHouse docker exec "$CH" clickhouse-client -q 'SELECT 1'
		for f in "$repo"/central/migrations/clickhouse/*.sql; do docker exec -i "$CH" clickhouse-client -n < "$f"; done
		clickhouse="http://127.0.0.1:$CH_PORT"
		echo "$clickhouse" > "$W/clickhouse.url"
	else
		# ClickHouse needs SSE4.2 and PCLMULQDQ; a VM with a generic virtual CPU lacks them.
		say "This CPU cannot run ClickHouse: flow rows go to the recording stand-in (not a database)"
		(setsid python3 -I "$here/flowsink.py" "$SINK_PORT" "$W/flows" >> "$W/flowsink.log" 2>&1 & echo $! > "$W/flowsink.pid")
		wait_for 10 "flow sink" curl -sf "http://127.0.0.1:$SINK_PORT/ping"
		clickhouse="http://127.0.0.1:$SINK_PORT"
	fi

	say "Enrolling the appliance in Central"
	local pid
	pid=$(docker inspect -f '{{.State.Pid}}' gc-vpp)
	cat > "$W/agent.json" <<EOF
{ "data_dir": "$W/agent", "listen_addr": "$AGENT_HEALTH", "log_format": "text",
  "vpp": { "api_socket": "$(docker volume inspect gc-vpp-run -f '{{.Mountpoint}}')/api.sock",
           "stats_socket": "$(docker volume inspect gc-vpp-run -f '{{.Mountpoint}}')/stats.sock" },
  "api": { "listen_addr": "127.0.0.1:18082", "insecure_http": true },
  "dataplane": { "enabled": true, "drift_interval": "15s", "netns_path": "/proc/$pid/root/run/netns/dataplane",
                 "ports": { "eth1": { "host": "veth-a" }, "eth2": { "host": "veth-b" } },
                 "flows": { "active": "5s", "passive": "10s" } },
  "telemetry": { "clickhouse_url": "$clickhouse", "flush_interval": "1s",
                 "eve_socket": "$(docker volume inspect gc-vpp-run -f '{{.Mountpoint}}')/eve.sock" },
  "updates": { "disabled": true } }
EOF
	printf '%s\n' "$ADMIN_PASSWORD" > "$W/agent.password"
	"$W/bin/gencore-agent" set-password -config "$W/agent.json" -password-file "$W/agent.password" admin >/dev/null
	local tok
	tok=$(api POST /api/v1/enrollment-tokens '{"name":"demo","ttl_hours":1,"auto_approve":true}' | json 'd["secret"]')
	"$W/bin/gencore-agent" enroll -config "$W/agent.json" -central "https://$DEVICE_LISTEN" -token "$tok" \
		-ca-fingerprint "$(cat "$W/ca.fingerprint")" -name demo-fw-1 -wait 30s >> "$W/agent.log" 2>&1
	(setsid "$W/bin/gencore-agent" -config "$W/agent.json" >> "$W/agent.log" 2>&1 & echo $! > "$W/agent.pid")
	wait_for 30 "agent API" curl -sf "http://$AGENT_HEALTH/healthz"
	device_id=$(cat "$W/agent/device-id")
	echo "$device_id" > "$W/device.id"
	wait_for 40 "first heartbeat" sh -c "curl -sf -H 'Authorization: Bearer $(cat "$W/central.token")' $CENTRAL/api/v1/devices/$device_id | grep -q '\"last_seen\":\"'"

	say "Pushing the security policy from Central"
	python3 -I "$here/demo-policy.py" $(appctl_flag) $(ips_flag) > "$W/template.json"
	local tpl
	tpl=$(api POST /api/v1/templates "@$W/template.json" | json 'd["id"]')
	echo "$tpl" > "$W/template.id"
	api PUT "/api/v1/devices/$device_id/config" "{\"template_id\":\"$tpl\",\"package_id\":null,\"variables\":{}}" >/dev/null
	api POST "/api/v1/devices/$device_id/config/deploy" '{"message":"Demo A: zone policy, NAT, port forward"}' >/dev/null
	wait_for 90 "the appliance to apply the policy" sh -c \
		"curl -sf -H 'Authorization: Bearer $(cat "$W/central.token")' $CENTRAL/api/v1/devices/$device_id | grep -q '\"status\":\"applied\"'"
	start_ids
	status

	cat <<EOF

Demo A is up.
  Central UI:        $CENTRAL/   (admin / $ADMIN_PASSWORD)
  Appliance API/UI:  $AGENT_API/ (admin / $ADMIN_PASSWORD)
  Next:              $0 traffic   then   $0 flows
  Logs:              $W/{central,agent}.log
EOF
}

check() { # description expected(pass|block) command...
	local what=$1 want=$2
	shift 2
	local got=block
	"$@" >/dev/null 2>&1 && got=pass
	local mark="ok  "
	[ "$got" = "$want" ] || mark="FAIL"
	printf '  [%s] %-58s %s\n' "$mark" "$what" "$got"
	[ "$got" = "$want" ]
}

tcp_says() { # netns host port text
	local out
	out=$( (sleep 1) | h "$1" nc -w3 -n "$2" "$3" 2>/dev/null || true)
	case "$out" in *"$4"*) return 0 ;; esac
	return 1
}

traffic() {
	say "Scripted traffic through the firewall"
	local fails=0
	check "LAN client → internet HTTPS (masqueraded)" pass tcp_says h1 198.51.100.10 443 "hello from the internet" || fails=$((fails + 1))
	check "LAN client → internet SSH" pass tcp_says h1 198.51.100.10 22 "SSH-2.0" || fails=$((fails + 1))
	check "LAN client → internet SMTP (blocked by policy)" block tcp_says h1 198.51.100.10 25 "220" || fails=$((fails + 1))
	check "LAN client → internet ping" pass h h1 ping -c2 -W1 198.51.100.10 || fails=$((fails + 1))
	check "Internet → published web server (WAN:80 → 192.168.10.10:80)" pass tcp_says h2 198.51.100.1 80 "hello from the LAN web" || fails=$((fails + 1))
	check "Internet → unpublished port WAN:22" block tcp_says h2 198.51.100.1 22 "SSH" || fails=$((fails + 1))
	check "Internet → LAN client directly" block h h2 ping -c1 -W1 192.168.10.10 || fails=$((fails + 1))
	local seen
	seen=$(docker exec gc-vpp sh -c 'grep -ho "Connection received on [0-9.]*" /tmp/h2-443.log | tail -1 | cut -d" " -f4')
	echo "  The internet server saw the LAN client as: ${seen:-?} (the firewall's WAN address = NAT)"
	[ "$fails" = 0 ] && echo "  All checks behaved as the policy says." || echo "  $fails check(s) did not behave as expected."
}

flows() {
	say "Flow records exported by the appliance (VPP flowprobe → agent → ClickHouse)"
	if [ -s "$W/clickhouse.url" ]; then
		local url n=0
		url=$(cat "$W/clickhouse.url")
		echo "  (from ClickHouse $url; flows appear one template interval, ~20 s, after start-up)"
		for _ in $(seq 40); do
			n=$(curl -sf "$url" --data-binary "SELECT count() FROM gencore.flows" || echo 0)
			[ "$n" -gt 0 ] && break
			sleep 1
		done
		[ "$n" -gt 0 ] || die "no flow rows yet; run 'traffic' first and wait a few seconds"
		curl -sf "$url" --data-binary "SELECT direction AS dir, in_if, out_if, multiIf(proto = 1, 'icmp', proto = 6, 'tcp', proto = 17, 'udp', toString(proto)) AS proto,
			concat(replaceOne(toString(src_addr), '::ffff:', ''), ':', toString(src_port)) AS source, concat(replaceOne(toString(dst_addr), '::ffff:', ''), ':', toString(dst_port)) AS destination,
			packets, bytes FROM gencore.flows ORDER BY flow_start DESC LIMIT 30 FORMAT PrettyCompactMonoBlock" | sed 's/^/  /'
		say "Top LAN clients by traffic (the client_stats_1m view the dashboards use)"
		curl -sf "$url" --data-binary "SELECT replaceOne(toString(src_addr), '::ffff:', '') AS client, sum(bytes) AS bytes, sum(packets) AS packets, sum(flows) AS flows FROM gencore.client_stats_1m GROUP BY src_addr ORDER BY bytes DESC LIMIT 5 FORMAT PrettyCompactMonoBlock" | sed 's/^/  /' || true
		return
	fi
	echo "  (from the recording stand-in; flows appear one template interval, ~20 s, after start-up)"
	local f="$W/flows/flows.jsonl"
	for _ in $(seq 40); do [ -s "$f" ] && break; sleep 1; done
	[ -s "$f" ] || die "no flow rows yet; run 'traffic' first and wait a few seconds"
	python3 -I - "$f" <<'EOF'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
proto = {1: "icmp", 6: "tcp", 17: "udp"}
a = lambda s: s.replace("::ffff:", "")
print(f"  {'dir':4}{'in':6}{'out':6}{'proto':6}{'source':24}{'destination':24}{'packets':>8}{'bytes':>9}")
for r in rows[-30:]:
    print(f"  {r['direction']:4}{r['in_if']:6}{r['out_if'] or '-':6}{proto.get(r['proto'], r['proto']):6}"
          f"{a(r['src_addr']) + ':' + str(r['src_port']):24}{a(r['dst_addr']) + ':' + str(r['dst_port']):24}{r['packets']:>8}{r['bytes']:>9}")
print(f"  {len(rows)} rows in total")
EOF
}

agent_api() { # method path [body]: the appliance API as the demo admin
	local tok
	tok=$(curl -sf -X POST -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" "$AGENT_API/api/v1/auth/login" | json 'd["token"]')
	curl -sf -X "$1" -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' ${3:+--data "$3"} "$AGENT_API$2"
}

rules() {
	say "Rule hits from the data plane (allow rules: connections opened; deny rules: packets dropped)"
	agent_api GET /api/v1/firewall/rule-hits | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
print("  %-42s %9s %9s %9s" % ("rule", "hits", "input", "output"))
for r in d["rules"]:
    print("  %-42s %9d %9d %9d" % (r["name"][:42], r["packets"], r["in_packets"], r["out_packets"]))'
}

# apps: real TLS (with SNI) and HTTP sessions from the LAN client, classified in VPP by gdpi (nDPI,
# DPI-02) and joined to the flow records over IPFIX (DPI-05). Needs the gencore-*.deb plugin
# packages next to the VPP .debs at `up` (dataplane/scripts/build-plugins.sh).
apps() {
	docker exec gc-vpp vppctl -s /run/vpp/cli.sock show plugins | grep -q gdpi ||
		die "this VPP has no gdpi plugin: build it with dataplane/scripts/build-plugins.sh, put the gencore-*.deb next to the VPP .debs, and run 'up' again"
	say "Application traffic from the LAN client: TLS with SNI, and HTTP"
	docker exec gc-vpp sh -c '
		cd /tmp
		[ -f apps.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=demo -keyout apps.key -out apps.pem -days 1 >/dev/null 2>&1
		listening() { ip netns exec h2 ss -Hltn "sport = :$1" | grep -q .; } # (pgrep -f would match this shell)
		# s_server serves one connection at a time and waits forever on a blocked one (its
		# ClientHello is dropped): the blocked application gets its own server (4444), and both
		# start fresh on every run.
		for port in 4443 4444; do
			pid=$(ip netns exec h2 ss -Hltnp "sport = :$port" | sed -n "s/.*pid=\([0-9]*\).*/\1/p" | head -1)
			[ -n "$pid" ] && kill "$pid" 2>/dev/null && sleep 0.2
			(ip netns exec h2 openssl s_server -quiet -accept $port -cert apps.pem -key apps.key -www >/dev/null 2>&1 &)
		done
		# The HTTP server is a loop of one-connection nc: a fresh nc per run, in case a blocked
		# flow holds the current one.
		pid=$(ip netns exec h2 ss -Hltnp "sport = :8080" | sed -n "s/.*pid=\([0-9]*\).*/\1/p" | head -1)
		if [ -n "$pid" ]; then kill "$pid"; else
			(ip netns exec h2 sh -c "while :; do printf \"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n\" | nc -l -N -n -p 8080 >/dev/null 2>&1; done" >/dev/null 2>&1 &)
		fi'
	sleep 1
	local host
	local note port code
	for host in www.youtube.com github.com zoom.us www.netflix.com; do
		note="" port=4443
		if [ "$host" = www.netflix.com ]; then
			port=4444
			[ "$(appctl_flag)" ] && note=" (rule \"Block streaming video\": blocked by application)"
		fi
		code=$(h h1 curl -sk -m5 --resolve "$host:$port:198.51.100.10" "https://$host:$port/" -o /dev/null -w "%{http_code}" || true)
		[ "$code" = 000 ] || [ -z "$code" ] && code="no answer"
		echo "  TLS  $host → $code$note"
	done
	h h1 curl -s -m5 -H "Host: www.wikipedia.org" http://198.51.100.10:8080/ -o /dev/null -w "  HTTP www.wikipedia.org → %{http_code}\n" || echo "  HTTP failed"
	say "Classified in the data plane (VPP gdpi)"
	docker exec gc-vpp vppctl -s /run/vpp/cli.sock show gdpi | sed 's/^/  /'
	say "Application control in the data plane (ADR-0034)"
	docker exec gc-vpp vppctl -s /run/vpp/cli.sock show gdpi app-policy | sed 's/^/  /'
	if [ -s "$W/clickhouse.url" ]; then
		local url n=0
		url=$(cat "$W/clickhouse.url")
		say "Applications in the flow records (ClickHouse; after the 5 s active timer)"
		for _ in $(seq 30); do
			n=$(curl -sf "$url" --data-binary "SELECT count() FROM gencore.flows WHERE app != '' AND sni != ''" || echo 0)
			[ "$n" -gt 0 ] && break
			sleep 1
		done
		curl -sf "$url" --data-binary "SELECT app, app_category AS category, sni, verdict, count() AS records, sum(bytes) AS bytes
			FROM gencore.flows WHERE app != '' GROUP BY app, app_category, sni, verdict ORDER BY bytes DESC LIMIT 20 FORMAT PrettyCompactMonoBlock" | sed 's/^/  /'
	fi
}

# ids: attacks from the LAN client, detected by Suricata (ADR-0033, stage 1); with the gsteer
# plugin inline, so drop rules block (ADR-0035). Alerts go over EVE to the agent and into
# ClickHouse ids_alerts.
start_ids() {
	docker exec gc-vpp sh -c 'command -v suricata' >/dev/null || return 0
	local conf=suricata-demo.yaml ifs=gc-ids what="IDS on the VPP mirror"
	if [ -n "$(ips_flag)" ]; then
		conf=suricata-demo-ips.yaml ifs="gc-ips0 gc-ips1" what="inline IPS through VPP gsteer"
	fi
	docker cp "$here/$conf" gc-vpp:/etc/gencore-suricata.yaml >/dev/null
	docker exec gc-vpp mkdir -p /etc/gencore /var/log/suricata
	docker cp "$here/demo.rules" gc-vpp:/etc/gencore/demo.rules >/dev/null
	docker exec gc-vpp sh -c 'pkill -x Suricata-Main 2>/dev/null; pkill -x suricata 2>/dev/null; rm -f /var/run/suricata.pid /var/log/suricata/suricata.log
		for f in '"$ifs"'; do
			for _ in $(seq 20); do ip netns exec dataplane ip link show $f >/dev/null 2>&1 && break; sleep 0.5; done
			ip netns exec dataplane sysctl -qw net.ipv6.conf.$f.disable_ipv6=1
			ip netns exec dataplane ip link set $f up
		done
		ip netns exec dataplane suricata -c /etc/gencore-suricata.yaml --af-packet -D -l /var/log/suricata >/dev/null 2>&1'
	wait_for 60 "Suricata ($what)" docker exec gc-vpp sh -c 'grep -q "Engine started" /var/log/suricata/suricata.log'
}

ids() {
	docker exec gc-vpp sh -c 'command -v suricata' >/dev/null ||
		die "no Suricata in the VPP container: build engines/suricata/build.sh, put engines/out/gencore-suricata_*.deb next to the VPP .debs, and run 'up' again"
	docker exec gc-vpp sh -c 'pgrep -x Suricata-Main >/dev/null || pgrep -x suricata >/dev/null' || start_ids
	apps >/dev/null 2>&1 || true # the h2 test servers (TLS on 4443, HTTP on 8080)
	say "Attacks from the LAN client (alert rules: detected, the traffic passes)"
	h h1 curl -s -m5 -A "sqlmap/1.8#stable (https://sqlmap.org)" "http://198.51.100.10:8080/item?id=1%27%20OR%201=1--" -o /dev/null -w "  sqlmap user agent       → %{http_code}\n" || true
	h h1 curl -s -m5 --path-as-is "http://198.51.100.10:8080/../../etc/passwd" -o /dev/null -w "  path traversal          → %{http_code}\n" || true
	h h1 curl -sk -m5 --resolve "c2.malware.example:4443:198.51.100.10" "https://c2.malware.example:4443/" -o /dev/null -w "  TLS to malware.example  → %{http_code}\n" || true
	if [ -n "$(ips_flag)" ]; then
		say "A request a drop rule matches (inline IPS through gsteer: Suricata's verdict blocks it)"
		# Its own one-connection server (8081), restarted per run: Suricata drops the blocked flow
		# both ways, which leaves that server waiting on it.
		docker exec gc-vpp sh -c '[ -s /tmp/h2-8081.pid ] && kill "$(cat /tmp/h2-8081.pid)" 2>/dev/null
			pid=$(ip netns exec h2 ss -Hltnp "sport = :8081" | sed -n "s/.*pid=\([0-9]*\).*/\1/p" | head -1)
			[ -n "$pid" ] && kill "$pid" 2>/dev/null; sleep 0.2
			ip netns exec h2 sh -c "while :; do printf \"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n\" | nc -l -N -n -p 8081 >/dev/null 2>&1; done" >/dev/null 2>&1 &
			echo $! > /tmp/h2-8081.pid'
		sleep 0.5
		h h1 curl -s -m5 "http://198.51.100.10:8081/uploads/cmd.php?c=id" -o /dev/null -w "  web shell request       → %{http_code} (000: no answer, blocked)\n" || true
		h h1 curl -s -m5 "http://198.51.100.10:8080/" -o /dev/null -w "  normal request          → %{http_code}\n" || true
		docker exec gc-vpp vppctl -s /run/vpp/cli.sock show gsteer | grep -E 'transport|: (inline|per-flow)|^ +(sent|released|dropped|not_selected) ' | sed 's/^/  /'
	fi
	if [ -s "$W/clickhouse.url" ]; then
		local url n=0
		url=$(cat "$W/clickhouse.url")
		say "IDS alerts (Suricata → agent EVE consumer → ClickHouse ids_alerts)"
		for _ in $(seq 20); do
			n=$(curl -sf "$url" --data-binary "SELECT count() FROM gencore.ids_alerts WHERE sid >= 9000000" || echo 0)
			[ "$n" -ge 3 ] && break
			sleep 1
		done
		curl -sf "$url" --data-binary "SELECT sid, severity, signature, replaceOne(toString(src_addr), '::ffff:', '') AS client, concat(replaceOne(toString(dst_addr), '::ffff:', ''), ':', toString(dst_port)) AS server, app_proto
			FROM gencore.ids_alerts ORDER BY ts DESC LIMIT 10 FORMAT PrettyCompactMonoBlock" | sed 's/^/  /'
	fi
}

connections() {
	say "Opening a long-running LAN → internet connection (port 7000)"
	docker exec -d gc-vpp ip netns exec h2 sh -c 'nc -l -n -k -p 7000 > /tmp/h2-7000.out'
	sleep 0.5
	docker exec -d gc-vpp ip netns exec h1 sh -c 'i=0; while :; do echo tick-$i; i=$((i+1)); sleep 1; done | nc -n 198.51.100.10 7000'
	sleep 3
	say "Live connections tracked by the data plane"
	agent_api GET /api/v1/firewall/connections > "$W/connections.json"
	python3 -I - "$W/connections.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
proto = {1: "icmp", 6: "tcp", 17: "udp"}
print("  %-5s %-22s %-22s %-22s %7s %8s %5s %s" % ("proto", "inside", "remote", "translated as", "packets", "bytes", "idle", ""))
for c in d["connections"]:
    print("  %-5s %-22s %-22s %-22s %7d %8d %4ds %s" % (proto.get(c["proto"], c["proto"]), c["inside"], c["remote"], c["outside"],
          c["packets"], c["bytes"], c["idle_seconds"], "port forward" if c["static"] else ""))
print("  (" + d["note"] + ")")
EOF
	local key before after
	key=$(python3 -I -c 'import json,sys; print(json.dumps([{"proto":c["proto"],"inside":c["inside"],"remote":c["remote"]} for c in json.load(open(sys.argv[1]))["connections"] if c["remote"].endswith(":7000")][0]))' "$W/connections.json")
	before=$(docker exec gc-vpp sh -c 'wc -l < /tmp/h2-7000.out')
	say "Closing the port-7000 connection from the appliance API"
	agent_api POST /api/v1/firewall/connections/close "$key" >/dev/null
	sleep 4
	after=$(docker exec gc-vpp sh -c 'wc -l < /tmp/h2-7000.out')
	echo "  the server had received $before lines before the close and $after lines 4 s later"
	[ "$before" = "$after" ] && echo "  → the connection was ended" || echo "  → still receiving (unexpected)"
}

applied_version() {
	api GET "/api/v1/devices/$(cat "$W/device.id")" | json '"%s %s" % (d["config"]["applied_version"], d["config"]["status"])'
}

# With the gsteer plugin the LAN-to-Internet inspection is inline (ADR-0035).
ips_flag() {
	docker exec gc-vpp vppctl -s /run/vpp/cli.sock show plugins 2>/dev/null | grep -q gsteer && echo --ips || true
}

# With the gdpi plugin the policy also blocks streaming video by application (ADR-0034).
appctl_flag() {
	docker exec gc-vpp vppctl -s /run/vpp/cli.sock show plugins 2>/dev/null | grep -q gdpi && echo --appctl || true
}

change() { # allow|block
	local flag="" want=block before
	[ "$1" = allow ] && flag=--allow-smtp && want=pass
	[ -s "$W/template.id" ] || api GET /api/v1/templates | json '[t["id"] for t in d if t["name"] == "demo-a-edge"][0]' > "$W/template.id"
	before=$(applied_version | cut -d' ' -f1)
	say "Changing the policy in Central: SMTP ${1}ed, pushing to the appliance"
	python3 -I "$here/demo-policy.py" $flag $(appctl_flag) $(ips_flag) > "$W/template.json"
	api PUT "/api/v1/templates/$(cat "$W/template.id")" "@$W/template.json" >/dev/null
	api POST "/api/v1/devices/$(cat "$W/device.id")/config/deploy" "{\"message\":\"Demo A: SMTP $1\"}" >/dev/null
	local start=$SECONDS
	wait_for 90 "the appliance to apply the change" sh -c "[ \"\$('$0' _applied)\" = \"$((before + 1)) applied\" ]"
	echo "  applied v$((before + 1)) $((SECONDS - start)) s after the push (heartbeat every 10 s)"
	check "LAN client → internet SMTP" "$want" tcp_says h1 198.51.100.10 25 "220" || true
}

status() {
	local id
	id=$(cat "$W/device.id")
	say "Central's view of the appliance"
	api GET "/api/v1/devices/$id" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
c = d["config"]
print("  %s (%s), agent %s, last seen %s" % (d["name"], d["status"], d["agent_version"], d["last_seen"]))
print("  config: desired v%s, applied v%s, %s, drift %s" % (c["desired_version"], c["applied_version"], c["status"], c["drift"]))'
	say "VPP state programmed by the agent"
	$VPP show interface addr | grep -E "^[a-z]|L3" | sed 's/^/  /'
	$VPP show acl-plugin acl | grep -E "^acl-index" | sed 's/^/  /'
	$VPP show nat44 static mappings | sed 's/^/  /'
}

down() {
	kill_pidfile "$W/agent.pid"
	kill_pidfile "$W/central.pid"
	kill_pidfile "$W/flowsink.pid"
	docker rm -f "$PG" "$CH" >/dev/null 2>&1 || true
	"$repo/tools/vpp-dev/vpp-dev.sh" stop >/dev/null 2>&1 || true
	rm -rf "$W"
	[ "${1:-}" = quiet ] || echo "Demo A stopped and removed."
}

case "${1:-}" in
up) up "${2:-}" ;;
traffic) traffic ;;
flows) flows ;;
status) status ;;
rules) rules ;;
connections) connections ;;
apps) apps ;;
ids) ids ;;
allow-smtp) change allow ;;
block-smtp) change block ;;
_applied) applied_version ;;
down) down ;;
*) sed -n '2,14p' "$0"; exit 2 ;;
esac
