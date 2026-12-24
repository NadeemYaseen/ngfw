#!/usr/bin/env bash
# Test ClickHouse cluster for Central's cluster schema (CEN-06, ADR-0107): one Keeper and
# 2 shards x 2 replicas from central/deploy/clickhouse-cluster, on a private Docker network.
# Node ch-s1r1's HTTP interface is published on 127.0.0.1:${GC_CH_CLUSTER_PORT:-18124}.
#   ch-cluster.sh up | down | url
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
conf=$here/central/deploy/clickhouse-cluster
image=clickhouse/clickhouse-server:$(sed -n 's/^CLICKHOUSE_VERSION=//p' "$here/os/VERSIONS")
port=${GC_CH_CLUSTER_PORT:-18124}
net=gc-ch-cluster
nodes="ch-s1r1:1:1 ch-s1r2:1:2 ch-s2r1:2:1 ch-s2r2:2:2"

case "${1:-}" in
up)
	docker network inspect $net >/dev/null 2>&1 || docker network create $net >/dev/null
	docker run -d --name ch-keeper --network $net --network-alias ch-keeper \
		-v "$conf/keeper.xml:/etc/clickhouse-keeper/keeper_config.xml:ro" \
		--entrypoint /usr/bin/clickhouse "$image" keeper --config-file /etc/clickhouse-keeper/keeper_config.xml >/dev/null
	for n in $nodes; do
		IFS=: read -r name shard replica <<<"$n"
		publish=()
		[ "$name" = ch-s1r1 ] && publish=(-p "127.0.0.1:$port:8123")
		docker run -d --name "$name" --network $net --network-alias "$name" "${publish[@]}" \
			-e CLICKHOUSE_SKIP_USER_SETUP=1 \
			-v "$conf/cluster.xml:/etc/clickhouse-server/config.d/gencore-cluster.xml:ro" \
			-v "$conf/users.xml:/etc/clickhouse-server/users.d/gencore-profile.xml:ro" \
			"$image" >/dev/null
		docker exec "$name" sh -c "printf '<clickhouse><macros><shard>%s</shard><replica>%s</replica></macros></clickhouse>' $shard $name > /etc/clickhouse-server/config.d/macros.xml"
	done
	for n in $nodes; do
		name=${n%%:*}
		for _ in $(seq 60); do
			docker exec "$name" clickhouse-client -q 'SELECT 1' >/dev/null 2>&1 && break
			sleep 1
		done
		# config.d is re-read on change; make sure the macros are loaded.
		docker exec "$name" clickhouse-client -q 'SYSTEM RELOAD CONFIG'
	done
	echo "http://127.0.0.1:$port gencore"
	;;
down)
	for c in ch-keeper ch-s1r1 ch-s1r2 ch-s2r1 ch-s2r2; do docker rm -f "$c" >/dev/null 2>&1 || true; done
	docker network rm $net >/dev/null 2>&1 || true
	;;
url) echo "http://127.0.0.1:$port" ;;
*) echo "usage: $0 up|down|url" >&2; exit 2 ;;
esac
