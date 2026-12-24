#!/bin/sh
# Starts a factory-fresh development agent (no VPP, no engines) for the end-to-end tests: its own
# data directory, plain HTTP on 127.0.0.1, its log in e2e/out/agent.log. Playwright stops it when
# the run ends.
set -eu
port=${1:-18080}
bin=${GENCORE_AGENT_BIN:-../bin/gencore-agent}
[ -x "$bin" ] || { echo "no agent binary at $bin: run 'make appliance' first" >&2; exit 1; }
dir=$(mktemp -d "${TMPDIR:-/tmp}/gencore-e2e.XXXXXX")
cat > "$dir/agent.json" <<JSON
{ "data_dir": "$dir/data", "api": { "listen_addr": "127.0.0.1:$port", "insecure_http": true } }
JSON
mkdir -p e2e/out
exec "$bin" -config "$dir/agent.json" -log-format text > e2e/out/agent.log 2>&1
