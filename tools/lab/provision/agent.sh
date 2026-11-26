#!/usr/bin/env bash
# Runs on the appliance VM after appliance.sh: hands VPP to gencore-agent (AGT-03 renderer) instead
# of the static /etc/vpp/lab.vpp, then commits a lab policy through the agent's own API:
#   zones lan (lan) and wan (wan), LAN -> WAN allowed, masquerade behind the WAN address,
#   everything else denied by default.
# The DPDK ports keep the names startup.conf gives them (lan, wan); the agent maps its logical
# interfaces to them as `device` ports. Same packets as the static config, so smoke-test.sh applies.
#
# Inputs (copied by lab.sh agent): /tmp/gencore-agent (linux/amd64 binary).
# Environment: IP_LAN, IP_WAN (appliance addresses, with the lab's /24s), ADMIN_PASSWORD.
set -euo pipefail

IP_LAN=${IP_LAN:-10.1.0.1}
IP_WAN=${IP_WAN:-10.2.0.1}
ADMIN_PASSWORD=${ADMIN_PASSWORD:-lab-admin-password-42}
API=http://127.0.0.1:8443
STATE=/var/lib/gencore-agent

log() { printf '\e[1;32m[agent]\e[0m %s\n' "$*" >&2; }
die() { printf '\e[1;31m[agent] ERROR:\e[0m %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
[ -x /tmp/gencore-agent ] || die "/tmp/gencore-agent missing (lab.sh agent copies it)"

install -m 0755 /tmp/gencore-agent /usr/local/bin/gencore-agent
mkdir -p "$STATE" /etc/gencore

# --- VPP: the renderer's plugins, linux-cp into netns "dataplane", no static startup config ---
conf=/etc/vpp/startup.conf
sed -i '/^  startup-config /d' "$conf"
python3 -I - "$conf" <<'EOF'
import re, sys
p = sys.argv[1]
s = open(p).read()
plugins = """plugins {
  plugin default { disable }
  plugin dpdk_plugin.so { enable }
  plugin tap_plugin.so { enable }
  plugin linux_cp_plugin.so { enable }
  plugin linux_nl_plugin.so { enable }
  plugin acl_plugin.so { enable }
  plugin nat_plugin.so { enable }
  plugin dhcp_plugin.so { enable }
  plugin ping_plugin.so { enable }
  plugin flowprobe_plugin.so { enable }
}"""
s = re.sub(r"plugins \{.*?\n\}", plugins, s, count=1, flags=re.S)
if "linux-cp {" not in s:
    s += "\nlinux-cp { default netns dataplane lcp-sync }\n"
open(p, "w").write(s)
EOF
# linux-cp creates its host interfaces in this namespace; it must exist before VPP starts.
mkdir -p /etc/systemd/system/vpp.service.d
cat > /etc/systemd/system/vpp.service.d/10-gencore-netns.conf <<'EOF'
[Service]
ExecStartPre=-/usr/bin/ip netns add dataplane
EOF
systemctl daemon-reload
log "restarting VPP without the static lab config"
systemctl stop gencore-agent 2>/dev/null || true
systemctl restart vpp
for _ in $(seq 60); do vppctl show version >/dev/null 2>&1 && break; sleep 1; done
vppctl show version >/dev/null 2>&1 || die "vpp did not come up"

# --- the agent ---
cat > /etc/gencore/agent.json <<EOF
{ "data_dir": "$STATE", "listen_addr": "127.0.0.1:9090", "log_format": "text",
  "vpp": { "api_socket": "/run/vpp/api.sock", "stats_socket": "/run/vpp/stats.sock" },
  "api": { "listen_addr": "127.0.0.1:8443", "insecure_http": true },
  "dataplane": { "enabled": true, "drift_interval": "30s", "netns": "dataplane",
                 "ports": { "lan": { "device": "lan" }, "wan": { "device": "wan" } },
                 "flows": { "active": "10s", "passive": "15s" } },
  "updates": { "disabled": true } }
EOF
printf '%s\n' "$ADMIN_PASSWORD" > /etc/gencore/admin.password
chmod 600 /etc/gencore/admin.password
gencore-agent set-password -config /etc/gencore/agent.json -password-file /etc/gencore/admin.password admin >/dev/null

cat > /etc/systemd/system/gencore-agent.service <<'EOF'
[Unit]
Description=Gencore appliance agent
After=vpp.service
Requires=vpp.service

[Service]
ExecStart=/usr/local/bin/gencore-agent -config /etc/gencore/agent.json
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now gencore-agent >/dev/null 2>&1
for _ in $(seq 30); do curl -sf http://127.0.0.1:9090/healthz >/dev/null && break; sleep 1; done
curl -sf http://127.0.0.1:9090/healthz >/dev/null || die "agent not healthy; journalctl -u gencore-agent"

# --- commit the lab policy through the agent API ---
tok=$(curl -sf -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" "$API/api/v1/auth/login" |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["token"])')
call() { curl -sS -f -X "$1" -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' ${3:+--data "$3"} "$API$2"; }

doc=$(python3 -I - "$IP_LAN" "$IP_WAN" <<'EOF'
import json, sys
lan, wan = sys.argv[1], sys.argv[2]
print(json.dumps({
  "schema_version": 1,
  "system": {"hostname": "gencore-lab", "timezone": "UTC", "ntp": {"servers": ["pool.ntp.org"]},
             "dns_client": {}, "api": {"https_port": 443}, "logging": {},
             "admin_users": [{"name": "admin", "role": "admin", "password_hash": "secret://admin-password"}]},
  "network": {"interfaces": [{"name": "lan", "description": "LAN (DPDK)", "addresses": [lan + "/24"]},
                             {"name": "wan", "description": "WAN (DPDK)", "addresses": [wan + "/24"]}],
              "static_routes": [], "routing": {}, "dhcp": {}, "dns": {}},
  "policy": {"schema_version": 1,
             "zones": [{"name": "lan", "interfaces": ["lan"]}, {"name": "wan", "interfaces": ["wan"]}],
             "rules": [{"id": "6c1b0f3e-2a4d-4e8f-9b10-1a2b3c4d5e01", "name": "LAN to WAN", "enabled": True,
                        "from": ["lan"], "to": ["wan"], "action": "allow"}],
             "nat_rules": [{"id": "6c1b0f3e-2a4d-4e8f-9b10-1a2b3c4d5e02", "name": "Masquerade", "enabled": True,
                            "type": "snat", "match": {"from_zone": "lan", "to_zone": "wan"},
                            "translate": {"interface": "wan"}}],
             "defaults": {"inter_zone_action": "deny"}},
  "vpn": {}, "security": {"dpi": {}}, "ha": {"mode": "standalone"},
  "telemetry": {"flows": {}, "central": {},
                "retention": {"flows_days": 30, "alerts_days": 90, "captures_days": 7}},
}))
EOF
)
log "committing the lab policy through the agent API"
call PUT /api/v1/config/candidate "$doc" >/dev/null
resp=$(curl -sS -X POST -H "Authorization: Bearer $tok" -H "Content-Type: application/json" --data '{"message":"lab: agent-programmed DPDK data plane"}' -w "\n%{http_code}" "$API/api/v1/config/commit")
code=${resp##*$'\n'}
[ "$code" = 200 ] || die "commit failed (HTTP $code): ${resp%$'\n'*}"
log "committed: ${resp%$'\n'*}"
vppctl show interface address
vppctl show acl-plugin interface | head -20
log "agent owns the data plane: lan=$IP_LAN wan=$IP_WAN (API $API, admin / \$ADMIN_PASSWORD)"
