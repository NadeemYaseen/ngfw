#!/usr/bin/env bash
# Runs on the appliance VM after appliance.sh: hands VPP to gencore-agent (AGT-03 renderer) instead
# of the static /etc/vpp/lab.vpp, then commits a lab policy through the agent's own API:
#   zones lan (lan) and wan (wan), LAN -> WAN allowed, masquerade behind the WAN address,
#   everything else denied by default; with gdpi, Wikipedia blocked by application (ADR-0034).
# The DPDK ports keep the names startup.conf gives them (lan, wan); the agent maps its logical
# interfaces to them as `device` ports. Same packets as the static config, so smoke-test.sh applies.
#
# Inputs (copied by lab.sh agent): /tmp/gencore-agent (linux/amd64 binary); optionally
# /tmp/gencore-debs/*.deb (gencore-libndpi, gencore-vpp-plugin-gdpi, gencore-suricata) and
# /tmp/gencore-lab.rules. With the gdpi plugin VPP classifies applications (ADR-0032); with
# gencore-suricata the agent's renderers are on and the policy inspects LAN traffic in IDS mode
# (ADR-0033): the agent renders Suricata's configuration and starts its unit.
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

# --- optional Gencore packages: DPI plugin, IDS engine ---
if ls /tmp/gencore-debs/*.deb >/dev/null 2>&1; then
  log "installing $(ls /tmp/gencore-debs/*.deb | xargs -n1 basename | tr '\n' ' ')"
  # --reinstall: a rebuilt package keeps its version, and apt would skip it.
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --reinstall /tmp/gencore-debs/*.deb >/dev/null 2>&1 ||
    die "installing the Gencore packages failed"
fi
GDPI=0; IDS=0; GSTEER=0
dpkg -s gencore-vpp-plugin-gdpi >/dev/null 2>&1 && GDPI=1
dpkg -s gencore-vpp-plugin-gsteer >/dev/null 2>&1 && GSTEER=1
GFW=0; GSHAPE=0
dpkg -s gencore-vpp-plugin-gfw >/dev/null 2>&1 && GFW=1
dpkg -s gencore-vpp-plugin-gshape >/dev/null 2>&1 && GSHAPE=1
dpkg -s gencore-suricata >/dev/null 2>&1 && IDS=1
if [ "$IDS" = 1 ]; then
  install -d -m 0755 /var/lib/gencore/suricata/rules
  [ -f /tmp/gencore-lab.rules ] && install -m 0644 /tmp/gencore-lab.rules /var/lib/gencore/suricata/rules/local.rules
fi

# --- VPP: the renderer's plugins, linux-cp into netns "dataplane", no static startup config ---
conf=/etc/vpp/startup.conf
sed -i '/^  startup-config /d' "$conf"
python3 -I - "$conf" "$GDPI" "$GSTEER" "$GFW" "$GSHAPE" <<'EOF'
import re, sys
p, gdpi, gsteer, gfw, gshape = sys.argv[1], sys.argv[2] == "1", sys.argv[3] == "1", sys.argv[4] == "1", sys.argv[5] == "1"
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
  plugin wireguard_plugin.so { enable }
  plugin urpf_plugin.so { enable }
  plugin policer_plugin.so { enable }
  plugin ikev2_plugin.so { enable }
  plugin ipip_plugin.so { enable }
  plugin mss_clamp_plugin.so { enable }
  plugin lacp_plugin.so { enable }
""" + ("  plugin gfw_plugin.so { enable }\n" if gfw else "") + \
    ("  plugin gdpi_plugin.so { enable }\n" if gdpi else "") + \
    ("  plugin gshape_plugin.so { enable }\n" if gshape else "") + \
    ("  plugin gsteer_plugin.so { enable }\n  plugin memif_plugin.so { enable }\n" if gsteer else "") + "}"
s = re.sub(r"plugins \{.*?\n\}", plugins, s, count=1, flags=re.S)
if "linux-cp {" not in s:
    s += "\nlinux-cp { default netns dataplane lcp-sync }\n"
open(p, "w").write(s)
EOF
# linux-cp creates its host interfaces in this namespace; it must exist before VPP starts.
mkdir -p /etc/systemd/system/vpp.service.d
cat > /etc/systemd/system/vpp.service.d/10-gencore-netns.conf <<'EOF'
[Service]
# The data plane is the last process the OOM killer picks (ADR-0058).
OOMScoreAdjust=-900
ExecStartPre=-/usr/bin/ip netns add dataplane
ExecStartPre=/usr/bin/ip netns exec dataplane ip link set lo up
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
                 "flows": { "active": "10s", "passive": "15s" },
                 "ips": { "transport": "${IPS_TRANSPORT:-tap}", "worker_cpus": [${IPS_CPUS:-0, 3}] } },
  "renderers": { "enabled": $([ "$IDS" = 1 ] && echo true || echo false) },
  "telemetry": { "eve_socket": "$([ "$IDS" = 1 ] && echo "$STATE/eve.sock")" },
  "updates": { "disabled": true } }
EOF
printf '%s\n' "$ADMIN_PASSWORD" > /etc/gencore/admin.password
chmod 600 /etc/gencore/admin.password
gencore-agent set-password -config /etc/gencore/agent.json -password-file /etc/gencore/admin.password admin >/dev/null

cat > /etc/systemd/system/gencore-agent.service <<'EOF'
[Unit]
Description=Gencore appliance agent
After=vpp.service
# Wants, not Requires: a VPP restart must not restart the agent (QA-05).
Wants=vpp.service

[Service]
ExecStart=/usr/local/bin/gencore-agent -config /etc/gencore/agent.json
Restart=on-failure
# A helper killed by the OOM killer (suricata -T, ADR-0037 lab finding) must not stop the agent.
OOMPolicy=continue
# The control plane must not starve the data plane (ADR-0058): a leak gets the agent killed and
# restarted, not VPP's workers stalled. Its helpers (suricata -T) share this budget.
MemoryMax=40%

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/gencore-capd.service <<'EOF'
[Unit]
Description=Gencore packet capture writer (ADR-0060)
After=vpp.service

[Service]
ExecStart=/usr/local/bin/gencore-agent capd -config /etc/gencore/agent.json
Restart=always
RestartSec=2
# Writing captures must not compete with the data plane or the agent (ADR-0060 §5).
MemoryMax=256M
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now gencore-agent >/dev/null 2>&1
systemctl enable --now gencore-capd >/dev/null 2>&1
for _ in $(seq 30); do curl -sf http://127.0.0.1:9090/healthz >/dev/null && break; sleep 1; done
curl -sf http://127.0.0.1:9090/healthz >/dev/null || die "agent not healthy; journalctl -u gencore-agent"

# --- commit the lab policy through the agent API ---
tok=$(curl -sf -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" "$API/api/v1/auth/login" |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["token"])')
call() { curl -sS -f -X "$1" -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' ${3:+--data "$3"} "$API$2"; }

doc=$(python3 -I - "$IP_LAN" "$IP_WAN" "$IDS" "$GDPI" "$GSTEER" "$([ "${LAB_NO_ET:-0}" = 1 ] && echo 0 || echo 1)" <<'EOF'
import json, sys
lan, wan, ids, gdpi, gsteer = sys.argv[1], sys.argv[2], sys.argv[3] == "1", sys.argv[4] == "1", sys.argv[5] == "1"
et = sys.argv[6] == "1"
# With gdpi, application control (ADR-0034): Wikipedia is blocked above the LAN-to-WAN allow.
app_rules = [{"id": "6c1b0f3e-2a4d-4e8f-9b10-1a2b3c4d5e03", "name": "Block Wikipedia", "enabled": True,
              "from": ["lan"], "to": ["wan"], "apps": ["wikipedia"], "action": "deny"}] if gdpi else []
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
             **({"app_objects": [{"name": "wikipedia", "apps": ["Wikipedia"]}]} if gdpi else {}),
             # Per-rule inspection (ADR-0038): TCP 8081 is allowed by a rule without an IPS profile.
             "service_objects": [{"name": "http-8081", "protocol": "tcp", "ports": "8081"}],
             "rules": app_rules + [{"id": "6c1b0f3e-2a4d-4e8f-9b10-1a2b3c4d5e04", "name": "LAN to WAN 8081 (not inspected)", "enabled": True,
                        "from": ["lan"], "to": ["wan"], "services": ["http-8081"], "action": "allow"},
                       {"id": "6c1b0f3e-2a4d-4e8f-9b10-1a2b3c4d5e01", "name": "LAN to WAN", "enabled": True,
                        "from": ["lan"], "to": ["wan"], "action": "allow",
                        **({"ips_profile": "detect"} if ids else {})}],
             "nat_rules": [{"id": "6c1b0f3e-2a4d-4e8f-9b10-1a2b3c4d5e02", "name": "Masquerade", "enabled": True,
                            "type": "snat", "match": {"from_zone": "lan", "to_zone": "wan"},
                            "translate": {"interface": "wan"}}],
             "defaults": {"inter_zone_action": "deny"}},
  "vpn": {}, "ha": {"mode": "standalone"},
  "security": {"dpi": {}, **({"ips_profiles": [{"name": "detect", "mode": "ips" if gsteer else "ids", **({"drop_on_severity": 1} if gsteer else {})}],
                                       # ET Open through the ruleset manager (ADR-0037); LAB_NO_ET=1 leaves it out
                                       **({"feeds": [{"name": "et-open", "type": "suricata-rules",
                                                      "url": "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"}]} if et else {})}
                                    if ids else {})},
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
if [ "$IDS" = 1 ]; then
  for _ in $(seq 30); do systemctl is-active -q gencore-suricata && break; sleep 1; done
  systemctl is-active -q gencore-suricata || die "the agent did not start gencore-suricata; journalctl -u gencore-suricata"
  log "IDS: gencore-suricata started by the agent on the VPP mirror ($(vppctl show interface span | tail -n +2 | wc -l) interface(s) mirrored)"
fi
log "agent owns the data plane: lan=$IP_LAN wan=$IP_WAN (API $API, admin / \$ADMIN_PASSWORD)"
