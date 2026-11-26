"""Prints the Demo A template for Gencore Central: the appliance document Central pushes.

Zones lan (eth1) and wan (eth2); LAN out except SMTP; masquerade behind the WAN address; the LAN
web server published on WAN:80; everything else from the WAN denied (tools/demo/demo-a.sh).
--allow-smtp disables the SMTP block rule (the live-change step of the demo).
--appctl adds application control (ADR-0034): streaming video (NetFlix) blocked by application
above the LAN-to-Internet allow. Only with the gdpi plugin: without it the commit is refused.
--ips makes the LAN-to-Internet inspection inline (ADR-0035): Suricata's drop rules block. Only
with the gsteer plugin: without it the commit is refused.
"""
import json
import sys

allow_smtp = "--allow-smtp" in sys.argv
appctl = "--appctl" in sys.argv
ips = "--ips" in sys.argv
app_rules = [{"id": "0b6f6c8e-6a3b-4b8e-9a51-0d3f0f6a1004", "name": "Block streaming video", "enabled": True,
              "from": ["lan"], "to": ["wan"], "apps": ["streaming"], "action": "deny"}] if appctl else []

doc = {
    "schema_version": 1,
    "system": {
        "hostname": "demo-fw-1", "timezone": "UTC", "ntp": {"servers": ["pool.ntp.org"]}, "dns_client": {},
        "admin_users": [{"name": "admin", "role": "admin", "password_hash": "secret://admin-password"}],
        "api": {"https_port": 443}, "logging": {},
    },
    "network": {
        "interfaces": [
            {"name": "eth1", "description": "LAN", "addresses": ["192.168.10.1/24"]},
            {"name": "eth2", "description": "WAN", "addresses": ["198.51.100.1/24"]},
        ],
        "static_routes": [{"prefix": "0.0.0.0/0", "next_hop": "198.51.100.10", "description": "upstream"}],
        "routing": {}, "dhcp": {}, "dns": {},
    },
    "policy": {
        "schema_version": 1,
        "zones": [{"name": "lan", "interfaces": ["eth1"]}, {"name": "wan", "interfaces": ["eth2"]}],
        "address_objects": [
            {"name": "lan-web", "type": "prefix", "values": ["192.168.10.10/32"]},
            {"name": "wan-ip", "type": "prefix", "values": ["198.51.100.1/32"]},
        ],
        "service_objects": [
            {"name": "smtp", "protocol": "tcp", "ports": "25"},
            {"name": "http", "protocol": "tcp", "ports": "80"},
        ],
        **({"app_objects": [{"name": "streaming", "description": "Video streaming services", "apps": ["NetFlix"]}]} if appctl else {}),
        "rules": app_rules + [
            {"id": "0b6f6c8e-6a3b-4b8e-9a51-0d3f0f6a1001", "name": "Block outbound SMTP", "enabled": not allow_smtp,
             "from": ["lan"], "to": ["wan"], "services": ["smtp"], "action": "deny"},
            {"id": "0b6f6c8e-6a3b-4b8e-9a51-0d3f0f6a1002", "name": "LAN to Internet", "enabled": True,
             "from": ["lan"], "to": ["wan"], "action": "allow", "ips_profile": "detect"},
            {"id": "0b6f6c8e-6a3b-4b8e-9a51-0d3f0f6a1003", "name": "Published web server", "enabled": True,
             "from": ["wan"], "to": ["lan"], "dst": ["lan-web"], "services": ["http"], "action": "allow"},
        ],
        "nat_rules": [
            {"id": "0b6f6c8e-6a3b-4b8e-9a51-0d3f0f6a2001", "name": "Masquerade", "enabled": True, "type": "snat",
             "match": {"from_zone": "lan", "to_zone": "wan"}, "translate": {"interface": "eth2"}},
            {"id": "0b6f6c8e-6a3b-4b8e-9a51-0d3f0f6a2002", "name": "Web port forward", "enabled": True, "type": "dnat",
             "match": {"from_zone": "wan", "dst": "wan-ip", "service": "http"}, "translate": {"address": "192.168.10.10"}},
        ],
        "defaults": {"inter_zone_action": "deny"},
    },
    "vpn": {}, "ha": {"mode": "standalone"},
    # Stage 1: LAN to Internet traffic goes to Suricata, as a copy that it only inspects (ids,
    # ADR-0033) or inline through gsteer, where its drop rules block (ips, ADR-0035).
    "security": {"dpi": {}, "ips_profiles": [{"name": "detect", "mode": "ips" if ips else "ids"}]},
    "telemetry": {"flows": {}, "central": {}, "retention": {"flows_days": 30, "alerts_days": 90, "captures_days": 7}},
}
print(json.dumps({"name": "demo-a-edge", "document": doc, "defaults": {}}))
