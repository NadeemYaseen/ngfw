#!/usr/bin/env python3
"""Helpers of the chaos suite (QA-05), called by chaos.sh. Lab tooling only (stdlib).

    chaoslib.py config <running.json> <out.json> [--fail-closed]
        The chaos configuration: the running one plus what makes every service run (DHCP
        server and resolver on lan, a WAN link monitor) and an inline IPS rule for ICMP to the
        server's first address, so the inspected probe crosses Suricata.
    chaoslib.py confighash <running.json>
        sha256 of the running document's "config" (canonical JSON): "no lost configuration".
    chaoslib.py ping <ping -D log> <t0> [interval]
        Loss and the longest outage of a `ping -D -i <interval>` log around t0, as JSON.
    chaoslib.py window <observe.jsonl> <t0> <t1>
        What the appliance reported between t0 and t1 (health transitions, events, stream
        drops), with times relative to t0, as JSON.
"""
import hashlib
import json
import re
import sys
import uuid


def cmd_config(src, dst, *flags):
    doc = json.load(open(src))
    c = doc.get("config", doc)
    for k in ("metadata",):
        c.pop(k, None)
    net, pol, sec = c["network"], c["policy"], c.setdefault("security", {})
    net["dhcp"] = {"server": {"subnets": [{"interface": "lan", "subnet": "10.1.0.0/24",
                                           "pools": ["10.1.0.100-10.1.0.120"], "lease_time": "1h"}]}}
    net["dns"] = {"resolver": {"listen_interfaces": ["lan"]}}
    wan = [i for i in net["interfaces"] if i["name"] == "wan"][0]
    gw = next((r["next_hop"] for r in net.get("static_routes", []) if r.get("prefix") == "0.0.0.0/0"), None)
    net["multi_wan"] = {"links": [{"name": "isp1", "interface": wan["name"], "gateway": gw,
                                   "monitor": {"targets": [gw], "interval_ms": 500}}]}
    # The link routes the Internet now (net.wan_default_route).
    net["static_routes"] = [r for r in net.get("static_routes", []) if r.get("prefix") != "0.0.0.0/0"]
    sec.setdefault("ips_profiles", [])
    if not any(p["name"] == "chaos-prevent" for p in sec["ips_profiles"]):
        sec["ips_profiles"].append({"name": "chaos-prevent", "mode": "ips", "drop_on_severity": 1})
    sec["ips_fail_closed"] = "--fail-closed" in flags
    pol.setdefault("address_objects", [])
    if not any(o["name"] == "chaos-server" for o in pol["address_objects"]):
        pol["address_objects"].append({"name": "chaos-server", "type": "prefix", "values": [gw + "/32"]})
    pol.setdefault("service_objects", [])
    if not any(o["name"] == "chaos-icmp" for o in pol["service_objects"]):
        pol["service_objects"].append({"name": "chaos-icmp", "protocol": "icmp"})
    pol["rules"] = [r for r in pol["rules"] if not r["name"].startswith("chaos ")]
    pol["rules"].insert(0, {"id": str(uuid.uuid4()), "name": "chaos inline icmp", "enabled": True,
                            "from": ["lan"], "to": ["wan"], "dst": ["chaos-server"], "services": ["chaos-icmp"],
                            "action": "allow", "ips_profile": "chaos-prevent"})
    json.dump(c, open(dst, "w"))


def canon(c):
    c = dict(c)
    c.pop("metadata", None)
    return hashlib.sha256(json.dumps(c, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def cmd_confighash(src):
    doc = json.load(open(src))
    print(canon(doc.get("config", doc)))


PING = re.compile(r"^\[(\d+\.\d+)\].*icmp_seq=(\d+)")


def cmd_ping(log, t0, interval="0.2"):
    """Outages are gaps between consecutive replies (by their receive time): ping slows down
    while the next hop does not answer ARP, so missing sequence numbers undercount them."""
    t0, iv = float(t0), float(interval)
    seen = {}
    sent = 0
    for line in open(log, errors="replace"):
        m = PING.match(line)
        if m and "bytes from" in line:
            seen[int(m.group(2))] = float(m.group(1))
        m = re.search(r"(\d+) packets transmitted", line)
        if m:
            sent = int(m.group(1))
    if not seen:
        print(json.dumps({"received": 0, "error": "no replies", "down_at_end": True}))
        return
    times = sorted(seen.values())
    gaps = [(b - a, a, b) for a, b in zip(times, times[1:])]
    gap, start, end = max(gaps) if gaps else (iv, times[0], times[0])
    # A gap of one interval is no outage.
    outage = max(0.0, gap - iv)
    last_seq = max(seen)
    sent = max(sent, last_seq - min(seen) + 1)
    out = {"sent": sent, "received": len(seen), "lost": max(0, sent - len(seen)),
           "longest_outage_s": round(outage, 1),
           # Still down at the end: the last reply is more than 2 s before the last one sent.
           "down_at_end": sent - 1 - (last_seq - min(seen)) > 10}
    if outage > 0:
        out["outage_starts_s"] = round(start - t0, 1)
        out["outage_ends_s"] = round(end - t0, 1)
        out["outage_s_exact"] = round(gap, 2)
    print(json.dumps(out))


def cmd_window(path, t0, t1):
    t0, t1 = float(t0), float(t1)
    health, events, ws = [], [], []
    last_health = None
    for line in open(path):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r["src"] == "health" and r["t"] < t0:
            last_health = r
        if not t0 <= r["t"] <= t1:
            continue
        dt = round(r["t"] - t0, 1)
        if r["src"] == "health":
            fail = ",".join(f["name"] for f in r.get("failing", []))
            health.append({"at": dt, "status": r["status"], "failing": fail,
                           "errors": [f["error"][:160] for f in r.get("failing", [])]})
        elif r["src"] == "event":
            d = r.get("data")
            events.append({"at": dt, "type": r.get("type"), "data": json.dumps(d)[:200] if d is not None else ""})
        elif r["src"] == "ws":
            ws.append({"at": dt, "state": r["state"]})
    out = {"health_before": last_health["status"] if last_health else None, "health": health,
           "events": events, "stream": ws}
    bad = [h for h in health if h["status"] != "ready"]
    if bad:
        out["first_not_ready_s"] = bad[0]["at"]
        later = [h for h in health if h["at"] >= bad[0]["at"] and h["status"] == "ready"]
        if later:
            out["ready_again_s"] = later[-1]["at"] if health[-1]["status"] == "ready" else None
    out["ends_ready"] = (health[-1]["status"] == "ready") if health else (out["health_before"] == "ready")
    print(json.dumps(out))


cmds = {"config": cmd_config, "confighash": cmd_confighash, "ping": cmd_ping, "window": cmd_window}
cmds[sys.argv[1]](*sys.argv[2:])
