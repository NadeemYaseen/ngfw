#!/usr/bin/env python3
"""Soak-test sampler (PERF-05): runs on the appliance as root and appends one JSON line per
interval with what a leak or a crash shows up in.

    sample.py [-interval 60] [-out /var/tmp/gencore-soak/samples.jsonl]

Per sample:
- services: main PID, restarts (systemd NRestarts), RSS, open fds, threads of VPP, the agent,
  Suricata and the services the agent runs (Kea, Unbound, FRR) when they run;
- VPP: main heap used, buffers in use, NAT sessions, ACL sessions;
- agent: Go heap in use and goroutines (from its /metrics), readiness and failing checks;
- system: memory available, disk used on / and the agent's state directory size.

A value that cannot be read is left out rather than guessed; the report treats a missing
series as unmeasured.
"""
import argparse
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request

UNITS = ["vpp", "gencore-agent", "gencore-suricata", "kea-dhcp4-server", "unbound", "frr"]
SIZE = {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def size(text):
    m = re.fullmatch(r"([\d.]+)([kmgKMG]?)", text.strip())
    return int(float(m.group(1)) * SIZE[m.group(2).lower()]) if m else None


def unit(name):
    out = run("systemctl", "show", "-p", "MainPID,NRestarts,ActiveState", name)
    props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    pid = int(props.get("MainPID", "0") or 0)
    if props.get("ActiveState") != "active" or pid == 0:
        return None
    rec = {"pid": pid, "restarts": int(props.get("NRestarts", "0") or 0)}
    try:
        status = open(f"/proc/{pid}/status").read()
        rec["rss"] = int(re.search(r"VmRSS:\s+(\d+)", status).group(1)) * 1024
        rec["threads"] = int(re.search(r"Threads:\s+(\d+)", status).group(1))
        rec["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
    except (OSError, AttributeError):
        pass
    return rec


def vpp():
    rec = {}
    m = re.search(r"used:\s*([\d.]+[kmgKMG]?)", run("vppctl", "show", "memory", "main-heap"))
    if m:
        rec["heap_used"] = size(m.group(1))
    used = None
    for line in run("vppctl", "show", "buffers").splitlines():
        f = line.split()
        if len(f) >= 9 and f[-1].isdigit() and f[1].isdigit():
            used = (used or 0) + int(f[-1])
    if used is not None:
        rec["buffers_used"] = used
    m = re.search(r"total sessions:\s*(\d+)", run("vppctl", "show", "nat44", "summary"))
    if m:
        rec["nat_sessions"] = int(m.group(1))
    m = re.search(r"Sessions active: add (\d+) - deact (\d+)", run("vppctl", "show", "acl-plugin", "sessions"))
    if m:
        rec["acl_sessions"] = int(m.group(1)) - int(m.group(2))
    return rec


def agent():
    rec = {}
    try:
        text = urllib.request.urlopen("http://127.0.0.1:9090/metrics", timeout=10).read().decode()
        for key, name in (("go_heap_inuse", "go_memstats_heap_inuse_bytes"), ("goroutines", "go_goroutines")):
            m = re.search(rf"^{name} ([\d.e+]+)$", text, re.M)
            if m:
                rec[key] = int(float(m.group(1)))
    except OSError:
        pass
    try:
        body = urllib.request.urlopen("http://127.0.0.1:9090/readyz", timeout=10).read()
    except urllib.error.HTTPError as e:  # 503 when not ready, with the same body
        body = e.read()
    except OSError:
        body = b""
    try:
        d = json.loads(body)
        rec["ready"] = d.get("status") == "ready"
        rec["not_ready"] = [c["name"] for c in d.get("checks", []) if not c.get("ok")]
    except ValueError:
        rec["ready"] = False
        rec["not_ready"] = ["unreachable"]
    return rec


def system():
    rec = {}
    mem = open("/proc/meminfo").read()
    rec["mem_available"] = int(re.search(r"MemAvailable:\s+(\d+)", mem).group(1)) * 1024
    st = os.statvfs("/")
    rec["root_used"] = (st.f_blocks - st.f_bfree) * st.f_frsize
    out = run("du", "-sb", "/var/lib/gencore-agent")
    if out.split():
        rec["state_dir"] = int(out.split()[0])
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-interval", type=float, default=60)
    ap.add_argument("-out", default="/var/tmp/gencore-soak/samples.jsonl")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    while True:
        start = time.time()
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "units": {}}
        for u in UNITS:
            r = unit(u)
            if r:
                rec["units"][u] = r
        rec["vpp"] = vpp()
        rec["agent"] = agent()
        rec["system"] = system()
        with open(a.out, "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        time.sleep(max(1, a.interval - (time.time() - start)))


if __name__ == "__main__":
    main()
