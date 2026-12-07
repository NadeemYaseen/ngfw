#!/usr/bin/env python3
"""Soak-test sampler (PERF-05): runs on the appliance as root and appends one JSON line per
interval with what a leak or a crash shows up in.

    sample.py [-interval 60] [-out /var/tmp/gencore-soak/samples.jsonl]

Per sample:
- services: main PID, restarts (systemd NRestarts), RSS, open fds, threads, CPU seconds of VPP, the agent,
  Suricata and the services the agent runs (Kea, Unbound, FRR) when they run;
- VPP (stats segment): main heap used, buffers in use, NAT sessions, gsteer's late-verdict
  drops and echoes (counters); ACL sessions once an hour (CLI);
- agent: Go heap in use and goroutines (from its /metrics), readiness and failing checks;
- system: memory available, disk used on / and the agent's state directory size;
- pressure: Linux's stall totals (PSI) for CPU, memory and I/O, reclaim and compaction stalls;
- Suricata's packet threads: CPU and run-queue wait seconds, involuntary context switches.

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
        stat = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        rec["cpu_s"] = round((int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"), 2)
    except (OSError, AttributeError):
        pass
    return rec


STATS = {
    "heap_used": "/mem/main heap/used",
    "buffers_used": "/buffer-pools/default-numa-0/used",
    "nat_sessions": "/nat44-ed/total-sessions",
    "gsteer_late_drops": "/err/gsteer-timer/dropped",
    "gsteer_echoes": "/err/gsteer-return/echo",
}


def vpp(n):
    """VPP's counters from its stats segment, which is read without stopping the workers: a CLI
    command takes the worker barrier, and the 2026-12-05 soak saw connection timeouts from it.
    ACL sessions exist only as a CLI command: read once an hour (every 60th sample)."""
    rec = {}
    out = run("vpp_get_stats", "dump", *STATS.values())
    for key, name in STATS.items():
        total, seen = 0, False
        for line in out.splitlines():
            if not line.endswith(" " + name):
                continue
            m = re.match(r"(?:\[\d+ @ \d+\]: )?([\d.]+)", line)
            if m:
                total, seen = total + int(float(m.group(1))), True
        if seen:
            rec[key] = total
    if n % 60 == 0:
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


VMSTAT = ("allocstall_normal", "allocstall_movable", "compact_stall", "pgmajfault", "thp_fault_alloc")


def pressure():
    """Linux's stall accounting (PSI): microseconds some task waited for CPU, memory or I/O, and
    the reclaim and compaction stalls behind memory waits. Cumulative counters."""
    rec = {}
    for res in ("cpu", "memory", "io"):
        try:
            for line in open(f"/proc/pressure/{res}"):
                kind, rest = line.split(" ", 1)
                rec[f"{res}_{kind}_us"] = int(re.search(r"total=(\d+)", rest).group(1))
        except (OSError, AttributeError):
            pass
    try:
        for line in open("/proc/vmstat"):
            k, v = line.split()
            if k in VMSTAT:
                rec[k] = int(v)
    except OSError:
        pass
    return rec


def suricata_workers(pid):
    """Per Suricata packet thread (W#...): CPU seconds, seconds waiting on the run queue (ready
    but not running: the delay behind a late verdict), involuntary context switches."""
    rec = {}
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            base = f"/proc/{pid}/task/{tid}"
            comm = open(f"{base}/comm").read().strip()
            if not comm.startswith("W#"):
                continue
            run_ns, wait_ns, _ = (int(x) for x in open(f"{base}/schedstat").read().split())
            nv = int(re.search(r"nonvoluntary_ctxt_switches:\s+(\d+)", open(f"{base}/status").read()).group(1))
            rec[comm] = {"cpu_s": round(run_ns / 1e9, 3), "wait_s": round(wait_ns / 1e9, 3), "nvcsw": nv}
    except (OSError, AttributeError, ValueError):
        pass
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
    n = 0
    while True:
        start = time.time()
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "units": {}}
        for u in UNITS:
            r = unit(u)
            if r:
                rec["units"][u] = r
        rec["vpp"] = vpp(n)
        n += 1
        rec["agent"] = agent()
        rec["system"] = system()
        rec["pressure"] = pressure()
        sur = rec["units"].get("gencore-suricata")
        if sur:
            rec["suricata_workers"] = suricata_workers(sur["pid"])
        with open(a.out, "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        time.sleep(max(1, a.interval - (time.time() - start)))


if __name__ == "__main__":
    main()
