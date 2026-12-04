#!/usr/bin/env python3
"""Soak-test report (PERF-05): reads the appliance samples (sample.py) and the load generator's
interval reports (churn load), prints a Markdown report and exits non-zero on a failure.

    report.py samples.jsonl load.jsonl [--warmup-min 30] [--max-error-rate 0.0001]

Failures:
- a crash or restart: a service's main PID changed, systemd counted a restart, or a service
  that ran stopped;
- the appliance not ready for two samples in a row after the warm-up;
- connection errors above --max-error-rate of all attempts;
- a leak: after the warm-up, a series' mean over the last quarter of the run exceeds its mean
  over the first quarter by more than the series' tolerance (memory 10 %, counts such as fds,
  threads and goroutines 20 % and at least 5). Sessions and buffers are load-driven and checked
  the same way: under steady load they must level off.

A run shorter than two hours after the warm-up cannot show a leak; the report says so instead.
"""
import argparse
import json
import sys
from datetime import datetime

# Series checked for growth: (path, tolerance as a fraction, minimum absolute growth).
SERIES = [
    ("vpp.heap_used", 0.10, 8 << 20),
    ("vpp.buffers_used", 0.20, 512),
    ("vpp.nat_sessions", 0.20, 1000),
    ("vpp.acl_sessions", 0.20, 1000),
    ("agent.go_heap_inuse", 0.10, 16 << 20),
    ("agent.goroutines", 0.20, 5),
    ("system.state_dir", 0.20, 64 << 20),
]
UNIT_SERIES = [("rss", 0.10, 16 << 20), ("fds", 0.20, 5), ("threads", 0.20, 5)]
CRITICAL = ("vpp", "gencore-agent", "gencore-suricata")


def ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").timestamp()


def read_jsonl(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass  # a line cut by a crash of the writer
    return out


def get(rec, path):
    for k in path.split("."):
        if not isinstance(rec, dict) or k not in rec:
            return None
        rec = rec[k]
    return rec


def human(v, path):
    if any(w in path for w in ("heap", "rss", "state_dir", "mem")):
        return "%.1f MiB" % (v / (1 << 20))
    return "%.0f" % v


def growth(points, tol, min_abs):
    """points: [(t, v)] after the warm-up, one process lifetime. Returns (first, last,
    per_day_slope, leak) or None when too short."""
    if len(points) < 8 or points[-1][0] - points[0][0] < 2 * 3600:
        return None
    q = max(2, len(points) // 4)
    first = sum(v for _, v in points[:q]) / q
    last = sum(v for _, v in points[-q:]) / q
    n = len(points)
    mt = sum(t for t, _ in points) / n
    mv = sum(v for _, v in points) / n
    den = sum((t - mt) ** 2 for t, _ in points) or 1
    slope = sum((t - mt) * (v - mv) for t, v in points) / den * 86400
    leak = last - first > max(min_abs, tol * abs(first)) and slope > 0
    return first, last, slope, leak


def segments(samples, unit_name, start):
    """Splits a unit's samples into process lifetimes (a restart resets its memory)."""
    segs, cur, pid = [], [], None
    for s in samples:
        u = get(s, "units." + unit_name)
        if not u:
            continue
        if pid is not None and u["pid"] != pid:
            segs.append(cur)
            cur = []
        pid = u["pid"]
        if s["_t"] >= start:
            cur.append(s)
    segs.append(cur)
    return [x for x in segs if x]


def analyse(samples, loads, warmup_min=30, max_error_rate=0.0001):
    """Returns (failures, lines of the report)."""
    fails, out = [], []
    if not samples:
        return ["no samples"], ["No samples."]
    for s in samples:
        s["_t"] = ts(s["ts"])
    t0, t1 = samples[0]["_t"], samples[-1]["_t"]
    hours = (t1 - t0) / 3600
    warm_end = t0 + max(warmup_min * 60, 0.1 * (t1 - t0) if hours > 24 else 0)
    out.append("Run: %s to %s (%.1f h, %d samples); warm-up excluded from the leak check: %.0f min."
               % (samples[0]["ts"], samples[-1]["ts"], hours, len(samples), (warm_end - t0) / 60))

    # Crashes and restarts.
    out.append("\n## Crashes and restarts\n")
    events = []
    seen = {}
    for s in samples:
        for name in set(seen) | set(s.get("units", {})):
            u = s["units"].get(name)
            prev = seen.get(name)
            if prev and not u and name in CRITICAL:
                events.append("%s: %s stopped" % (s["ts"], name))
            elif prev and u and (u["pid"] != prev["pid"] or u["restarts"] > prev["restarts"]):
                events.append("%s: %s restarted (pid %d -> %d, systemd restarts %d -> %d)"
                              % (s["ts"], name, prev["pid"], u["pid"], prev["restarts"], u["restarts"]))
            if u:
                seen[name] = u
            elif name in seen and name in CRITICAL:
                seen.pop(name)
    for name in CRITICAL:
        if name not in samples[0].get("units", {}):
            events.append("%s was not running at the start" % name)
    out += ["- " + e for e in events] or ["None."]
    fails += ["crash/restart: " + e for e in events]

    # Readiness.
    out.append("\n## Readiness\n")
    bad, run_len, worst, stretches = 0, 0, 0, []
    for s in samples:
        if s["_t"] < warm_end:
            continue
        if get(s, "agent.ready") is False:
            bad += 1
            run_len += 1
            if run_len == 2:
                stretches.append("%s (%s)" % (s["ts"], ", ".join(get(s, "agent.not_ready") or [])))
            worst = max(worst, run_len)
        else:
            run_len = 0
    out.append("Not-ready samples after the warm-up: %d; longest stretch: %d." % (bad, worst))
    if worst >= 2:
        fails.append("not ready for %d samples in a row (first at %s)" % (worst, stretches[0]))
        out += ["- not ready from " + x for x in stretches[:10]]

    # Load.
    out.append("\n## Load (connection churn)\n")
    ok = sum(l.get(k, 0) for l in loads for k in ("tcp_ok", "tcp_reset", "udp_ok", "long_ok"))
    errs = {}
    for l in loads:
        for k, v in (l.get("errors") or {}).items():
            errs[k] = errs.get(k, 0) + v
    nerr = sum(errs.values())
    skipped = sum(l.get("skipped", 0) for l in loads)
    total = ok + nerr
    rate = nerr / total if total else 0
    tcp = sum(l.get("tcp_ok", 0) + l.get("tcp_reset", 0) for l in loads)
    udp = sum(l.get("udp_ok", 0) for l in loads)
    p99 = sorted(l.get("p99_ms", 0) for l in loads)
    out.append("Successful: %d short TCP connections (%d with a reset), %d UDP flows, %d requests on "
               "long-lived connections (%d reconnects). Errors: %d (%.4f %%). Not started (too many "
               "in flight): %d. p99 latency per interval: median %.1f ms, worst %.1f ms."
               % (tcp, sum(l.get("tcp_reset", 0) for l in loads), udp, sum(l.get("long_ok", 0) for l in loads),
                  sum(l.get("long_renew", 0) for l in loads), nerr, 100 * rate, skipped,
                  p99[len(p99) // 2] if p99 else 0, p99[-1] if p99 else 0))
    for k, v in sorted(errs.items(), key=lambda x: -x[1]):
        out.append("- %s: %d" % (k, v))
    if not loads:
        fails.append("no load reports")
    elif rate > max_error_rate:
        fails.append("connection errors %.4f %% (limit %.4f %%)" % (100 * rate, 100 * max_error_rate))
    if skipped:
        fails.append("%d connections not started: the generator or the appliance fell behind" % skipped)

    # Leaks.
    out.append("\n## Memory and resource growth (after the warm-up)\n")
    out.append("| Series | First quarter | Last quarter | Trend per day | Verdict |")
    out.append("|---|---|---|---|---|")
    checked = 0

    def row(label, points, path, tol, min_abs):
        nonlocal checked
        g = growth(points, tol, min_abs)
        if g is None:
            out.append("| %s | | | | too short to judge |" % label)
            return
        checked += 1
        first, last, slope, leak = g
        out.append("| %s | %s | %s | %s%s | %s |" % (label, human(first, path), human(last, path),
                                                     "+" if slope >= 0 else "-", human(abs(slope), path),
                                                     "**growing**" if leak else "stable"))
        if leak:
            fails.append("%s grows: %s -> %s" % (label, human(first, path), human(last, path)))

    for path, tol, min_abs in SERIES:
        unit_name = "gencore-agent" if path.startswith("agent.") else "vpp" if path.startswith("vpp.") else None
        segs = segments(samples, unit_name, warm_end) if unit_name else [[s for s in samples if s["_t"] >= warm_end]]
        for i, seg in enumerate(segs):
            pts = [(s["_t"], get(s, path)) for s in seg if get(s, path) is not None]
            if pts:
                row(path + (" (process %d)" % (i + 1) if len(segs) > 1 else ""), pts, path, tol, min_abs)
    units = sorted({u for s in samples for u in s.get("units", {})})
    for name in units:
        segs = segments(samples, name, warm_end)
        for field, tol, min_abs in UNIT_SERIES:
            for i, seg in enumerate(segs):
                path = "units.%s.%s" % (name, field)
                pts = [(s["_t"], get(s, path)) for s in seg if get(s, path) is not None]
                if pts:
                    row("%s %s" % (name, field) + (" (process %d)" % (i + 1) if len(segs) > 1 else ""),
                        pts, field, tol, min_abs)
    if checked == 0:
        out.append("\nThe run is too short after the warm-up to judge growth (needs 2 h).")
    out.insert(0, "# Soak report: %s\n" % ("PASSED" if not fails else "FAILED"))
    if fails:
        out.append("\n## Failures\n")
        out += ["- " + f for f in fails]
    return fails, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("samples")
    ap.add_argument("load")
    ap.add_argument("--warmup-min", type=float, default=30)
    ap.add_argument("--max-error-rate", type=float, default=0.0001)
    a = ap.parse_args()
    fails, out = analyse(read_jsonl(a.samples), read_jsonl(a.load), a.warmup_min, a.max_error_rate)
    print("\n".join(out))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
