#!/usr/bin/env python3
"""Late IPS verdicts against what ran at the time (PERF-05): per sample interval, gsteer's
late-verdict drops beside the deltas of the other per-minute counters, and how strongly each
moves with them.

    late_verdicts.py samples.jsonl [load.jsonl]

Prints the minutes with late drops (and as many quiet minutes for comparison), then for each
counter its mean in minutes with and without late drops and its rank correlation with them.
A cause shows up as a counter that is much higher in the late minutes.
"""
import json
import sys


def flat(prefix, d, out):
    for k, v in d.items():
        key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            flat(key, v, out)
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            out[key] = v
    return out


# Cumulative counters, compared as per-interval deltas; everything else as a level.
CUMULATIVE = ("cpu_s", "wait_s", "nvcsw", "_us", "gsteer_", "allocstall", "compact_stall", "pgmajfault", "thp_fault")


def rank(xs):
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    r = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            r[order[k]] = (i + j) / 2
        i = j + 1
    return r


def spearman(a, b):
    if len(a) < 3:
        return None
    ra, rb = rank(a), rank(b)
    ma, mb = sum(ra) / len(ra), sum(rb) / len(rb)
    num = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    den = (sum((x - ma) ** 2 for x in ra) * sum((y - mb) ** 2 for y in rb)) ** 0.5
    return num / den if den else None


def main():
    samples = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
    rows = []
    for prev, cur in zip(samples, samples[1:]):
        p, c = flat("", prev, {}), flat("", cur, {})
        row = {"ts": cur["ts"]}
        for k, v in c.items():
            if k.endswith((".pid", ".restarts")):
                continue
            if any(t in k for t in CUMULATIVE):
                if k in p and v >= p[k]:
                    row[k] = v - p[k]
            else:
                row[k] = v
        if "vpp.gsteer_late_drops" in row:
            rows.append(row)
    if len(sys.argv) > 2:
        errs = {}
        for line in open(sys.argv[2]):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            e = d.get("errors") or {}
            errs[d.get("ts", "")[:16]] = (sum(e.values()) if isinstance(e, dict) else int(e), d.get("p99_ms", 0))
        for r in rows:
            r["load.errors"], r["load.p99_ms"] = errs.get(r["ts"][:16], (0, 0))
    if not rows:
        print("no samples with gsteer counters")
        return
    late = [r for r in rows if r["vpp.gsteer_late_drops"] > 0]
    quiet = [r for r in rows if r["vpp.gsteer_late_drops"] == 0]
    total = sum(r["vpp.gsteer_late_drops"] for r in rows)
    echoes = sum(r.get("vpp.gsteer_echoes", 0) for r in rows)
    print(f"{len(rows)} intervals, {len(late)} with late drops; {total} late drops of {echoes} echoes"
          f" ({100 * total / echoes:.4f}%)" if echoes else "")
    print("\nworst minutes:")
    show = ["vpp.gsteer_late_drops", "suricata_workers.W#01-gc-ips0.wait_s", "suricata_workers.W#01-gc-ips0.nvcsw",
            "units.gencore-suricata.cpu_s", "units.gencore-agent.cpu_s", "units.vpp.cpu_s",
            "pressure.cpu_some_us", "pressure.io_some_us", "pressure.memory_some_us", "load.errors"]
    print("  ts                   " + "  ".join(s.split(".")[-2 if s.endswith(("wait_s", "nvcsw", "cpu_s")) else -1][:10].rjust(10) for s in show))
    for r in sorted(late, key=lambda r: -r["vpp.gsteer_late_drops"])[:15]:
        print("  " + r["ts"] + "  " + "  ".join(f"{r.get(s, float('nan')):10.6g}" for s in show))
    print("\nper counter: mean in late minutes, mean in quiet minutes, rank correlation with late drops")
    keys = sorted({k for r in rows for k in r if k not in ("ts", "vpp.gsteer_late_drops")})
    res = []
    y = [r["vpp.gsteer_late_drops"] for r in rows]
    for k in keys:
        xs = [r.get(k) for r in rows]
        if any(x is None for x in xs):
            continue
        ml = sum(r[k] for r in late) / len(late) if late else float("nan")
        mq = sum(r[k] for r in quiet) / len(quiet) if quiet else float("nan")
        res.append((spearman(xs, y) or 0, k, ml, mq))
    for rho, k, ml, mq in sorted(res, key=lambda t: -abs(t[0]))[:25]:
        print(f"  {rho:+.2f}  {k:55s} {ml:14.6g} {mq:14.6g}")


if __name__ == "__main__":
    main()
