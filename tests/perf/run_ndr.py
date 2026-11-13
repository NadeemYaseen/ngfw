#!/usr/bin/env python3
"""NDR/PDR binary-search driver for Gencore data-plane benchmarks (PERF-01).

Drives a running TRex server (stateless mode) with ``trex/stl_udp_bidir.py`` and searches for:
  NDR  Non-Drop Rate     — highest rate with loss <= ``--ndr-loss`` (default 0.0 %)
  PDR  Partial-Drop Rate — highest rate with loss <= ``--pdr-loss`` (default 0.5 %)
as a percentage of port line rate, CSIT-style (MLRsearch simplified to a binary search per target,
``--trials`` repetitions, ``--duration`` seconds each, stop when the interval is <= ``--precision`` %).

Output: one JSON object per run on stdout (and ``--out FILE``) whose keys match the ClickHouse table
``gencore.perf_runs`` (central/migrations/clickhouse/001_schema.sql):
  ts, git_commit, platform, test, frame_size, workers, ndr_mpps, pdr_mpps, ndr_gbps,
  lat_p50_us, lat_p99_us, notes
Feed it to ``ingest_results.py``.

Requirements: TRex >= v3.06 client libs on PYTHONPATH (``export PYTHONPATH=$TREX_DIR/automation/trex_control_plane/interactive``),
Python 3.8+. TRex is Apache-2.0 and is a lab tool only; nothing here ships in the product.

Example:
  tests/perf/run_ndr.py --server 10.99.0.13 --ports 0 1 --frame-size 64 --platform ENT-24 \
      --test fw-stateful-1k --workers 8 --duration 30 --trials 2 --out ndr-64.json
"""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE = os.path.join(HERE, "trex", "stl_udp_bidir.py")


def git_commit() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=HERE, stderr=subprocess.DEVNULL).decode().strip()
    except Exception:  # noqa: BLE001
        return os.environ.get("GIT_COMMIT", "unknown")


def frame_bytes(frame_size: str) -> float:
    """Average frame size in bytes (incl. CRC) used to convert pps to Gbit/s on the wire (+20 B IFG/preamble)."""
    if frame_size.lower() == "imix":
        sizes = [(64, 7), (594, 4), (1518, 1)]
        tot = sum(w for _, w in sizes)
        return sum(s * w for s, w in sizes) / tot
    return float(int(frame_size))


def pps_to_gbps(pps: float, frame_size: str) -> float:
    return pps * (frame_bytes(frame_size) + 20) * 8 / 1e9


class Trex:
    """Thin wrapper over the TRex STL client; imported lazily so --help works without TRex installed."""

    def __init__(self, server: str, ports, tunables: dict):
        try:
            from trex.stl.api import STLClient  # type: ignore
        except ImportError as e:  # pragma: no cover
            sys.exit("TRex client libraries not found on PYTHONPATH (%s). See tests/perf/README.md." % e)
        self.c = STLClient(server=server)
        self.ports = list(ports)
        self.tunables = tunables

    def __enter__(self):
        self.c.connect()
        self.c.reset(ports=self.ports)
        for p in self.ports:
            self.c.add_profile(filename=PROFILE, ports=[p], **{**self.tunables, "direction": self.ports.index(p)})
        self.line_rate_bps = self.c.get_port_attr(self.ports[0]).get("speed", 10000) * 1e6  # speed in Mbps
        return self

    def __exit__(self, *exc):
        try:
            self.c.stop(ports=self.ports)
        finally:
            self.c.disconnect()

    def trial(self, rate_pct: float, duration: int):
        """Run one trial at rate_pct % of line rate. Returns (loss_pct, tx_pps, rx_pps, lat_p50_us, lat_p99_us)."""
        self.c.clear_stats()
        self.c.start(ports=self.ports, mult="%.4f%%" % rate_pct, duration=duration, force=True)
        self.c.wait_on_traffic(ports=self.ports, timeout=duration + 30)
        st = self.c.get_stats(ports=self.ports)
        tx = sum(st[p]["opackets"] for p in self.ports)
        rx = sum(st[p]["ipackets"] for p in self.ports)
        loss = 0.0 if tx == 0 else max(0.0, (tx - rx) * 100.0 / tx)
        p50 = p99 = 0.0
        lat = st.get("latency", {})
        for pgid in (10, 11):
            h = lat.get(pgid, {}).get("latency", {})
            if h:
                p50 = max(p50, float(h.get("average", 0.0)))  # TRex gives avg/jitter/total_max; p99 from histogram
                hist = h.get("histogram", {})
                if hist:
                    total = sum(hist.values())
                    acc = 0
                    for bucket in sorted(int(b) for b in hist):
                        acc += hist[str(bucket)] if str(bucket) in hist else hist[bucket]
                        if acc >= 0.99 * total:
                            p99 = max(p99, float(bucket))
                            break
        return loss, tx / duration, rx / duration, p50, p99


def search(trex: Trex, target_loss: float, duration: int, trials: int, precision: float, max_rate: float):
    """Binary search over [0, max_rate] % of line rate for the highest rate with loss <= target_loss."""
    lo, hi = 0.0, max_rate
    best = (0.0, 0.0, 0.0, 0.0)  # rate_pct, rx_pps, p50, p99
    # first probe at max to short-circuit when the DUT is not the bottleneck
    for _ in range(64):
        if hi - lo <= precision:
            break
        mid = (lo + hi) / 2 if best[0] > 0 or lo > 0 else hi
        worst_loss, rx, p50, p99 = 0.0, 0.0, 0.0, 0.0
        for _t in range(trials):
            loss, _tx, rx, p50, p99 = trex.trial(mid, duration)
            worst_loss = max(worst_loss, loss)
        print("  rate %.3f%%  loss %.4f%%  rx %.3f Mpps  p50 %.1f us  p99 %.1f us" % (mid, worst_loss, rx / 1e6, p50, p99), file=sys.stderr)
        if worst_loss <= target_loss:
            best = (mid, rx, p50, p99)
            lo = mid
            if mid >= max_rate:
                break
        else:
            hi = mid
    return best


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", default="127.0.0.1", help="TRex server address")
    ap.add_argument("--ports", nargs="+", type=int, default=[0, 1], help="TRex ports (0=LAN side, 1=WAN side)")
    ap.add_argument("--frame-size", default="64", help='"64", "imix", or bytes')
    ap.add_argument("--flows", type=int, default=65536, help="distinct 5-tuples per direction")
    ap.add_argument("--duration", type=int, default=30, help="seconds per trial")
    ap.add_argument("--trials", type=int, default=1, help="repetitions per rate; worst loss counts")
    ap.add_argument("--precision", type=float, default=0.5, help="stop when interval <= this %% of line rate")
    ap.add_argument("--max-rate", type=float, default=100.0, help="upper bound %% of line rate")
    ap.add_argument("--ndr-loss", type=float, default=0.0)
    ap.add_argument("--pdr-loss", type=float, default=0.5)
    ap.add_argument("--platform", default=os.environ.get("PERF_PLATFORM", "VIRT"), help="ENT-24 | EDGE-8 | DC-64 | VIRT")
    ap.add_argument("--test", default="l3-forward", help="test id, e.g. fw-stateful-1k, nat44, ipsec-gcm256")
    ap.add_argument("--workers", type=int, default=0, help="VPP worker count on the DUT (for the record)")
    ap.add_argument("--notes", default="")
    ap.add_argument("--out", help="also write the JSON result to this file")
    args = ap.parse_args()

    tunables = {"frame_size": args.frame_size, "flows": args.flows, "latency": 1}
    with Trex(args.server, args.ports, tunables) as trex:
        print("== NDR search (loss <= %.2f%%)" % args.ndr_loss, file=sys.stderr)
        ndr = search(trex, args.ndr_loss, args.duration, args.trials, args.precision, args.max_rate)
        print("== PDR search (loss <= %.2f%%)" % args.pdr_loss, file=sys.stderr)
        pdr = search(trex, args.pdr_loss, args.duration, args.trials, args.precision, args.max_rate)
        # latency reported at ~50% of NDR, CSIT convention
        lat_rate = ndr[0] / 2 if ndr[0] > 0 else args.precision
        _loss, _tx, _rx, p50, p99 = trex.trial(lat_rate, min(args.duration, 10))

    result = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "git_commit": git_commit(),
        "platform": args.platform,
        "test": args.test,
        "frame_size": args.frame_size,
        "workers": args.workers,
        "ndr_mpps": round(ndr[1] / 1e6, 4),
        "pdr_mpps": round(pdr[1] / 1e6, 4),
        "ndr_gbps": round(pps_to_gbps(ndr[1], args.frame_size), 3),
        "lat_p50_us": round(p50, 1),
        "lat_p99_us": round(p99, 1),
        "notes": args.notes or "ndr_rate_pct=%.2f pdr_rate_pct=%.2f flows=%d duration=%ds trials=%d" % (ndr[0], pdr[0], args.flows, args.duration, args.trials),
    }
    line = json.dumps(result)
    print(line)
    if args.out:
        with open(args.out, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    time.sleep(0)  # keep `time` import meaningful for future pacing without lint noise


if __name__ == "__main__":
    main()
