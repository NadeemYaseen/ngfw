"""Tests of the soak report's verdicts: python3 -m unittest tools/soak/report_test.py"""
import os
import random
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import report  # noqa: E402


def samples(hours=6, every=60, heap=lambda t: 100 << 20, pid=lambda t: 10, ready=lambda t: True):
    rnd = random.Random(1)
    out = []
    t0 = 1_800_000_000
    for i in range(int(hours * 3600 / every)):
        t = i * every
        noise = rnd.uniform(-1, 1) * (2 << 20)
        out.append({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0 + t)),
            "units": {u: {"pid": pid(t) if u == "gencore-agent" else 20, "restarts": 0,
                          "rss": int(heap(t) + noise), "fds": 14, "threads": 10}
                      for u in report.CRITICAL},
            "vpp": {"heap_used": 700 << 20, "buffers_used": 6000, "nat_sessions": 80000 + rnd.randint(-500, 500)},
            "agent": {"go_heap_inuse": int(heap(t) + noise), "goroutines": 42 + rnd.randint(-2, 2), "ready": ready(t),
                      "not_ready": [] if ready(t) else ["telemetry"]},
            "system": {"state_dir": 5 << 20},
        })
    return out


LOAD = [{"tcp_ok": 12000, "tcp_reset": 1300, "udp_ok": 6000, "long_ok": 400, "errors": {}, "skipped": 0, "p99_ms": 3}] * 360


class Verdicts(unittest.TestCase):
    def test_stable_run_passes(self):
        fails, out = report.analyse(samples(), LOAD)
        self.assertEqual(fails, [], "\n".join(out))

    def test_slow_leak_is_found(self):
        # 100 MiB growing 4 MiB an hour: 24 MiB over 6 h, under the noise of any single sample.
        fails, _ = report.analyse(samples(heap=lambda t: (100 << 20) + t / 3600 * (4 << 20)), LOAD)
        self.assertTrue(any("go_heap_inuse grows" in f for f in fails), fails)
        self.assertTrue(any("gencore-agent rss grows" in f for f in fails), fails)

    def test_restart_is_a_failure_and_splits_the_series(self):
        # The agent restarts at 3 h; each lifetime is flat, so no leak is claimed across it.
        fails, out = report.analyse(samples(pid=lambda t: 10 if t < 3 * 3600 else 11), LOAD)
        self.assertTrue(any("gencore-agent restarted" in f for f in fails), fails)
        self.assertFalse(any("grows" in f for f in fails), fails)
        self.assertTrue(any("(process 2)" in line for line in out))

    def test_readiness_outage(self):
        fails, _ = report.analyse(samples(ready=lambda t: not (4 * 3600 <= t < 4 * 3600 + 180)), LOAD)
        self.assertTrue(any("not ready for 3 samples" in f for f in fails), fails)
        # One sample alone is a blip, not a failure.
        fails, _ = report.analyse(samples(ready=lambda t: t != 4 * 3600), LOAD)
        self.assertEqual(fails, [])

    def test_errors_and_short_runs(self):
        load = LOAD[:-1] + [dict(LOAD[0], errors={"tcp connect: timeout": 5000})]
        fails, _ = report.analyse(samples(), load)
        self.assertTrue(any("connection errors" in f for f in fails), fails)
        fails, out = report.analyse(samples(hours=1), LOAD)
        self.assertEqual(fails, [])
        self.assertTrue(any("too short" in line for line in out))


if __name__ == "__main__":
    unittest.main()
