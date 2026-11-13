#!/usr/bin/env python3
"""Insert run_ndr.py results (JSON lines) into ClickHouse ``gencore.perf_runs`` over the HTTP interface.

Standard library only (urllib). Usage:

  tests/perf/run_ndr.py ... | tests/perf/ingest_results.py --url http://ch.lab:8123
  tests/perf/ingest_results.py --url http://localhost:8123 --user default --password '' ndr-64.json ndr-imix.json

Environment fallbacks: CH_URL, CH_USER, CH_PASSWORD. Exit code 0 on success, 1 on HTTP/parse errors.
Regression gating (INF-06) is a separate query over the table; this script only ingests.
"""

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

COLUMNS = ["ts", "git_commit", "platform", "test", "frame_size", "workers", "ndr_mpps", "pdr_mpps", "ndr_gbps", "lat_p50_us", "lat_p99_us", "notes"]


def read_rows(paths):
    sources = [sys.stdin] if not paths else [open(p, encoding="utf-8") for p in paths]
    rows = []
    for src in sources:
        for n, line in enumerate(src, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                print("skip %s:%d: %s" % (getattr(src, "name", "stdin"), n, e), file=sys.stderr)
                continue
            missing = [c for c in COLUMNS if c not in obj]
            if missing:
                print("skip row missing columns %s" % missing, file=sys.stderr)
                continue
            rows.append({c: obj[c] for c in COLUMNS})
        if src is not sys.stdin:
            src.close()
    return rows


def insert(url: str, user: str, password: str, rows, database="gencore", table="perf_runs"):
    q = "INSERT INTO %s.%s (%s) FORMAT JSONEachRow" % (database, table, ", ".join(COLUMNS))
    body = "\n".join(json.dumps(r) for r in rows).encode("utf-8")
    req = urllib.request.Request(url.rstrip("/") + "/?" + urllib.parse.urlencode({"query": q}), data=body, method="POST")
    req.add_header("Content-Type", "application/x-ndjson")
    if user:
        token = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
        req.add_header("Authorization", "Basic " + token)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", help="JSON-lines files (default: stdin)")
    ap.add_argument("--url", default=os.environ.get("CH_URL", "http://localhost:8123"))
    ap.add_argument("--user", default=os.environ.get("CH_USER", ""))
    ap.add_argument("--password", default=os.environ.get("CH_PASSWORD", ""))
    ap.add_argument("--database", default="gencore")
    ap.add_argument("--table", default="perf_runs")
    ap.add_argument("--dry-run", action="store_true", help="print rows, do not insert")
    args = ap.parse_args()

    rows = read_rows(args.files)
    if not rows:
        print("no rows to insert", file=sys.stderr)
        return 1
    if args.dry_run:
        for r in rows:
            print(json.dumps(r))
        return 0
    try:
        status = insert(args.url, args.user, args.password, rows, args.database, args.table)
    except urllib.error.HTTPError as e:
        print("ClickHouse HTTP %d: %s" % (e.code, e.read().decode(errors="replace")[:500]), file=sys.stderr)
        return 1
    except (urllib.error.URLError, OSError) as e:
        print("ClickHouse unreachable at %s: %s" % (args.url, e), file=sys.stderr)
        return 1
    print("inserted %d row(s) into %s.%s (HTTP %d)" % (len(rows), args.database, args.table, status), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
