"""Demo-only ClickHouse stand-in: records the agent's INSERTs (JSONEachRow, gzip) per table.

Used by tools/demo/demo-a.sh when no real ClickHouse is given (GENCORE_DEMO_CLICKHOUSE). It answers
/ping and accepts every INSERT, appending the rows to <dir>/<table>.jsonl. It is not a database:
no queries, no dashboards. Never part of the product.
"""
import gzip
import http.server
import os
import sys
import urllib.parse

PORT, OUT = int(sys.argv[1]), sys.argv[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body=b""):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(b"Ok.\n" if self.path.startswith("/ping") else b"")

    def do_POST(self):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("query", [""])[0]
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        if query.startswith("INSERT INTO"):
            table = os.path.basename(query.split()[2].split(".")[-1])
            with open(os.path.join(OUT, table + ".jsonl"), "ab") as f:
                f.write(body if body.endswith(b"\n") else body + b"\n")
        self.reply()


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
