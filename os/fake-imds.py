#!/usr/bin/env python3
"""A fake EC2 instance metadata service (IMDSv2 only) for os/test-image.sh --cloud (ADR-0172).

    fake-imds.py <port>      serve on 127.0.0.1:<port>
    fake-imds.py --stdio     serve one connection on stdin/stdout (QEMU guestfwd's cmd:)

QEMU's user network forwards the guest's 169.254.169.254:80 here. The instance has three NICs
(MACs 52:54:00:c1:00:0{0,1,2}: management, WAN 10.0.1.10/24, LAN 10.0.2.10/24) and user data
asking for IPS_MODE=off. Each request is printed on stderr. Test tool, not product code.
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "gencore-test-token"
INSTANCE_ID = "i-0gencoretest0001"
NICS = {  # mac: (device-number, local-ipv4s, subnet-ipv4-cidr-block)
    "52:54:00:c1:00:00": ("0", "169.254.169.15", "169.254.169.0/24"),
    "52:54:00:c1:00:01": ("1", "10.0.1.10", "10.0.1.0/24"),
    "52:54:00:c1:00:02": ("2", "10.0.2.10", "10.0.2.0/24"),
}
USER_DATA = "# Gencore answers (install.conf lines)\nIPS_MODE=off\n"


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body=""):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_PUT(self):
        if self.path == "/latest/api/token" and self.headers.get("X-aws-ec2-metadata-token-ttl-seconds"):
            return self.reply(200, TOKEN)
        self.reply(400, "bad request")

    def do_GET(self):
        if self.headers.get("X-aws-ec2-metadata-token") != TOKEN:
            return self.reply(401, "IMDSv1 is disabled")
        p = self.path.removeprefix("/latest/")
        macs = "meta-data/network/interfaces/macs/"
        if p == "meta-data/instance-id":
            return self.reply(200, INSTANCE_ID)
        if p == "meta-data/local-hostname":
            return self.reply(200, "ip-10-0-1-10.eu-west-1.compute.internal")
        if p == "user-data":
            return self.reply(200, USER_DATA)
        if p == macs:
            return self.reply(200, "".join(m + "/\n" for m in NICS))
        if p.startswith(macs):
            mac, _, item = p[len(macs):].partition("/")
            if mac in NICS:
                n = NICS[mac]
                v = {"device-number": n[0], "local-ipv4s": n[1], "subnet-ipv4-cidr-block": n[2]}.get(item)
                if v is not None:
                    return self.reply(200, v)
        self.reply(404, "not found")

    def log_message(self, fmt, *args):
        sys.stderr.write("fake-imds: " + fmt % args + "\n")


class StdioHandler(Handler):
    """One connection on stdin/stdout: QEMU starts the command per guest connection."""

    def __init__(self):  # pylint: disable=super-init-not-called
        self.rfile = sys.stdin.buffer
        self.wfile = sys.stdout.buffer
        self.client_address = ("guest", 0)
        self.server = None
        self.handle()
        self.wfile.flush()


if sys.argv[1] == "--stdio":
    StdioHandler()
else:
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
