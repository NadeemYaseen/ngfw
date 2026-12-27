#!/usr/bin/env python3
"""Connection probe for the HA failover test (tools/lab/ha-failover.sh, AGT-11).

  ha-probe.py server <port> [address]
      TCP and UDP echo on <port>. Each reply carries the source address and port the server saw,
      so the client can tell whether the NAT translation changed. With an address that is not
      the one routing back to the client would choose (one on lo, multiwan-check.sh), bind to
      it: a UDP socket bound to 0.0.0.0 answers from the outgoing interface's address, which
      the client and NAT do not take as the reply.

  ha-probe.py client <host> <port> <seconds> <interval>
      Keeps one TCP connection and one UDP flow to the server for <seconds>, sending a numbered
      message every <interval> seconds on each, and prints a JSON summary:
        tcp/udp.sent, .received, .max_gap_s (longest time without a reply),
        .seen (the source addresses the server saw), tcp.error (why the connection broke).

A connection that survives a failover has no tcp.error, received == sent for TCP (TCP
retransmits what the failover dropped), one address in seen for each, and a max_gap_s about
as long as the failover took.
"""
import json
import socket
import socketserver
import sys
import threading
import time


class TCPEcho(socketserver.StreamRequestHandler):
    def handle(self):
        peer = "%s:%d" % self.client_address[:2]
        for line in self.rfile:
            self.wfile.write(line.rstrip(b"\n") + b" " + peer.encode() + b"\n")


class UDPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        peer = "%s:%d" % self.client_address[:2]
        sock.sendto(data + b" " + peer.encode(), self.client_address)


class TServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64  # many connections at once (multiwan-check.sh); the default is 5


class UServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True


def server(port, address="0.0.0.0"):
    t = TServer((address, port), TCPEcho)
    u = UServer((address, port), UDPEcho)
    threading.Thread(target=u.serve_forever, daemon=True).start()
    t.serve_forever()


class Flow:
    def __init__(self):
        self.sent = 0
        self.received = 0
        self.seen = set()
        self.times = []
        self.error = ""
        self.lock = threading.Lock()

    def got(self, reply):
        parts = reply.split()
        with self.lock:
            self.received += 1
            self.times.append(time.monotonic())
            if len(parts) == 2:
                self.seen.add(parts[1])

    def summary(self, start, end):
        t = [start] + self.times + [end]
        gap = max(b - a for a, b in zip(t, t[1:]))
        out = {"sent": self.sent, "received": self.received, "max_gap_s": round(gap, 2),
               "seen": sorted(self.seen)}
        if self.error:
            out["error"] = self.error
        return out


def client(host, port, seconds, interval):
    tcp, udp = Flow(), Flow()
    ts = socket.create_connection((host, port), timeout=10)
    ts.settimeout(None)
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.connect((host, port))
    us.settimeout(1)
    stop = threading.Event()

    def tcp_reader():
        f = ts.makefile("rb")
        try:
            for line in f:
                tcp.got(line.decode().strip())
        except OSError as e:
            tcp.error = tcp.error or "read: %s" % e
        if not stop.is_set() and not tcp.error:
            tcp.error = "closed by the peer"

    def udp_reader():
        while not stop.is_set():
            try:
                udp.got(us.recv(512).decode().strip())
            except socket.timeout:
                continue
            except OSError:
                # An ICMP error (port unreachable) while the path changes; keep reading.
                time.sleep(0.1)

    threading.Thread(target=tcp_reader, daemon=True).start()
    threading.Thread(target=udp_reader, daemon=True).start()
    start = time.monotonic()
    seq = 0
    while time.monotonic() - start < seconds:
        seq += 1
        if not tcp.error:
            try:
                ts.sendall(b"t%d\n" % seq)
                tcp.sent += 1
            except OSError as e:
                tcp.error = "write: %s" % e
        try:
            us.send(b"u%d" % seq)
            udp.sent += 1
        except OSError:
            pass
        time.sleep(interval)
    # Let the last replies (and TCP's retransmissions) arrive.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not tcp.error and tcp.received < tcp.sent:
        time.sleep(0.2)
    time.sleep(1)
    stop.set()
    end = time.monotonic()
    print(json.dumps({"seconds": seconds, "tcp": tcp.summary(start, end), "udp": udp.summary(start, end)}))


def main():
    if len(sys.argv) in (3, 4) and sys.argv[1] == "server":
        server(int(sys.argv[2]), *sys.argv[3:])
    elif len(sys.argv) == 6 and sys.argv[1] == "client":
        client(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
