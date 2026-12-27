#!/usr/bin/env python3
"""Client probes for the multi-WAN acceptance check (tools/lab/multiwan-check.sh, DP-18).

The server side is ha-probe.py's echo server: each reply carries the source address the
server saw, which is the address of the WAN link the connection left by (source NAT per link).

  multiwan-probe.py spread <host> <port> <count>
      Opens <count> TCP connections one after the other, one message each, and prints a JSON
      object: the number of connections per source address seen, and the failures.

  multiwan-probe.py flows <host> <port> <seconds> <interval> <tcp-count> <status-file>
      Keeps <tcp-count> TCP connections and one UDP flow for <seconds>, a numbered message every
      <interval> seconds on each. Once every flow has had a reply, writes the address each flow
      left by to <status-file> (so the caller can fail the UDP flow's link); after 5 s at the
      latest, with null for a flow without a reply. Prints a JSON
      summary per flow: the addresses in the order seen with the time of each change, the
      longest time without a reply (max_gap_s), messages sent and received, and the TCP error
      that ended a connection.
"""
import json
import socket
import sys
import threading
import time


def addr_of(reply):
    """The address part of ha-probe's 'payload a.b.c.d:port' reply."""
    return reply.rsplit(b" ", 1)[-1].decode().rsplit(":", 1)[0]


def spread(host, port, count):
    seen, failed, errors = {}, 0, []
    t0 = time.monotonic()
    for i in range(count):
        stage, sport = "connect", None
        try:
            with socket.create_connection((host, port), timeout=3) as s:
                sport = s.getsockname()[1]
                stage = "reply"
                s.sendall(b"s%d\n" % i)
                f = s.makefile("rb")
                a = addr_of(f.readline().rstrip(b"\n"))
                seen[a] = seen.get(a, 0) + 1
        except OSError as e:
            failed += 1
            errors.append({"i": i, "t": round(time.monotonic() - t0, 2), "stage": stage,
                           "source_port": sport, "error": str(e) or type(e).__name__})
    print(json.dumps({"count": count, "seen": seen, "failed": failed, "errors": errors[:10]}))


class Flow:
    def __init__(self, name):
        self.name, self.sent, self.received = name, 0, 0
        self.changes = []  # [t, address]
        self.last = None
        self.max_gap = 0.0
        self.error = None

    def got(self, t0, addr):
        now = time.monotonic()
        if self.last is not None:
            self.max_gap = max(self.max_gap, now - self.last)
        self.last = now
        self.received += 1
        if not self.changes or self.changes[-1][1] != addr:
            self.changes.append([round(now - t0, 2), addr])

    def summary(self):
        return {"sent": self.sent, "received": self.received, "changes": self.changes,
                "max_gap_s": round(self.max_gap, 2), "error": self.error}


def tcp_flow(fl, host, port, t0, end, interval):
    try:
        s = socket.create_connection((host, port), timeout=3)
        s.settimeout(1)
        buf = b""
        while time.monotonic() < end:
            fl.sent += 1
            s.sendall(b"t%d\n" % fl.sent)
            deadline = time.monotonic() + interval
            # TCP retransmits; wait for the reply without sending more on this connection.
            while b"\n" not in buf:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    if time.monotonic() > end + 10:
                        raise OSError("no reply for over 10 s")
                    continue
                if not chunk:
                    raise OSError("closed by the peer")
                buf += chunk
            line, buf = buf.split(b"\n", 1)
            fl.got(t0, addr_of(line))
            time.sleep(max(0, deadline - time.monotonic()))
        s.close()
    except OSError as e:
        fl.error = str(e) or type(e).__name__


def udp_flow(fl, host, port, t0, end, interval):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((host, port))
    s.settimeout(interval)
    while time.monotonic() < end:
        fl.sent += 1
        s.send(b"u%d" % fl.sent)
        deadline = time.monotonic() + interval
        while time.monotonic() < deadline:
            try:
                fl.got(t0, addr_of(s.recv(512)))
            except (socket.timeout, ConnectionRefusedError):
                break
        time.sleep(max(0, deadline - time.monotonic()))


def flows(host, port, seconds, interval, ntcp, status):
    t0 = time.monotonic()
    end = t0 + seconds
    fls = [Flow("tcp%d" % i) for i in range(ntcp)] + [Flow("udp")]
    th = [threading.Thread(target=tcp_flow, args=(f, host, port, t0, end, interval), daemon=True) for f in fls[:-1]]
    th.append(threading.Thread(target=udp_flow, args=(fls[-1], host, port, t0, end, interval), daemon=True))
    for t in th:
        t.start()
    written = False
    while any(t.is_alive() for t in th):
        if not written and (all(f.changes or f.error for f in fls) or time.monotonic() - t0 > 5):
            with open(status, "w") as out:
                json.dump({f.name: (f.changes[-1][1] if f.changes else None) for f in fls}, out)
            written = True
        time.sleep(0.1)
    print(json.dumps({f.name: f.summary() for f in fls}))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["spread"] and len(a) == 4:
        spread(a[1], int(a[2]), int(a[3]))
    elif a[:1] == ["flows"] and len(a) == 7:
        flows(a[1], int(a[2]), float(a[3]), float(a[4]), int(a[5]), a[6])
    else:
        sys.exit(__doc__)
