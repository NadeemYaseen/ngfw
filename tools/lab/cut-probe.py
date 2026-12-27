#!/usr/bin/env python3
"""Cut-time probe for alert-driven blocking (tools/lab/ids-cut-check.sh, IDS-12).

  cut-probe.py server <port>
      For each connection: reads one line, then sends a numbered line every 10 ms for 12 s. With
      the line "attack", the line after 2 s is an attack response ("uid=0(root) ..."), which
      Suricata's "ATTACK_RESPONSE id check returned root" rule matches; with "clean" it is not.

  cut-probe.py client <host> <port> attack|clean [seconds]
      Connects, asks for the stream (12 s, or seconds) and prints JSON: when (on this clock, seconds from the
      connection) the attack line arrived, when data last arrived, the lines received, and
      whether the stream was cut before its end. cut_s is the time from receiving the attack
      line to the last data: an upper bound of the alert-to-block time, plus at most one tick.
"""
import json
import socket
import socketserver
import sys
import time

TICK = 0.01
LENGTH = 12.0
ATTACK_AT = 2.0


class Stream(socketserver.StreamRequestHandler):
    def handle(self):
        ask = self.rfile.readline().split()
        mode = ask[0] if ask else b""
        length = float(ask[1]) if len(ask) > 1 else LENGTH
        t0, n, sent_attack = time.monotonic(), 0, False
        try:
            while time.monotonic() - t0 < length:
                n += 1
                if mode == b"attack" and not sent_attack and time.monotonic() - t0 >= ATTACK_AT:
                    self.wfile.write(b"uid=0(root) gid=0(root) groups=0(root)\n")
                    sent_attack = True
                else:
                    self.wfile.write(b"tick %d\n" % n)
                self.wfile.flush()
                time.sleep(TICK)
        except OSError:
            pass


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def client(host, port, mode, length=LENGTH):
    s = socket.create_connection((host, port), timeout=5)
    s.settimeout(3)
    t0 = time.monotonic()
    s.sendall(b"%s %g\n" % (mode.encode(), length))
    buf, lines, attack_at, last, error = b"", 0, None, None, None
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            now = time.monotonic() - t0
            last = now
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                lines += 1
                if attack_at is None and line.startswith(b"uid=0(root)"):
                    attack_at = now
    except socket.timeout:
        error = "no data for 3 s"
    except OSError as e:
        error = str(e)
    cut = last is not None and last < length - 0.5
    print(json.dumps({"mode": mode, "attack_at_s": attack_at, "last_data_s": last, "lines": lines,
                      "cut": cut, "cut_s": round(last - attack_at, 3) if cut and attack_at is not None else None,
                      "error": error}))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["server"] and len(a) == 2:
        Server(("0.0.0.0", int(a[1])), Stream).serve_forever()
    elif a[:1] == ["client"] and len(a) in (4, 5) and a[3] in ("attack", "clean"):
        client(a[1], int(a[2]), a[3], float(a[4]) if len(a) == 5 else LENGTH)
    else:
        sys.exit(__doc__)
