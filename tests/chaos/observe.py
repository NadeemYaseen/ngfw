#!/usr/bin/env python3
"""Records what the appliance reports during a chaos run (QA-05), as JSON lines.

    observe.py <base URL> <out.jsonl>   (the admin password on stdin)

Two threads, until SIGTERM:
  - the agent's event stream (GET /api/v1/events, WebSocket): every event, plus "ws" lines when
    the stream drops or comes back (an agent restart drops it);
  - GET /api/v1/system/health every second: a line whenever the status or the set of failing
    checks changes, and "unreachable" while the API does not answer.

Each line has "t" (Unix time, the lab host's clock: the appliance's clock jumps in some cases)
and "src". Lab tooling only (stdlib, no product path). The appliance's certificate is its own
self-signed one, so it is not verified.
"""
import base64
import json
import os
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

base = sys.argv[1].rstrip("/")
out = open(sys.argv[2], "a", buffering=1)
password = sys.stdin.read().rstrip("\n")
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
lock = threading.Lock()
token = [""]
stop = threading.Event()
ws_up = [False]


def emit(src, **kw):
    kw = {"t": round(time.time(), 3), "src": src, **kw}
    with lock:
        out.write(json.dumps(kw, sort_keys=True) + "\n")


def login():
    body = json.dumps({"username": "admin", "password": password}).encode()
    req = urllib.request.Request(base + "/api/v1/auth/login", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
        token[0] = json.load(r)["token"]


def get(path):
    req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + token[0]})
    with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
        return json.load(r)


def health_loop():
    last = None
    while not stop.is_set():
        try:
            try:
                h = get("/api/v1/system/health")
            except urllib.error.HTTPError as e:
                if e.code != 401:
                    raise
                login()
                h = get("/api/v1/system/health")
            failing = sorted((c["name"], c.get("error", "")) for c in h.get("checks", []) if not c.get("ok"))
            cur = (h.get("status"), tuple(failing))
            if cur != last:
                emit("health", status=h.get("status"), failing=[{"name": n, "error": e} for n, e in failing])
                last = cur
        except Exception as e:  # noqa: BLE001 - any failure is "the API does not answer"
            cur = ("unreachable", ())
            if cur != last:
                emit("health", status="unreachable", error=str(e)[:200])
                last = cur
        stop.wait(1)


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def send_frame(s, opcode, payload=b""):
    # Client frames are masked (RFC 6455 §5.3).
    mask = os.urandom(4)
    head = bytes([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack(">H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack(">Q", n)
    s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))


def ws_once():
    u = urllib.parse.urlparse(base)
    raw = socket.create_connection((u.hostname, u.port or 443), timeout=10)
    s = ctx.wrap_socket(raw, server_hostname=u.hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET /api/v1/events HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {token[0]}\r\n\r\n").encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        c = s.recv(1)
        if not c:
            raise ConnectionError("closed during handshake")
        resp += c
    status = resp.split(b"\r\n", 1)[0].decode()
    if " 101 " not in status:
        if " 401 " in status:
            login()
        raise ConnectionError(status)
    emit("ws", state="up")
    ws_up[0] = True
    s.settimeout(None)
    msg = b""
    while not stop.is_set():
        b0, b1 = recv_exact(s, 2)
        op, n = b0 & 0x0F, b1 & 0x7F
        if n == 126:
            n = struct.unpack(">H", recv_exact(s, 2))[0]
        elif n == 127:
            n = struct.unpack(">Q", recv_exact(s, 8))[0]
        payload = recv_exact(s, n)
        if op == 0x9:  # ping
            send_frame(s, 0xA, payload)
        elif op == 0x8:
            raise ConnectionError("close frame")
        elif op in (0x1, 0x0):
            msg += payload
            if b0 & 0x80:
                try:
                    ev = json.loads(msg)
                    emit("event", type=ev.get("type"), ts=ev.get("ts"), data=ev.get("data"))
                except ValueError:
                    emit("event", raw=msg.decode(errors="replace")[:500])
                msg = b""


def ws_loop():
    last_err = None
    while not stop.is_set():
        try:
            ws_once()
        except Exception as e:  # noqa: BLE001
            err = str(e)[:200]
            # One line per outage, not one per retry: ws_once emits "up" when it connects.
            if ws_up[0] or last_err is None:
                emit("ws", state="down", error=err)
            last_err = err
        ws_up[0] = False
        stop.wait(1)


def main():
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    for _ in range(60):
        try:
            login()
            break
        except Exception:  # noqa: BLE001
            time.sleep(2)
    emit("observer", state="start", base=base)
    threading.Thread(target=health_loop, daemon=True).start()
    threading.Thread(target=ws_loop, daemon=True).start()
    while not stop.is_set():
        stop.wait(0.5)
    emit("observer", state="stop")


main()
