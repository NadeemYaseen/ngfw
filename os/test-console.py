#!/usr/bin/env python3
# Test tool (OS-10, ADR-0131), not part of the product: types an answer at a prompt on a QEMU
# serial line. QEMU serves the line on a Unix socket and logs it to a file; this waits until the
# log shows the prompt, then sends the answer and a carriage return.
#
#   test-console.py <socket> <log file> <prompt text> <answer> [timeout seconds]
#
# Exits 0 once the answer was sent, 1 if the prompt did not appear in time, 2 if the socket never
# accepted a connection.
import socket
import sys
import time


def main() -> int:
    sock_path, log_path, prompt, answer = sys.argv[1:5]
    timeout = float(sys.argv[5]) if len(sys.argv) > 5 else 600
    deadline = time.monotonic() + timeout
    conn = None
    while conn is None and time.monotonic() < deadline:
        try:
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.connect(sock_path)
        except OSError:
            conn = None
            time.sleep(0.5)
    if conn is None:
        print(f"test-console: no connection to {sock_path}", file=sys.stderr)
        return 2
    conn.setblocking(False)
    while time.monotonic() < deadline:
        try:
            while conn.recv(65536):
                pass
        except BlockingIOError:
            pass
        except OSError:
            break
        try:
            with open(log_path, "rb") as f:
                seen = prompt.encode() in f.read()
        except FileNotFoundError:
            seen = False
        if seen:
            time.sleep(1)
            conn.setblocking(True)
            for ch in answer:
                conn.sendall(ch.encode())
                time.sleep(0.02)
            conn.sendall(b"\r")
            print(f"test-console: answered {prompt!r}")
            # Keep reading so QEMU never blocks on a full socket.
            conn.setblocking(False)
            end = time.monotonic() + 5
            while time.monotonic() < end:
                try:
                    conn.recv(65536)
                except (BlockingIOError, OSError):
                    time.sleep(0.2)
            return 0
        time.sleep(1)
    print(f"test-console: no {prompt!r} on the serial line in {timeout:.0f} s", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
