#!/usr/bin/env python3
"""Seed inputs for the gdpi fuzz targets (SEC-03): <out>/<target>/<name>.

fuzz_gdpi_ndpi takes packets as a 2-byte length and an IPv4 packet; the seeds are flows nDPI
classifies (TLS with SNI, HTTP with Host, DNS) so mutation starts deep in the dissectors.
fuzz_gdpi_meta takes a selector byte and payloads, each after a 2-byte length.
Test tooling only (CLAUDE.md: no Python in product paths).
"""
import os
import struct
import sys


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip4(proto, payload, src=b"\x0a\x00\x00\x02", dst=b"\xc6\x33\x64\x07"):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0, src, dst)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload


SRC6 = bytes.fromhex("20010db8000000000000000000000002")
DST6 = bytes.fromhex("20010db8000000010000000000000007")


def ip6(proto, payload, exts=b"", src=SRC6, dst=DST6):
    """An IPv6 packet; exts are extension headers, the first one's type in next."""
    nh = proto if not exts else exts[0]
    body = exts[1:] if exts else b""
    return struct.pack("!IHBB16s16s", 0x60000000, len(body) + len(payload), nh, 64, src, dst) + body + payload


def tcp(sport, dport, flags, payload=b"", seq=1000, ack=0):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def flow(*pkts):
    return b"".join(struct.pack("!H", len(p)) + p for p in pkts)


def client_hello(sni):
    name = sni.encode()
    ext_sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    ext_groups = struct.pack("!HHH", 10, 4, 2) + b"\x00\x1d"
    ext_alpn = struct.pack("!HHH", 16, 5, 3) + b"\x02h2"
    exts = ext_sni + ext_groups + ext_alpn
    body = b"\x03\x03" + bytes(32) + b"\x00" + struct.pack("!H", 4) + b"\x13\x01\xc0\x2f" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def dns_query(name):
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q


def seg(payload):
    return struct.pack("!H", len(payload)) + payload


def dhcp_request(hostname):
    """A DHCPREQUEST with a host name, vendor class and parameter request list."""
    m = bytes([1, 1, 6, 0]) + bytes(24) + bytes.fromhex("021122334455") + bytes(10) + bytes(192)
    m += bytes.fromhex("63825363") + bytes([53, 1, 3, 12, len(hostname)]) + hostname.encode()
    return m + bytes([60, 8]) + b"MSFT 5.0" + bytes([55, 4, 1, 3, 6, 15, 255])


def gquic_chlo(sni):
    """A Google QUIC Q043 client packet with a CHLO in the clear (DPI-11)."""
    vals = [(b"PAD\0", b"----"), (b"SNI\0", sni.encode()), (b"VER\0", b"Q043")]
    table, end = b"", 0
    for tag, v in vals:
        end += len(v)
        table += tag + struct.pack("<I", end)
    chlo = b"CHLO" + struct.pack("<HH", len(vals), 0) + table + b"".join(v for _, v in vals)
    return (b"\x0d" + bytes(range(1, 9)) + b"Q043" + b"\x01" + bytes(12) + b"\xa0\x01\x00"
            + struct.pack("<H", len(chlo)) + chlo)


def main(out):
    syn = ip4(6, tcp(40000, 443, 0x02))
    seeds = {
        "fuzz_gdpi_ndpi": {
            "tls": flow(syn, ip4(6, tcp(40000, 443, 0x18, client_hello("www.example.com"), seq=1001))),
            "http": flow(
                ip4(6, tcp(40001, 80, 0x02)),
                ip4(6, tcp(40001, 80, 0x18, b"GET / HTTP/1.1\r\nHost: bet.example\r\nUser-Agent: x\r\n\r\n", seq=1001)),
            ),
            "dns": flow(ip4(17, udp(53000, 53, dns_query("example.com")))),
            "tls6": flow(ip6(6, tcp(40000, 443, 0x02)), ip6(6, tcp(40000, 443, 0x18, client_hello("www.example.com"), seq=1001))),
            # Hop-by-hop (8 bytes, padding) then a first fragment header before UDP (ADR-0098).
            "ext6": flow(ip6(17, udp(53000, 53, dns_query("example.com")),
                             exts=bytes([0]) + bytes([44, 0]) + bytes(6) + bytes([17, 0, 0, 1]) + bytes(4))),
            "icmp6": flow(ip6(58, bytes([128, 0, 0, 0, 0, 1, 0, 1]))),
            # Classified by Gencore's code on the LGPL core (DPI-11): gQUIC, a QUIC version
            # negotiation, DTLS and TLS records without a hello, mDNS.
            "gquic": flow(ip4(17, udp(50000, 443, gquic_chlo("www.example.com")))),
            "quic_vn": flow(ip4(17, udp(443, 50000, b"\x80\x00\x00\x00\x00\x08" + bytes(8) + b"\x08" + bytes(8)
                                         + b"\x00\x00\x00\x01"))),
            "dtls": flow(ip4(17, udp(50000, 4433, b"\x17\xfe\xfd" + bytes(8) + b"\x00\x04abcd"))),
            "tls_records": flow(ip4(6, tcp(40000, 443, 0x18, b"\x17\x03\x03\x00\x04abcd", seq=5000))),
            "mdns": flow(ip4(17, udp(5353, 5353, dns_query("printer.local")))),
        },
        # Selector byte (even: TCP, odd: UDP; bits 1-3 the port), then 2-byte-length payloads.
        "fuzz_gdpi_meta": {
            "tls": b"\x00" + seg(client_hello("www.example.com")),
            "tls_split": b"\x00" + seg(client_hello("split.example")[:40]) + seg(client_hello("split.example")[40:]),
            "dns": b"\x05" + seg(dns_query("example.com")),
            "dns_tcp": b"\x04" + seg(struct.pack("!H", len(dns_query("example.com"))) + dns_query("example.com")),
            "dhcp": b"\x07" + seg(dhcp_request("laptop1")),
            "gquic": b"\x01" + seg(gquic_chlo("www.example.com")),
        },
        "fuzz_url_lookup": {"name": b"www.Example.COM.:443", "deep": b"a.b.c.example.org"},
        "fuzz_url_db": {"empty": b"GURLCAT1" + struct.pack("<IIQ", 1, 0, 0) + b"gambling".ljust(32, b"\0") + bytes(63 * 32)},
    }
    for target, files in seeds.items():
        d = os.path.join(out, target)
        os.makedirs(d, exist_ok=True)
        for name, data in files.items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)


if __name__ == "__main__":
    main(sys.argv[1])
