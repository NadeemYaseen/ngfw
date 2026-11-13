"""TRex advanced stateful (ASTF) profile: HTTP-like TCP connection churn (PERF-01).

Measures new-sessions-per-second and concurrent-session capacity of the stateful firewall/NAT
(targets in docs/plan/04-performance-targets.md: >=500k cps at 0.1, >=2M cps at GA on ENT-24).
Each connection: client sends a small HTTP GET, server answers with ``resp_bytes`` bytes, both close.
Being stateful, TRex follows the NAT'd 5-tuple, so this works through nat44-ed unlike the STL profile.

Run (TRex started with ``--astf``)::

    ./astf_console.py -s <trex-ip>
    trex> start -f astf_http_churn.py -t cps=100000,resp_bytes=1024 -m 1 -d 60

Tunables:
  cps         connections per second per template           default 1000 (scale with -m multiplier)
  resp_bytes  server response body size                     default 1024
  clients     size of client address pool (10.1.x.x)        default 65535
  servers     size of server address pool (10.2.x.x)        default 255
  keepalive   seconds a connection stays open after reply   default 0 (pure churn)

Requires TRex >= v3.06 (Apache-2.0).
"""

from trex.astf.api import (  # noqa: E402  (provided by TRex's client package on PYTHONPATH)
    ASTFAssociationRule,
    ASTFCapInfo,
    ASTFGlobalInfo,
    ASTFIPGenDist,
    ASTFIPGen,
    ASTFIPGenGlobal,
    ASTFProfile,
    ASTFProgram,
    ASTFTCPClientTemplate,
    ASTFTCPServerTemplate,
    ASTFTemplate,
)

HTTP_REQ = (
    "GET /index.html HTTP/1.1\r\nHost: perf.gencore.lab\r\nUser-Agent: trex-astf\r\n"
    "Accept: */*\r\nConnection: close\r\n\r\n"
)


def _http_resp(body_len: int) -> str:
    head = "HTTP/1.1 200 OK\r\nServer: trex-astf\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
    return (head % body_len) + ("y" * body_len)


class Prof1:
    def __init__(self):
        self.cps = 1000
        self.resp_bytes = 1024
        self.clients = 65535
        self.servers = 255
        self.keepalive = 0

    @staticmethod
    def _ip(base: str, n: int) -> str:
        a, b, c, d = (int(x) for x in base.split("."))
        v = ((a << 24) | (b << 16) | (c << 8) | d) + n
        return "%d.%d.%d.%d" % ((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)

    def create_profile(self):
        prog_c = ASTFProgram()
        prog_c.send(HTTP_REQ)
        prog_c.recv(len(_http_resp(int(self.resp_bytes))))
        if int(self.keepalive):
            prog_c.delay(int(self.keepalive) * 1_000_000)

        prog_s = ASTFProgram()
        prog_s.recv(len(HTTP_REQ))
        prog_s.send(_http_resp(int(self.resp_bytes)))

        ip_gen_c = ASTFIPGenDist(ip_range=["10.1.0.10", self._ip("10.1.0.10", int(self.clients) - 1)], distribution="seq")
        ip_gen_s = ASTFIPGenDist(ip_range=["10.2.0.10", self._ip("10.2.0.10", int(self.servers) - 1)], distribution="seq")
        ip_gen = ASTFIPGen(glob=ASTFIPGenGlobal(ip_offset="1.0.0.0"), dist_client=ip_gen_c, dist_server=ip_gen_s)

        tmpl_c = ASTFTCPClientTemplate(program=prog_c, ip_gen=ip_gen, cps=float(self.cps), port=8080)
        tmpl_s = ASTFTCPServerTemplate(program=prog_s, assoc=ASTFAssociationRule(port=8080))
        template = ASTFTemplate(client_template=tmpl_c, server_template=tmpl_s)

        # Keep TRex's own TCP stack out of the way of the measurement: large windows, no delayed ack.
        glob_c = ASTFGlobalInfo()
        glob_c.tcp.rxbufsize = 65536
        glob_c.tcp.txbufsize = 65536
        glob_s = ASTFGlobalInfo()
        glob_s.tcp.rxbufsize = 65536
        glob_s.tcp.txbufsize = 65536

        return ASTFProfile(
            default_ip_gen=ip_gen,
            templates=template,
            default_c_glob_info=glob_c,
            default_s_glob_info=glob_s,
            cap_list=[],  # programmatic templates only; ASTFCapInfo kept importable for pcap-replay variants
        )

    def get_profile(self, tunables, **kwargs):
        for k, v in {**(tunables or {}), **kwargs}.items():
            if hasattr(self, k):
                setattr(self, k, v)
        return self.create_profile()


def register():
    return Prof1()


_ = ASTFCapInfo  # silence unused-import linters; see cap_list note above
