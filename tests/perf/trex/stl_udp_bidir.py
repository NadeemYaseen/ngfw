"""TRex stateless (STL) profile: bidirectional UDP, 64B or IMIX, many 5-tuples (PERF-01 / LAB-02).

Loaded by TRex's STL client (``run_ndr.py``) or interactively::

    trex-console> start -f stl_udp_bidir.py -t frame_size=imix,flows=65536 -m 10% -p 0 1

Tunables (``-t k=v,...``):
  frame_size  "64" | "imix" | any int (bytes incl. CRC)        default "64"
  flows       number of distinct 5-tuples per direction         default 65536
  src_net     client prefix (/16 base used for the varying part) default "10.1.0.0"
  dst_net     server prefix                                      default "10.2.0.0"
  dst_port    fixed destination port                             default 8080
  latency     1 = add a 1 kpps latency stream per direction      default 1

Port 0 is the LAN side of the appliance, port 1 the WAN side (see tools/lab/README.md).
Traffic uses the appliance's zone/NAT rules: LAN->WAN flows are SNAT'd; the reverse direction uses
the WAN pool address as destination, so for NAT tests run unidirectional (``-p 0``) or use the ASTF
profile, which follows the translated 5-tuple naturally.

Requires TRex >= v3.06 (Apache-2.0, https://github.com/cisco-system-traffic-generator/trex-core).
"""

from trex.stl.api import (  # noqa: E402  (provided by TRex's client package on PYTHONPATH)
    Ether,
    IP,
    STLFlowLatencyStats,
    STLPktBuilder,
    STLProfile,
    STLScVmRaw,
    STLStream,
    STLTXCont,
    STLVmFixIpv4,
    STLVmFlowVar,
    STLVmWrFlowVar,
    UDP,
)

# Simple IMIX: 7:4:1 of 64/594/1518 (classic tri-modal mix used in CSIT and most vendor datasheets)
IMIX = [(64, 7), (594, 4), (1518, 1)]
PAYLOAD_MIN = 64 - 14 - 20 - 8 - 4  # ethernet + ipv4 + udp + crc


class STLUdpBidir:
    def __init__(self):
        self.frame_size = "64"
        self.flows = 65536
        self.src_net = "10.1.0.0"
        self.dst_net = "10.2.0.0"
        self.dst_port = 8080
        self.latency = 1

    @staticmethod
    def _nets(base: str, n: int):
        """Return (first, last) IPv4 host addresses covering n hosts starting at base + .0.10"""
        a, b, _, _ = (int(x) for x in base.split("."))
        start = (a << 24) | (b << 16) | 10
        end = start + max(n - 1, 0)

        def fmt(v):
            return "%d.%d.%d.%d" % ((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)

        return fmt(start), fmt(end)

    def _vm(self, direction: int):
        """Field engine: vary source address and source port over `flows` tuples."""
        src_base = self.src_net if direction == 0 else self.dst_net
        lo, hi = self._nets(src_base, self.flows)
        return STLScVmRaw(
            [
                STLVmFlowVar(name="src", min_value=lo, max_value=hi, size=4, op="inc"),
                STLVmWrFlowVar(fv_name="src", pkt_offset="IP.src"),
                STLVmFlowVar(name="sport", min_value=1025, max_value=65000, size=2, op="random"),
                STLVmWrFlowVar(fv_name="sport", pkt_offset="UDP.sport"),
                STLVmFixIpv4(offset="IP"),
            ],
            cache_size=min(self.flows, 4096),
        )

    def _pkt(self, size: int, direction: int):
        if direction == 0:
            src, dst = self._nets(self.src_net, 1)[0], self._nets(self.dst_net, 1)[0]
        else:
            src, dst = self._nets(self.dst_net, 1)[0], self._nets(self.src_net, 1)[0]
        base = Ether() / IP(src=src, dst=dst) / UDP(sport=1025, dport=int(self.dst_port))
        pad = max(size - 4 - len(base), 0)  # 4 = CRC added by the NIC
        return base / ("x" * pad)

    def _streams(self, direction: int):
        if str(self.frame_size).lower() == "imix":
            sizes = IMIX
        else:
            sizes = [(int(self.frame_size), 1)]
        streams = []
        for size, weight in sizes:
            streams.append(
                STLStream(
                    packet=STLPktBuilder(pkt=self._pkt(size, direction), vm=self._vm(direction)),
                    mode=STLTXCont(percentage=weight),
                )
            )
        if int(self.latency):
            # dedicated latency stream, pg_id 10+direction, fixed 1 kpps, 128B so it is not dropped first
            streams.append(
                STLStream(
                    packet=STLPktBuilder(pkt=self._pkt(128, direction)),
                    mode=STLTXCont(pps=1000),
                    flow_stats=STLFlowLatencyStats(pg_id=10 + direction),
                )
            )
        return streams

    def get_streams(self, direction=0, tunables=None, **kwargs):
        tunables = tunables or {}
        for k, v in {**tunables, **kwargs}.items():
            if hasattr(self, k):
                setattr(self, k, v)
        return self._streams(direction)


def register():
    return STLUdpBidir()
