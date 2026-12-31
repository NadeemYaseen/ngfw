# ADR-0182: Decrypted traffic to the IDS/IPS

- Status: accepted (2026-12-31, after TestLiveTLSCopySuricata and the lab check passed)
- Date: 2026-12-31
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

TLS inspection (ADR-0181, DPI-10) decrypts the HTTPS of chosen clients in `gencore-tlsproxy`.
Suricata still sees only the encrypted connection, so its HTTP rules, file hashes (ADR-0150) and
alert-driven blocking (ADR-0054) miss everything inside it. This was ADR-0181's open follow-up.

The constraints:

- **The proxy is unprivileged.** It has no capability and no devices (`PrivateDevices=yes`,
  ADR-0181 §5). It cannot open a packet socket or a TAP.
- **Suricata reads packets from one of three places.** It is one process with one
  configuration (render.Suricata):
  - the VPP SPAN mirror `gc-ids`, with af-packet in IDS mode, when VPP has no gsteer;
  - the gsteer TAP pair `gc-ips0`/`gc-ips1`, with af-packet in copy-mode IPS (the default
    transport, ADR-0035);
  - VPP's memif, with DPDK (transport `memif`, ADR-0099).

  Suricata refuses to mix IDS and IPS af-packet interfaces. The DPDK runmode has no af-packet
  at all, and the packaged DPDK has only the memif driver.
- **The proxy speaks HTTP, not packets.** It ends both TLS sessions and relays requests with
  `httputil.ReverseProxy`, over HTTP/1.1 or HTTP/2. There is no plaintext TCP stream to copy.
- **The proxy already logs, with a privacy choice.** It writes `web_requests` and may keep
  only host names (`log_urls` off). Suricata's own HTTP log would write the full URLs.
- **Industry practice.** Firewalls hand decrypted traffic to inspection in two ways. Palo
  Alto's decryption port mirror and Fortinet's SSL mirror send a copy, out of band.
  PolarProxy writes the decrypted sessions as synthesized TCP, usually with port 80 as the
  server port, for Suricata or Zeek. Others (ICAP, F5 SSL Orchestrator) hold each request
  for a verdict.

## Decision

### 1. A synthesized copy, after the fact

The proxy writes each relayed request and its response to Suricata as plain HTTP/1.1 on a
synthesized TCP connection. Suricata inspects it like any other traffic. The real exchange
does not wait for Suricata.

- **One synthesized connection per client connection.**
  - Addresses and source port are the real ones: the client's address and port, and the
    server's address.
  - The server port is 80, so rules for `$HTTP_PORTS` apply.
  - The connection opens with a three-way handshake on the first exchange and ends with FIN
    when the client connection closes. Each side acknowledges the other's data.
- **One exchange at a time.** HTTP/2 streams on one connection run concurrently. Each
  exchange is written whole, request then response, in the order the exchanges complete, so
  the copy is always a valid HTTP/1.1 keep-alive stream.
- **The rendering:**
  - the request line, with `Host` from the request;
  - every request and response header except `Content-Length` and `Transfer-Encoding`. These
    two are replaced by the `Content-Length` of the body as copied;
  - bodies as relayed, so still compressed when the server compressed them. Suricata
    decompresses gzip as on a real connection.
- **The limit:** each body is copied up to 256 KiB, more than Suricata inspects or hashes
  (100 KiB, `HTTPBodyLimit`). Headers are copied whole, up to 64 KiB.
- **When an exchange is written:** when its response body reaches the limit, or when it
  ends, whichever comes first. A long download is inspected as soon as its first 256 KiB
  have passed, not when it completes.
- **What is not copied:**
  - requests the proxy blocked by URL policy. They never reached the server, and the proxy
    logs them;
  - what flows after a WebSocket upgrade. The request and its 101 response are copied.

### 2. The transport: VXLAN over loopback into a kernel device

- **The device:** `gc-tlscopy`, a kernel VXLAN device in the data-plane namespace. Its MAC is
  fixed and local, and its VNI and port are fixed, on 127.0.0.1. It has no IP address and no
  IPv6.
- **How the proxy sends:** frames of up to 9000 bytes (Ethernet, then IPv4 or IPv6, then TCP)
  as UDP datagrams to 127.0.0.1:4789. That needs no capability, only `AF_INET`, which the
  proxy already has.
- **The kernel decapsulates them, and Suricata captures the device with af-packet.** The
  inner frames are addressed to another MAC, so the kernel drops them as "other host" before
  IP. They are never routed, so a copy cannot reach the network.
- **Nothing outside can inject.** The namespace's input filter (render.DPFilter) accepts
  only loopback and replies, so datagrams to port 4789 from VPP are dropped.
- **Who creates the device:** the agent, as it keeps OpenVPN's tun (hostroute.SyncTunnels,
  through privd when the agent is unprivileged). The VPP renderer asks for it, and for a
  dummy device `gc-tlssink` (below), while the proxy's TAP exists, and removes both with it.
  The Suricata package does not change; its unit already waits for every interface its
  configuration names and sets it up without IPv6.
- **Suricata restarts when its interfaces change:** af-packet and DPDK open their
  interfaces at start, and a reload does not reopen them. The renderer restarts Suricata
  when the list of capture interfaces or the capture method changes, and reloads it otherwise.
- **If Suricata is not running:** the proxy's datagrams are refused or dropped. The proxy
  counts them and goes on.
- **Back-pressure:** writing never slows the proxy. Exchanges queue to one writer (1024
  exchanges). When the queue is full the exchange is dropped whole and counted, so the
  synthesized stream stays consistent.

### 3. Suricata's configuration per transport

- **Mirror (IDS):** `gc-tlscopy` is one more af-packet interface in IDS mode.
- **gsteer TAP pair (IPS):** Suricata will not mix modes, so `gc-tlscopy` is an IPS
  interface too. Its `copy-iface` is `gc-tlssink`, a dummy device that discards what is sent
  on it. `gc-tlssink` names `gc-tlscopy` back, as `gc-ips1` names `gc-ips0`.
- **memif (DPDK):** not supported in this release. The DPDK runmode cannot also capture a
  kernel device, and adding DPDK's af_packet driver would cost a busy-polling CPU. The proxy
  then sends no copy, and the guide says so.

The copy goes to Suricata only when it would inspect the client's traffic. That means an
enabled allow rule with an IDS or IPS profile has the client's zone, or any zone, as a
source. The agent renders those networks into the proxy's configuration (`ids_sources`).

### 4. What the agent does with the copy's events

Events whose `in_iface` is `gc-tlscopy` come from a copy. The EVE consumer handles them as
follows:

- **The server port:** 80 back to 443 in every record, so the addresses and ports are those
  of the real connection.
- **Alerts:**
  - they are recorded with action `allowed`. The copy was inspected after the fact, so a drop
    rule dropped only the copy;
  - their metadata gets `gencore_source: tls-inspection`;
  - they go to alert-driven blocking as usual, with the real 5-tuple, so a profile's block
    policy ends the real connection (gdpi flow block) and can block the address;
  - an alert whose action is `blocked` (a drop rule, IPS profile) also ends the real
    connection through gdpi, whatever the profile's block policy. In an IPS profile, a drop
    rule on decrypted traffic therefore ends the connection, after the exchange that matched.
    Addresses are blocked only when the block policy says so;
  - a drop rule also ends Suricata's inspection of the copy's flow, in IDS mode too
    (Suricata 8.0.8, TestLiveTLSCopySuricata). Later exchanges on that client connection are
    not inspected, which matters little since the real connection is being ended.
- **HTTP records are not stored.** The proxy's `web_requests` already has them, with the
  operator's URL choice.
- **When URL logging is off** (`log_urls` false), the copy's records are redacted:
  - alerts' raw JSON keeps only the host name of the `http` object;
  - file records lose the file name, which is the URL's path.

## Alternatives considered

- **Hold each request for Suricata's verdict (ICAP-like):** Suricata has no verdict
  interface for application data, and a second engine (an ICAP server with signatures) is
  not in the licence-clean component set. Rejected for now; the reaction of §4 is the
  substitute.
- **Inject the copy into VPP, so gsteer and the mirror carry it in every transport, memif
  included:** synthesized packets with real addresses inside the forwarding path could be
  forwarded to the real server by one wrong rule or route, and they would need gfw sessions
  and zones of their own. Rejected; the kernel path cannot reach the network by construction.
- **A TAP the proxy writes to:** needs `/dev/net/tun` in the proxy's sandbox, and the
  injected frames enter the namespace's stack the same way. VXLAN over UDP needs nothing new
  in the sandbox.
- **A second Suricata instance for the copy:** twice the rule memory (about 450 MB with ET
  Open, ADR-0037) and a second configuration. Rejected.
- **Server port 443 in the copy:** HTTP would still be detected, but rules written for
  `$HTTP_PORTS` would miss it. Rejected; the agent restores 443 in the records.
- **A new source port per exchange:** simpler with HTTP/2, but alert-driven blocking could
  no longer find the real flow. Rejected.

## Consequences

- HTTP rules, file hashes and alert-driven blocking see inside inspected HTTPS, in the mirror
  and gsteer TAP transports, over IPv4 and IPv6.
- **Not inline:** the exchange that matched is not stopped. Later traffic on its connection
  is, when the alert's profile or rule says to block.
- **Not with memif.** It is a documented limit; a follow-up could add DPDK's af_packet
  driver or a second VPP memif.
- **Synthetic details:** the copy's TCP is synthesized, so stream anomalies on the real
  connection (TCP evasion, segmentation) are not in it. Suricata still sees the encrypted
  connection for those.
- **Cost:** CPU in the proxy to render and send the copy, and in Suricata to inspect it. Both
  are bounded by the 256 KiB body limit. On the lab VM (2 vCPU, Suricata inline with ET Open,
  2026-12-31): decrypted bulk 3,159 Mbit/s against 3,331 without the copy; new decrypted
  connections 470/s against 654, as Suricata shares the two CPUs with the proxy. Whether the
  proxy dropped copies under that load was not measured (its counters are logged every
  5 minutes, and the check restarts it).
- **Interface names, port and MAC are fixed:** `gc-tlscopy`, `gc-tlssink`, 4789 on
  127.0.0.1.

## Verification (2026-12-31)

- **TestLiveTLSCopySuricata** runs the packaged Suricata 8.0.8 on the rendered configuration
  and the devices the agent makes, in the mirror and gsteer TAP transports, over IPv4 and
  IPv6. Request rules and response-body rules alert on `gc-tlscopy` with the real client
  address and port, and the response's file is hashed. A drop rule alerts with action
  `blocked` in IPS mode. The stream stays intact after a body cut at the limit.
- Two fixes came from that test:
  - the receiving side now acknowledges every four segments. Without that, Suricata
    ignored data past the 64 KiB window;
  - a drop rule ends Suricata's inspection of the flow (§4).
- **The lab check** (`tools/lab/tls-inspection-check.sh`, lab appliance with dev bundle
  v0.0.2-400-g42e3347, Suricata inline with ET Open), passed twice:
  - the proxy's file, Suricata's capture and `gc-tlscopy` are in place;
  - a decrypted request matching an alert rule reaches the analytics with server port 443
    and action `allowed`, and the connection keeps working;
  - a decrypted request matching a drop rule ends the real connection: the next request on
    it gets no answer.
