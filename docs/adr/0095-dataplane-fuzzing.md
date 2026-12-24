# ADR-0095: Fuzzing the data-plane plugins

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (product owner), Claude (contractor)

## Context

SEC-03 asks for fuzzing of the parsers that see untrusted input. The Go side has 20 fuzz
targets in the weekly `fuzz` job; the C plugins had none.

What the plugins parse from the network:

- **gdpi** admits IPv4 packets (header length, fragment offset, protocol, ports) and hands
  them to **nDPI**. nDPI dissects hundreds of protocols in the VPP worker threads: a crash there
  stops the data plane. When a flow is classified, gdpi looks its host name (TLS/QUIC SNI, HTTP
  Host) up in the URL category database (ADR-0089).
- **gdpi** maps the URL category database. The agent writes that file, but a truncated or
  corrupt one must be refused, never read past.
- **gfw** takes its 5-tuple from the ACL plugin (`fill_5tuple`, VPP's code). **gsteer** and
  **gshape** read a few header fields with bounds checks (`gsteer_key`, `gshape_hash`). gcap
  does not exist as a plugin; capture is in gdpi and only writes.

The plugin code uses VPP types and runs inside VPP's graph. A fuzz target that needs a running
VPP is slow (thousands of runs a second at best) and hard to keep working.

nDPI is fuzzed upstream (OSS-Fuzz), but against its development branch, not the 5.0 release we
pin (ADR-0031), and not with the call sequence gdpi uses.

## Decision

1. **Code that reads untrusted input lives in headers without VPP types**, used by the plugin
   and by the fuzz targets alike, so the fuzzed code is the code that ships:
   - `gdpi/urldb.h`: the database layout, `gdpi_url_db_check`, `gdpi_url_lookup_entries`;
   - `gdpi/pkt.h`: `gdpi_ip4_admit` (which packets gdpi tracks, and their ports) and
     `gdpi_ndpi_len` (how much of the packet nDPI reads).
2. **libFuzzer targets in `dataplane/fuzz`**, built with clang, AddressSanitizer and UBSan in
   a container (`dataplane/fuzz/Dockerfile`, `run.sh`):
   - `fuzz_url_lookup`: host names against a small database, checked against a slow reference
     implementation, so a wrong answer fails like a crash;
   - `fuzz_url_db`: database images through the check, then lookups in the ones that pass;
   - `fuzz_gdpi_ndpi`: the packets of one flow through gdpi's admission and the pinned nDPI.
     nDPI is built from `NDPI_TAG` with the same sanitizers and coverage instrumentation, set up
     as gdpi sets it up. Packets of another 5-tuple are not given to the flow, as in gdpi. Then
     the flow's name goes into the URL lookup, as `gdpi_finish` does.
   - Seeds (`seeds.py`) are flows nDPI classifies: TLS with SNI, HTTP with Host, DNS.
3. **UBSan's alignment check is off.** nDPI reads packet fields with unaligned loads
   throughout. x86-64, the only appliance target, does them in hardware. Every other UBSan
   check, and every ASan check, aborts the run.
4. **The weekly `fuzz` workflow runs them**, 15 minutes per target, and keeps the corpus
   between runs (Actions cache). A failure uploads the crashing inputs.

## Alternatives considered

- **Fuzzing through VPP** (packets into a running VPP with the plugins, e.g. from a pcap
  mutator): covers the whole graph, but runs about a thousand times slower than libFuzzer and
  needs hugepages and a privileged container. Kept for the live tests, which cover the
  integration.
- **Relying on nDPI's OSS-Fuzz coverage**: it fuzzes nDPI's development branch, with nDPI's own
  callers. Rejected as the only defence: we ship 5.0 and call it our way.
- **VPP's `make test` framework**: these are unit and integration tests in Python against a
  running VPP (QA-02), not coverage-guided fuzzing.

## Consequences

- Five minutes of the nDPI target ran 8.5 million flows with 6,455 edges covered and found
  nothing reachable from gdpi.
- Without the 5-tuple rule, the target found an nDPI 5.0 defect: packets of several flows fed
  into one flow struct made `ndpi_free_flow` free a pointer from the wrong member of the
  `protos` union (TLS server names over another dissector's data). gdpi keys flows by their
  5-tuple in both directions, so it cannot feed nDPI that way. Recorded here; to be reported
  upstream with a reproducer, and rechecked when nDPI is next upgraded.
- The headers keep the plugin's behaviour: the live gdpi tests (URL categories, IPS bypass,
  alert blocking, capture, client rates, QoS, queues, WAN pinning, firewall) pass on the build.
- More targets follow the same pattern when a plugin starts parsing something new: move the
  parser into a header without VPP types and add a target.
- Test tooling only: clang and LLVM are registered in the dependency policy as not shipped.
