# ADR-0096: Plugin tests as Go tests against the packaged VPP

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (product owner), Claude (contractor)

## Context

QA-02 asks for tests of the Gencore VPP plugins (gdpi, gfw, gsteer, gshape) at the plugin
level. The task was written for VPP's own `make test` framework, which is Python (scapy) and
runs against a VPP built from source in the tree.

What was already covered:

- The live renderer tests (`agent/internal/vpprender`, `TestLive*`, ADR-0026) drive the plugins
  through the agent, with real traffic between network namespaces. They test what the agent
  sends, which is always well formed.
- The fuzz targets (ADR-0095) cover the parsers that do not need VPP: the URL category
  database and nDPI as gdpi drives it.

What was not covered:

- **The binary API with arguments the agent never sends.** Anything that can reach VPP's API
  socket can send them: out-of-range indexes, interfaces that do not exist, counts that
  disagree with a message's length.
- **The nodes with packets the live tests never make**: IP options, later fragments,
  transport headers cut short by the IP length, protocols gdpi does not track.

## Decision

Write the plugin tests in Go, in `agent/internal/plugintest`. They run against the disposable
VPP of `tools/vpp-dev` with the packaged plugins, the same set-up the live tests use, and run
in the `live` CI workflow after them.

- **API contract (`api_test.go`).**
  - Truncated messages and counts larger than the message: VPP's API layer must drop them,
    and VPP must keep answering.
  - Bad arguments: every check a handler makes must refuse the request with a non-zero
    retval and leave the plugin's state unchanged.
  - Replies carry no stale memory. Fields a handler does not set must be zero. The plugins
    reply with `REPLY_MACRO2_ZERO`; VPP's `REPLY_MACRO2` does not clear the buffer.
- **Nodes (`node_test.go`).** VPP's packet generator replays hand-built packets from a pcap
  file into `ip4-input` on a `pg` interface. The test then reads `show gdpi flows` and the
  node counters through `cli_inband`. It checks:
  - classification with the host name and URL categories (TLS SNI and HTTP Host);
  - ICMP;
  - that packets with IP options are punted by VPP before the feature arc;
  - that the packets gdpi must leave alone are counted and do not become flows.

## Alternatives considered

- **VPP's `make test` framework.** Rejected:
  - it needs a VPP source tree built in the test job, about an hour in our CI;
  - it would test against that build, not the packages we ship;
  - it would make the plugin tests Python and scapy, a second test stack beside the Go
    live tests.
- **Only the live tests.** Rejected: they cannot send what the agent never sends, which is
  exactly what a plugin must survive.

## Consequences

- The tests found three defects, all fixed:
  - **Unzeroed replies.** `REPLY_MACRO2` replies, e.g. `gdpi_url_db_get` without a database,
    returned whatever an earlier message left in the buffer: an information leak to any API
    client. All plugin replies now use the `_ZERO` forms.
  - **gdpi enabled twice ran twice.** VPP adds a feature to an interface's chain once per
    enable. A second `gdpi_enable_disable` put gdpi in the chain twice: every packet was
    inspected and counted twice. The agent sends the enable once, but could send it again
    after an interface was recreated. Enabling an enabled interface is now a no-op.
  - **A deleted interface stayed enabled.** gdpi and gsteer kept a deleted interface in their
    state, so a new interface that VPP gave the same index looked enabled already. They now
    forget an interface when it is deleted.
- Packets need a hand-written builder (`packets.go`). It is small, and the packets it makes
  are visible in the tests.
- `cli_inband` output is not a stable interface. The tests parse only the flow lines and
  counter names that gdpi itself defines; a change to them breaks the tests on purpose.
- QA-02 is done for gdpi's nodes. gfw, gsteer and gshape nodes are covered by the live tests
  (ADR-0026) and keep their API contract tests here.
