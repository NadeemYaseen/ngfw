# Test Strategy (QA-01)

Status: accepted baseline, 2026-11-13. Owner: QA/performance engineer (TBD). Applies to every
component in `docs/plan/01-architecture.md`. Performance numbers come from `docs/plan/04-performance-targets.md`.

## 1. Principles

- Tests are the product's proof: a feature is done when its tests run in CI, not when it works on a laptop.
- Shift left: unit and conformance tests run on every PR in the virtual lab; hardware tests run nightly.
- Engine-agnostic conformance: the firewall/NAT suites run unchanged against gfw stage 1 (ACL+NAT44-ED) and gfw v2 (SFDP).
- Reproducibility: every failure has a captured artefact (pcap, VPP `show` dump, agent log bundle, ClickHouse rows).

## 2. Test pyramid per component

| Component | Unit | Integration | System / E2E |
|---|---|---|---|
| VPP plugins (gfw, gdpi, gsteer, gcap; C) | C unit tests for pure functions (hash keys, port parsers, bitmap ops); VPP `make test` harness (`test/test_*.py`: packet in, packet out, API calls); libFuzzer harnesses for every parser | `make test` scenarios with multiple interfaces and worker threads (`VPP_WORKER_COUNT`), nDPI loaded | virtual lab traffic (scapy/TRex) + CLI/API assertions |
| gencore-agent (Go) | `go test -race` table tests; renderer golden files (expected VPP API call sequences via a govpp mock) | testcontainers-go: ClickHouse, PostgreSQL; VPP in a container from our build for govpp reconciliation tests | virtual lab: config commit → VPP state → traffic |
| Gencore Central (Go) | unit per service | testcontainers (PostgreSQL, ClickHouse, NATS); contract tests on OpenAPI/protobuf | 1,000 simulated agents (CEN-10) |
| Web UI (React/TS) | vitest + Testing Library | API mock server (MSW) | Playwright against the agent in the virtual lab; visual regression; axe accessibility |
| GencoreOS | shellcheck, mkosi build in CI | boot in QEMU, RAUC A/B install/rollback matrix (QA-04) | installer ISO on lab hardware |
| Engines (Suricata/FRR/strongSwan/Kea/Unbound) | config renderers: golden files + `suricata -T`, `vtysh -C`, `swanctl --load-all` dry runs | process supervision tests (kill/restart) | interop suites |

Coverage gates (CI fails below): Go 80% statements per package (90% for `pkg/policy` and renderers);
TypeScript 70%; C plugins: every graph node exercised by at least one `make test` case; fuzzers run
≥ 10 min nightly with the corpus kept in `tests/fuzz/corpus`.

## 3. Conformance suites (`tests/conformance/`)

### 3.1 Firewall stateful behaviour (FW-07)

- Zone policy: implicit deny, first-match ordering, intra-zone default, rule enable/disable, schedules.
- Stateful: reply traffic admitted only for existing sessions; TCP handshake states (reverse SYN without
  session dropped, RST/FIN teardown timing), UDP pseudo-sessions, ICMP echo pairing, ICMP error
  association, fragments, TCP window scaling and out-of-order tolerance.
- Timeouts per protocol/state; session table exhaustion (deny new, keep established); DoS limits (FW-06).
- IPv6: extension headers, ND/RA pass-through to LCP, dual-stack rules, NAT64 (RFC 6146) basics.
- Logging: session start/end records present in ClickHouse with correct rule id and counters.

### 3.2 NAT (RFC-driven)

- RFC 4787 (UDP): endpoint-independent mapping, address-and-port-dependent filtering (NAT44-ED default), hairpinning, port parity/preservation behaviour documented, mapping refresh timers.
- RFC 5382 (TCP): mapping lifetime ≥ 2 h 4 min idle, simultaneous open, RST handling.
- RFC 5508 (ICMP): query mapping, error translation.
- RFC 7857 updates: port overloading behaviour, EIF/ADF choices.
- Port forwards, 1:1 static NAT, SNAT pools with deterministic allocation, address exhaustion handling, NAT + ACL reflect interaction (FW-03).
Tooling: `tests/conformance/nat/` scapy-driven, run by a Go harness that asserts via VPP API and pcap.

### 3.3 Interop (QA-03)

- IPsec: strongSwan↔strongSwan (Linux), ↔VyOS/pfSense; vendor images only when available at no cost; IKEv2 PSK/certs, AES-GCM, DPD, rekey, NAT-T.
- WireGuard: Linux kernel peer; mobile client config export.
- Routing: FRR↔BIRD, ↔FRR, ↔VyOS: BGP (eBGP/iBGP, communities, route maps), OSPFv2/v3, BFD failover time.
- DHCP: Kea with Windows/Linux/Android clients (option fingerprinting for TEL-07).

## 4. Performance (`tests/perf/`, PERF-01)

- TRex stateless (64B, IMIX, 1518B) NDR/PDR binary search per CSIT methodology; latency p50/p99 at 50% NDR.
- TRex ASTF for TCP sessions/s and concurrent sessions; HTTP-like with configurable object sizes for IPS/DPI tests.
- Scenarios tagged to the targets table: L3, FW 1k rules, NAT44, IPsec, WG, DPI on, IPS inline, capture on.
- Results → `gencore.perf_runs`; nightly regression gate 5% (INF-06). Reports in `docs/perf/`.

## 5. Soak, chaos, upgrade

- Soak: 72 h at 70% NDR with session churn (PERF-05); assertions: zero crashes, RSS growth < 1%, no stuck sessions.
- Chaos (QA-05): kill VPP / Suricata / agent / ClickHouse; NIC link flaps; disk full on `/data`; clock jump ±1 h; management link loss to Central (offline operation then reconciliation).
- Upgrade matrix (QA-04): N-2 → N, N-1 → N, failed health check → auto rollback, config schema migrations forward/backward, rules/feeds update while traffic flows.

## 6. Security testing

- SAST: gosec, staticcheck, CodeQL (Go/TS/C); clang-tidy for plugins.
- Fuzzing (SEC-03): libFuzzer on gfw/gdpi/gcap parsers and nDPI boundary wrappers; go-fuzz on the IPFIX mapper, EVE decoder, config loader, policy validator.
- DAST: OWASP ZAP baseline against agent and Central APIs in CI; authz matrix tests (every endpoint × every role).
- Dependencies: grype on SBOM, fail on critical; license check (`tools/check-deps-registered.sh`).
- Penetration test before GA (SEC-06); re-test on every major.

## 7. Environments

| Environment | Purpose | Trigger |
|---|---|---|
| Developer laptop / containers | unit, renderer goldens, UI tests | pre-commit, PR |
| Virtual lab (INF-03, KVM, virtio) | conformance, E2E, chaos-lite, upgrade | PR (smoke) + nightly (full) |
| Physical lab (LAB-01, ENT-24 + TRex) | performance, NIC/driver matrix, soak | nightly + release |
| Design-partner sites (Phase 3) | beta telemetry, real traffic | continuous |

## 8. Test data

- Synthetic policies: generators for 100/1k/10k rules (`tests/conformance/gen`).
- Traffic: curated pcaps (TLS 1.3, QUIC, DNS, SIP; malware samples only from public, permissively licensed corpora); replay with tcpreplay/TRex; no customer data in repos.
- Golden datasets for ClickHouse analytics queries (fixed seed) to detect query regressions.

## 9. Defect severity and exit criteria

| Sev | Definition | Fix SLA |
|---|---|---|
| S1 | data-plane crash, traffic stop, security bypass, data loss | blocks release; hotfix ≤ 72 h |
| S2 | feature broken without workaround, perf regression > 10% | fix before next release |
| S3 | broken with workaround, UI defect | scheduled |
| S4 | cosmetic/docs | backlog |

Release exit: no open S1/S2; all CI stages green; perf report within targets for that phase; upgrade matrix passed; SBOM published; release notes and docs updated; soak run completed for minor/major releases.

## 10. CI stages (maps to `.github/workflows/ci.yml`)

1. lint (go vet/golangci-lint, eslint, shellcheck, markdownlint, clang-format)
2. unit (go test -race, vitest, C unit)
3. build (agent, web; VPP packages nightly)
4. schema (ClickHouse migrations, policy JSON Schema up to date)
5. integration (testcontainers)
6. virtual-lab smoke (PR) / full conformance (nightly)
7. security (SBOM, grype, CodeQL, ZAP baseline nightly)
8. performance (nightly on physical lab, regression gate)
