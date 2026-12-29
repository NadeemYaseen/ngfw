# License Policy and Dependency Register

Owner rule (2026-11-13): *"This will be our product completely — don't involve or put
something that needs buying or whose license prohibits."*

## Policy

| Class | Licenses | Allowed use |
|---|---|---|
| **Permissive** | Apache-2.0, MIT, BSD-2/3, ISC, MPL-2.0 (file-level), Zlib, OpenSSL/Apache | Link, modify, embed, redistribute. Preferred. |
| **Weak copyleft** | LGPL-2.1 / LGPL-3.0 | **Dynamic linking only**, unmodified or with our modifications published for that library only. Never statically link into proprietary code. |
| **Strong copyleft** | GPL-2.0 / GPL-3.0 | **Separate process only**, communicating via sockets/files/shared memory protocols. We ship unmodified upstream packages; if we patch, we publish the patched source of that package only. Never link. |
| **Network copyleft** | AGPL-3.0 | **Forbidden** inside the product. External integration via public API only (e.g. a customer's own MISP). |
| **Source-available / proprietary** | SSPL, BSL, Elastic-2.0, commercial EULAs, OEM-only | **Forbidden.** |
| **Data licenses** | CC0, CC-BY-4.0 (attribution in UI "About"), public domain | Allowed. CC-BY-SA data: allowed only if kept as separate data files and attributed; **CC-BY-NC forbidden**. |

Procedure: before adding a dependency, append a row to the register below, with license
verified from the upstream LICENSE file (not from a blog). Record SPDX identifier.
Generate an SBOM (CycloneDX via `syft`, Apache-2.0) in CI for every image.

## Dependency register

### Data plane

| Component | Version target | SPDX | Integration | Status |
|---|---|---|---|---|
| FD.io VPP | 26.06 (track 26.10) | Apache-2.0 | core of gencore-dp; our plugins link against it | approved |
| DPDK | 26.07 (as VPP 26.10 builds it, `build/external/packages/dpdk.mk`) | BSD-3-Clause | VPP driver backend, statically in `dpdk_plugin.so` | approved |
| rdma-core | 64.0 (as VPP 26.10 builds it) | (Linux-OpenIB/BSD OR GPL-2.0) dual | VPP rdma plugin and DPDK mlx drivers (Mellanox), static | approved (BSD option) |
| Intel IPsec Multi-Buffer (intel-ipsec-mb) | 2.0.2 (as VPP 26.10 builds it) | BSD-3-Clause | static in VPP's `ipsecmb` crypto engine and DPDK's crypto drivers | approved |
| quicly (vpp-quic fork) and picotls | 0.1.6-vpp | MIT | static in VPP's QUIC/TLS plugins (shipped in vpp-plugin-core, not loaded: plugins.allowlist) | approved |
| libxdp (xdp-tools) and libbpf | 1.5.5 | (LGPL-2.1 OR BSD-2-Clause) dual | static in VPP's af_xdp plugin (loaded: plugins.allowlist); the plugin runs the data ports of machines without an IOMMU (ADR-0172). The BPF programs libxdp embeds (its XDP dispatcher and the AF_XDP redirect) declare license "GPL" to the kernel: they run inside Linux, a separate program, and link nothing of ours | approved (BSD option) |
| nDPI (libndpi) 5.0 | 5.0 (ADR-0031) | LGPL-3.0-or-later | **test oracle only** since DPI-11 (`NDPI_REF_TAG`): built in `dataplane/test/Dockerfile.meta` to compare gdpi's classification and extractors against; never shipped. Shipped in 0.0.1 and 0.0.2 (dynamic link from gdpi) | approved (tests only) |
| nDPI (libndpi) 6.0, LGPL core (DPI-11, ADR-0137) | 6.0 (commit 1a529339, `NDPI_COMMIT` checked) | LGPL-3.0-or-later (core); tls.c, quic.c, dns.c, dhcp.c ntop dual licence, **not built** | **dynamic link** from gdpi (`libndpi.so.6`), built by `dataplane/ndpi/configure.sh` + `prepare.sh` with the four dual-licensed dissectors removed (audit fails on any other marked file or a change in their 104 functions) and initialised `NDPI_LICENSE_FOR_PROFIT_LGPL`; Gencore stubs `gencore_lgpl_core.c` (LGPL-3.0-or-later) and the build scripts shipped in `gencore-libndpi`'s `gencore-changes/`; CI checks the shipped library (no removed function, NEEDED libc/libm only) | approved with constraint (in use from the next release; see release notes) |
| JA4 TLS client fingerprint (method, FoxIO) | JA4 as computed by nDPI 5.0, and since ADR-0128 by Gencore's extractor from the specification | BSD-3-Clause (JA4 only; FoxIO states no patent claims) | a fingerprint format; gdpi computes it (Gencore's extractor, nDPI's as fallback) and exports it (ADR-0102, ADR-0128). The other JA4+ methods are not used (below) | approved |
| OpenSSL libcrypto (Debian `libssl3t64`, build `libssl-dev`) | 3.x (Debian's; 3.5 in trixie) | Apache-2.0 | **dynamic link** from the gdpi plugin (ADR-0128): HKDF/HMAC-SHA-256 and AES-128 (ECB, GCM) for QUIC Initial keys, SHA-256 for JA4. Already on the appliance as a dependency of VPP and its crypto_openssl plugin | approved |
| nDPI test captures (`tests/cfgs/default/pcap` of the pinned nDPI tag) | as `dataplane/VERSIONS` | LGPL-3.0 (nDPI repository) | test data only: `dataplane/test/meta.sh` compares Gencore's extractors with nDPI on them in a container (ADR-0128); never shipped, not copied into this repository | approved (not shipped) |
| vpp-ndpi (reference code) | git (2026) | Apache-2.0 | code may be borrowed with NOTICE attribution | approved as reference |
| sfw (justindthomas) | git | LGPL-3.0 OR GPL-3.0 | **reference only**, no code copy | reference only |
| TRex | latest | Apache-2.0 | lab traffic generator (not shipped) | approved |
| clang, LLVM (libFuzzer, AddressSanitizer, UBSan runtimes; Debian `clang`, `llvm`, `libclang-rt-dev`) | Debian 13 (LLVM 19) | Apache-2.0 WITH LLVM-exception | test tooling only: the data-plane fuzz targets (`dataplane/fuzz`, SEC-03) build in a container; never shipped | approved (not shipped) |

### Security engines (separate processes)

| Component | Version | SPDX | Integration | Status |
|---|---|---|---|---|
| Suricata | 8.0.x | GPL-2.0-only | separate process; memif/DPDK capture; EVE JSON over unix socket | approved (process boundary) |
| DPDK (Debian trixie packages, librte-*) | 24.11 (Debian's) | BSD-3-Clause | linked dynamically by the gencore-suricata build for its DPDK capture (net_memif PMD, ring mempool driver; IDS-03); runtime packages from Debian, not bundled | approved |
| Vectorscan (libhs, Hyperscan fork) | 5.4.11 (Debian's) | BSD-3-Clause | dynamic link from Suricata (pattern matcher `mpm-algo: hs`, which Suricata recommends; ADR-0037 addendum); chosen over Intel Hyperscan, whose releases after 5.4 are no longer open source (unverified) | approved |
| libnuma (numactl) | 2.0.x (Debian's) | LGPL-2.1-only | dynamic link from Suricata's DPDK build (inside the GPL process) | approved (dynamic) |
| libmagic (file) | 5.46 (Debian's) | BSD-2-Clause | dynamic link from Suricata (file types of `fileinfo` records, ADR-0150); linked since the first gencore-suricata build, registered 2026-12-27 | approved |
| libdaq (for optional Snort path) | 3.x | GPL-2.0 | not shipped in v1 | deferred |
| Zeek (upstream OBS package `zeek-9.0-core`, project `security:zeek`, `Debian_13`) | 9.0.2 (LTS; SHA-256 pinned in `dataplane/VERSIONS`) | BSD-3-Clause; bundled parts per its `COPYING-3rdparty`: BSD (broker, CAF, spicy, paraglob, libkqueue, IXWebSocket), MIT (c-ares, prometheus-cpp, cppzmq, RapidJSON, doctest), Apache-2.0 (highwayhash), BSL-1.0 (expected-lite, out_ptr), public domain (SQLite); RapidJSON's JSON-License test files are not in the binary | separate process (IDS-10, ADR-0126): the optional network sensor in the data-plane namespace on its own VPP SPAN TAP; the agent renders its script and reads its JSON log files; never linked. Debian 13 ships no zeek package (checked 2026-12-24). The `.deb` carries no licence texts: `engines/zeek/fetch.sh` fetches `COPYING` and `COPYING-3rdparty` of tag v9.0.2 for the bundle. Installed and run in a Debian 13 container 2026-12-24; on the appliance unverified | approved (process boundary) |
| Zeek's runtime libraries (Debian `libpcap0.8t64`, `libmaxminddb0`, `libzmq5`, `libkrb5-3`) | Debian 13's | BSD-3-Clause (libpcap), Apache-2.0 (libmaxminddb), MPL-2.0 (libzmq), MIT (krb5) | linked dynamically by Zeek only (inside its process); from Debian, not bundled. No MaxMind database is shipped or used | approved |
| strongSwan | 6.x | GPL-2.0-or-later | separate process; vpp-sswan plugin (Apache, in VPP tree) | approved (process boundary); shipped again since ADR-0077: charon-systemd negotiates all IKEv2, ESP stays in VPP (stock Debian packages, no plugin of ours) |
| OpenVPN (Debian `openvpn`) | 2.6.x (Debian's; 2.6.14 tested) | GPL-2.0-only with the OpenSSL linking exception | shipped (2026-12-24, DP-20, ADR-0113): the OpenVPN server, a separate process in the data-plane namespace started by the agent's own unit with a configuration the agent renders; the agent talks to it only over its management socket (text protocol); never linked. Also in the dev VPP container and the OpenVPN integration test image | approved (process boundary) |
| FRR | 10.x | GPL-2.0-or-later | separate process via linux-cp; configured via vtysh/northbound | approved (process boundary) |
| pppd (Debian `ppp`) | 2.5.x | BSD-style and GPL-2.0-or-later (per file; the PPPoE plugin is GPL) | separate process in the data-plane namespace for the PPPoE WAN client (DP-13, ADR-0051) and, with its `radius.so` plugin (BSD-style, from radiusclient), for each PPPoE server session (DP-17, ADR-0092); configured by the agent through options files and ip-up/ip-down hooks; the plugin talks RADIUS to the agent over UDP; never linked | approved (process boundary) |
| rp-pppoe `pppoe-server` (Debian `pppoe`) | 4.x | GPL-2.0-or-later | shipped (2026-12-23, DP-17, ADR-0092): the PPPoE server's discovery daemon, a separate process in the data-plane namespace started by systemd with arguments the agent renders; never linked. Also the access concentrator in the lab and the dev VPP container | approved (process boundary) |
| nftables `nft` (Debian `nftables`) | 1.1.x (Debian's) | GPL-2.0-only | separate process: the agent runs `nft -c -f` / `nft -f` to load the data-plane namespace filter (ADR-0068); never linked (libnftables not used) | approved (process boundary) |
| tpm2-tools (Debian `tpm2-tools`, with its tpm2-tss libraries) | 5.x (Debian's; tested with 5.6) | BSD-3-Clause (tpm2-tools), BSD-2-Clause (tpm2-tss), Debian packaging GPL-3 | separate process: the agent runs `tpm2_createprimary`, `tpm2_create`, `tpm2_load` and `tpm2_unseal` to seal its key-encryption key to the TPM 2.0 (SEC-05, ADR-0124); never linked. Licences read from the packages' Debian copyright files 2026-12-24 | approved (process boundary) |
| Kea DHCP | 2.6+ | MPL-2.0 | separate process, hook/REST API; DHCPv4 (`kea-dhcp4-server`) and since ADR-0078 DHCPv6 (`kea-dhcp6-server`), both with the `lease_cmds` hook | approved |
| dhcpcd (Debian `dhcpcd-base`) | 10.x | BSD-2-Clause | test tooling only: the DHCPv6 client of the live test in the dev VPP container (ADR-0078) | approved (not shipped) |
| net-snmp `snmpd` (Debian `snmpd`) | 5.9.x (Debian's) | BSD-style (net-snmp's COPYING: CMU/UCD, Networks Associates, Sun, Sparta, Cisco, Fabasoft parts; all BSD-like) | separate process in the host's namespace for read-only SNMP (ENG-06, ADR-0080); the agent writes its configuration and talks to it over AgentX (our own RFC 2741 implementation, nothing linked) | approved |
| net-snmp client tools (Debian `snmp`) | 5.9.x | BSD-style | test tooling only: snmpwalk/snmpget in the live SNMP test in the dev VPP container | approved (not shipped) |
| FreeRADIUS (Debian `freeradius`) | 3.2.x | GPL-2.0 | test tooling only: the RADIUS server of the captive-portal integration test (FW-15, ADR-0112), run as a separate process in a container; never shipped, never linked | approved (not shipped) |
| Mailpit (docker.io/axllent/mailpit) | 1.21.8 | MIT | test tooling only: the SMTP sink of the report and notification mail integration tests (ADR-0111); never shipped | approved (not shipped) |
| go-agentx (`github.com/posteo/go-agentx`) | — | LGPL-3.0 with a static-linking exception | evaluated for the AgentX subagent and **not used**: LGPL with static linking is outside this policy; the subagent is our own (ADR-0080) | rejected |
| Unbound | 1.2x | BSD-3-Clause | separate process; RPZ for DNS filtering | approved |
| chrony | 4.x | GPL-2.0 | separate process | approved |
| ET Open rules | daily | BSD (most), GPL-2.0 (some SIDs) | data, redistributed with headers intact | approved; checked on every install: the agent writes NOTICE with the GPL-2.0 SIDs and keeps the feed's licence files (IDS-07, done 2026-12-23) |
| abuse.ch feeds (URLhaus, ThreatFox, SSLBL, Feodo, MalwareBazaar) | live | CC0-1.0 | data | approved |
| Tor exit lists (Tor Metrics CollecTor, `recent/exit-lists`, TorDNSEL format) | hourly, fetched by `gencore-release feeds --tor-exits` (ENG-05) | CC0-1.0 ("Data on this site is freely available under a CC0 no copyright declaration", metrics.torproject.org, read 2026-12-29) | data: the exit addresses, signed as the feed `feeds/tor-exits.txt`. The bulk list on check.torproject.org holds the same addresses (1,344 of 1,344 on 2026-12-29) but states no licence, so it is not used. "Tor" is a trademark of The Tor Project: the product names the source, not as an endorsement | approved |
| UT1 URL blacklists | live, fetched by the appliance (ADR-0089) | CC-BY-SA-4.0 | separate data files with attribution: the lists and the database built from them stay data, never code; the UI and API show the attribution | approved with constraint; in use (DPI-09) |
| Spamhaus DROP/EDROP | live | **custom terms; commercial use needs confirmation** | — | **blocked until verified** |

### Management / agent

| Component | Version | SPDX | Integration | Status |
|---|---|---|---|---|
| Go toolchain | 1.24+ | BSD-3-Clause | all services | approved |
| govpp (go.fd.io/govpp) | 0.13.0 | Apache-2.0 | VPP binary/stats API | approved |
| GoFlow2 (github.com/netsampler/goflow2/v2) | 2.2.7 | BSD-3-Clause | embedded library: `decoders/netflow` for IPFIX/NetFlow decode in the agent collector (TEL-03); in Central's third-party flow collector (TEL-09, ADR-0125) also `decoders/netflowlegacy`, `decoders/sflow`, `producer/proto` and `pb` (sampling-rate handling; pulls google.golang.org/protobuf, BSD-3, already in the tree). Its Kafka/GeoIP transports and binaries are not imported | approved |
| gosnmp (github.com/gosnmp/gosnmp) | 1.47.0 | BSD-2-Clause (parts from Go, BSD-3-Clause) | embedded library in Central: SNMP v2c/v3 polling of IF-MIB interface names for third-party flow sources (TEL-09, ADR-0125); no runtime dependencies (golang/mock, testify are test-only) | approved |
| ClickHouse | 26.8.75.5 (os/VERSIONS) | Apache-2.0 | analytics store (appliance-local + Central; ClickHouse Keeper, the same package, coordinates a Central cluster, ADR-0107); in the GencoreOS image from 2026-12-23 (ADR-0087), packages pinned by SHA-256; unmodified, with its licence and notices in /usr/share/doc/clickhouse-* | approved |
| PostgreSQL | 17/18 (CI and dev use 18-alpine) | PostgreSQL License | Central: config/inventory/IAM/audit | approved |
| NATS + JetStream | 2.11+ | Apache-2.0 | appliance↔Central event bus (optional; gRPC default) | approved |
| gRPC-Go, protobuf | latest | Apache-2.0 / BSD-3 | APIs | approved |
| React, TypeScript, Vite | latest | MIT / Apache-2.0 | web UI | approved |
| Apache ECharts | 6.x | Apache-2.0 | charts (replaces Grafana); tree-shaken via echarts/core | approved |
| go-oidc, crewjam/saml, go-webauthn | latest | Apache-2.0 / BSD-2 / BSD-3 | IAM federation & MFA | approved |
| RAUC | 1.13+ | LGPL-2.1 | OS updater (separate process/binary) | approved |
| GRUB 2 (Debian 13 `grub-efi-amd64-bin`, `grub-common`) | 2.12 (Debian 13) | GPL-3.0+ | GencoreOS boot loader on the ESP and `grub-editenv` for RAUC's grub backend (ADR-0081); a separate program, never linked; source from Debian | approved |
| squashfs-tools, dosfstools, mtools, qemu-utils (`qemu-img`) | Debian 13 | GPL-2.0+ / GPL-3.0+ (tools only) | GencoreOS build: RAUC bundles, boot partitions, QCOW2/VMDK export (ADR-0081); not shipped | approved |
| xorriso, pigz | Debian 13 | GPL-3.0+ / zlib | GencoreOS build: the installer ISO and its compressed disk image (OS-04, ADR-0086); build tools only, not shipped | approved |
| mkosi | latest | LGPL-2.1 (tool only) | image build tool, not shipped | approved |
| erofs-utils, systemd-repart, systemd-ukify, reprepro (Debian 13) | Debian 13 | GPL-2.0+ / LGPL-2.1+ (tools only) | GencoreOS image build (OS-01, ADR-0062): file systems, partitions, kernel image; run in the build container, not shipped as part of our code (the image ships Debian's unmodified systemd anyway) | approved |
| QEMU, OVMF (EDK II) | Debian 13 | GPL-2.0 / BSD-2-Clause-Patent (test tools only) | boot test of the image (`os/test-image.sh`), not shipped | approved |
| shim (Debian 13 `shim-signed`, `shim-helpers-amd64-signed`: shimx64 and MokManager, signed by Microsoft and Debian) | 16.1 (Debian 13) | BSD-2-Clause | GencoreOS ESP's first-stage loader under UEFI Secure Boot (OS-10, ADR-0131); the unmodified signed binaries are copied onto the ESP, never linked | approved |
| systemd-cryptsetup (systemd-cryptenroll, systemd-cryptsetup), libcryptsetup (Debian 13) | 257 / 2.7 (Debian 13) | LGPL-2.1+ / GPL-2.0+ (separate programs) | GencoreOS image and initrd: the data partition's LUKS2 volume sealed to the TPM and its recovery key (OS-10, ADR-0131); unmodified Debian packages, run as processes | approved |
| mokutil (Debian 13) | 0.7 | GPL-3.0 | GencoreOS image: shows the Secure Boot state and imports the image certificate as a MOK from the console (ADR-0131); separate program, never linked | approved |
| sbsigntool, binutils (`objcopy`), Debian's `grub-efi-amd64-signed` (read only: its SBAT metadata) | Debian 13 | GPL-3.0 (build tools only) | GencoreOS build: signs GRUB, checks kernel-image signatures, reads Debian's GRUB SBAT generations (ADR-0131); not shipped | approved |
| swtpm, swtpm-tools, python3-virt-firmware (`virt-fw-vars`) | Debian 13 | BSD-3-Clause / GPL-2.0 (test tools only) | `os/test-secureboot.sh`: a software TPM for QEMU and our keys enrolled into OVMF's variables (ADR-0131); not shipped | approved (tooling only) |
| Debian | 13 (trixie) | DFSG-free mix (GPL kernel etc.) | base OS, unmodified packages | approved |
| syft / grype | syft 1.58.0, grype 0.124.0 (pinned in tools/release/scan-image.sh; CI actions: latest) | Apache-2.0 | SBOM + CVE scanning in CI | approved |
| govulncheck (golang.org/x/vuln) | v1.11.0 | BSD-3-Clause | CVE monitoring of the Go modules with call-path analysis (SEC-07, ADR-0119); run in CI with `go run …@v1.11.0`, never in go.mod, never shipped | approved (tooling only) |
| Go vulnerability database (vuln.go.dev) | fetched by govulncheck | CC-BY-4.0 (data) | advisory data for govulncheck (SEC-07); read in CI only, not redistributed | approved (tooling only) |
| `pnpm audit` (pnpm, already the web package manager) and the npm registry's advisory endpoint (GitHub Advisory Database) | pnpm 11 | MIT (pnpm); CC-BY-4.0 (advisory data) | CVE monitoring of the web lockfile (SEC-07, ADR-0119); CI only, not redistributed | approved (tooling only) |
| NVD CVE API 2.0 (services.nvd.nist.gov) | fetched at run time | US government data, public; no fee; NVD terms of use ask tools that show its data to say "This product uses the NVD API but is not endorsed or certified by the NVD" (the report of `tools/cvewatch` prints it). An optional free API key raises the rate limit | CVE monitoring of the pinned engines and data-plane components by CPE (`tools/cvewatch`, SEC-07, ADR-0119); CI only, not redistributed | approved (tooling only) |
| DB-IP Lite / IPinfo Lite | monthly | CC-BY-4.0 / IPinfo free terms | GeoIP/ASN data | approved with attribution |
| IEEE MA-L (OUI) public listing | snapshot 2026-12-27, refreshed each release (`make oui`) | no copyright asserted, distribution not restricted (IEEE's statement as quoted in Debian's `ieee-data` copyright file; unverified at the source) | data embedded in the agent (`pkg/oui`, ADR-0154): MAC block to organisation name | approved; in use (TEL-07) |
| invopop/jsonschema | 0.14.0 | MIT | JSON Schema generation for policy model (pkg/policy) | approved |
| pb33f/ordered-map/v2, go.yaml.in/yaml/v4, bahlo/generic-list-go, buger/jsonparser | indirect via jsonschema | Apache-2.0 / MIT+Apache-2.0 / BSD-3 / MIT | indirect Go deps | approved |
| google/uuid | 1.6+ | BSD-3-Clause | rule ids | approved |
| go-ldap (github.com/go-ldap/ldap/v3) | 3.4.15 | MIT | LDAP / Active Directory client in the agent: group lookups and password binds (TEL-05, ADR-0152) | approved |
| go-asn1-ber/asn1-ber, Azure/go-ntlmssp | indirect via go-ldap (1.5.8, 0.1.1) | MIT / MIT | indirect Go deps (BER encoding; NTLM bind, unused by us) | approved |
| React Router | 8.x | MIT | web routing | approved |
| qrcode-generator | 2.0.x | MIT | QR codes of WireGuard client configurations in the UI (ADR-0040); no dependencies | approved |
| TanStack Query | 5.x | MIT | web data fetching/cache | approved |
| zod | 3.x/4.x | MIT | web runtime validation | approved |
| Vitest, Testing Library, Playwright | latest | MIT / MIT / Apache-2.0 | web tests | approved |
| axe-core, @axe-core/playwright | 4.14.x | MPL-2.0 / MPL-2.0 | accessibility audit in the end-to-end tests (UI-10, ADR-0097); test tooling, not shipped, used unmodified | approved |
| Playwright container image (`mcr.microsoft.com/playwright`) | pinned to the @playwright/test version | Apache-2.0 (browsers: Chromium BSD-3, Firefox MPL-2.0, WebKit LGPL/BSD) | runs the end-to-end tests with fixed fonts and browsers so screenshots compare (UI-10); CI and developer machines only | approved |
| marked | 15.x | MIT | renders the administrator guide to HTML/PDF (tools/install/guide-render.mjs) and the versioned documentation site (tools/docsite/build.mjs, ADR-0156); documentation tooling, not shipped in the product | approved |
| ESLint, Prettier | latest | MIT | web lint/format | approved |
| TypeScript | 5.9.x (6/7 blocked by typescript-eslint peer range) | Apache-2.0 | web | approved |
| testcontainers-go | latest | MIT | Go integration tests (ClickHouse/PostgreSQL) | approved |
| prometheus/client_golang | 1.25.0 | Apache-2.0 | agent metrics endpoint (AGT-01) | approved |
| evanphx/json-patch/v5 | 5.9.11 | BSD-3-Clause | RFC 6902 JSON Patch and RFC 7386 merge patch for the config store (AGT-02) | approved |
| pkg/errors | indirect via json-patch | BSD-2-Clause | indirect Go dep | approved |
| sirupsen/logrus | 1.10.x | MIT | required by govpp for its internal logging; agent itself uses log/slog | approved (transitive) |
| beorn7/perks, cespare/xxhash, prometheus/{client_model,common,procfs}, munnerz/goautoneg, golang.org/x/sys, google.golang.org/protobuf | indirect via client_golang | MIT / MIT / Apache-2.0 / BSD-3 / BSD-3 / BSD-3 | indirect Go deps | approved |
| fsnotify/fsnotify, ftrvxmtrx/fd, kylelemons/godebug, lunixbochs/struc | indirect via govpp | BSD-3 / MIT / Apache-2.0 / MIT | indirect Go deps | approved |
| strongswan/govici | 0.8.2 | MIT | VICI client: the agent configures charon and reads its SAs (DP-19, ADR-0077); maintained by the strongSwan project; pure Go, no cgo | approved |
| golang.org/x/term | 0.48.0 | BSD-3-Clause | The ISO installer reads the admin password without echo (OS-04, ADR-0086); Go project, pure Go (was indirect via go-tuf) | approved |
| vishvananda/netlink | 1.3.1 | Apache-2.0 | route netlink in the data-plane namespace: the agent mirrors its routes there for the appliance's own traffic (DP-14, ADR-0026 addendum 2026-12-04); used by Docker, Kubernetes and CNI | approved |
| vishvananda/netns | 0.0.5 | Apache-2.0 | namespace handles for vishvananda/netlink (indirect) | approved |
| golang.org/x/crypto | 0.59.0 | BSD-3-Clause | Argon2id password hashing and bcrypt verification for local API accounts (AGT-06) | approved |
| golang container image (docker.io/library/golang:1.27-bookworm) | 1.27 | BSD-3-Clause (Go); Debian packages | build stage only, never shipped | approved |
| node container image (docker.io/library/node:22-alpine) | 22 | MIT (Node.js); Alpine packages | build stage only (web UI), never shipped | approved |
| debian container image (docker.io/library/debian:trixie-slim) | 13 | DFSG packages (various free licences) | development-only VPP container (`tools/vpp-dev/`), never shipped | approved (tooling only) |
| debian container image (docker.io/library/debian:trixie) + build-essential, cmake, ninja, autotools, pkg-config, libpcap-dev | 13 | DFSG packages (various free licences) | build container of `dataplane/Dockerfile.plugins` (gdpi, libndpi), and the clean container of `engines/suricata/check-package.sh` (with binutils); nothing from them is shipped except our .so and libndpi | approved (tooling only) |
| libabigail (Debian abigail-tools: abidw, abidiff) | 2.6 (Debian 13) | Apache-2.0 WITH LLVM-exception | ABI check of the built libndpi against its recorded baseline (DPI-01), in the build container of `dataplane/Dockerfile.plugins`; never shipped or linked | approved (tooling only) |
| distroless static (gcr.io/distroless/static-debian12:nonroot) | debian12 | Apache-2.0; contains ca-certificates (MPL-2.0), tzdata (public domain), base-files (GPL, data only) | runtime base of the Central container image | approved |
| GitHub Actions in CI (actions/checkout, setup-go, setup-node; pnpm/action-setup; golangci-lint-action; markdownlint-cli2-action; azure/setup-helm) | pinned majors | MIT | CI tooling only, never shipped | approved |
| Helm | 3.x | Apache-2.0 | Central Kubernetes chart (tooling; nothing linked) | approved |
| golangci-lint | v2.15.0 | GPL-3.0 | CI linter run as a separate tool, built in CI with `go install`; never shipped or linked | approved (tooling only) |
| Docker Compose | v2 | Apache-2.0 | single-VM Central deployment (tooling) | approved |
| go-oidc (github.com/coreos/go-oidc/v3) | 3.21.0 | Apache-2.0 | Central OIDC login: discovery, ID token verification (CEN-03) | approved |
| golang.org/x/oauth2 | 0.38.0 | BSD-3-Clause | OAuth 2.0 authorisation-code exchange with PKCE for OIDC (CEN-03) | approved |
| go-jose (github.com/go-jose/go-jose/v4) | 4.1.x (via go-oidc) | Apache-2.0 | JWS/JWK verification inside go-oidc; signing in the test IdP | approved |
| go-tuf (github.com/theupdateframework/go-tuf/v2) | 2.4.2 | Apache-2.0 | TUF update metadata signing and verification: Central release service, agent updater, gencore-release (ADR-0019, ADR-0022) | approved |
| secure-systems-lab/go-securesystemslib, sigstore/sigstore, sigstore/protobuf-specs, google/go-containerregistry, opencontainers/go-digest, cenkalti/backoff/v5, google.golang.org/genproto/googleapis/api | indirect via go-tuf (licences checked in module sources 2026-11-23) | MIT / Apache-2.0 / Apache-2.0 / Apache-2.0 / Apache-2.0 / MIT / Apache-2.0 | canonical JSON, signer/verifier interfaces, retry backoff | approved |
| go-webauthn (github.com/go-webauthn/webauthn) | 0.18.2 | BSD-3-Clause | WebAuthn security keys as a second factor in Central: registration and assertion verification (ADR-0024) | approved |
| go-webauthn/x, fxamacker/cbor, x448/float16, go-viper/mapstructure, golang-jwt/jwt, google/go-tpm, tinylib/msgp, philhofer/fwd | indirect via go-webauthn (licences checked in module sources 2026-11-23) | BSD-3 / MIT / MIT / MIT / MIT / Apache-2.0 / MIT / MIT | CBOR and COSE decoding, attestation formats (TPM, JWT for SafetyNet), credential serialisation | approved |
| FIDO Metadata Service (MDS3) blob (data, not code) | fetched at run time | FIDO Alliance Metadata Service legal terms (no fee as far as we know: unverified; read the terms the blob's legal header names before the first release that turns this on); we do not redistribute it | Central's authenticator attestation policy: model descriptions, attestation roots, compromise reports (ADR-0115). Customers download it, or Central does on their behalf while the policy is on; it is not shipped in our releases | approved, terms check open |
| crewjam/saml (github.com/crewjam/saml) | 0.6.3 | BSD-2-Clause | Central SAML 2.0 service provider: AuthnRequest, response and assertion validation, XML signature and encryption (ADR-0025); its IdP type is used only in tests | approved |
| beevik/etree, russellhaering/goxmldsig, jonboulle/clockwork | indirect via crewjam/saml (licences checked in module sources 2026-11-23) | BSD-2 / Apache-2.0 / Apache-2.0 | XML tree handling, XML-DSig verification, clock abstraction | approved |
| cosign (sigstore) | 2.x CLI (planned) | Apache-2.0 | Central container image signatures and attestations (release tooling only) | approved |
| SoftHSM2 (Debian `softhsm2`) | 2.6.1 | BSD-2-Clause | Software PKCS#11 token for the tests of the release tool's HSM signer in CI and development (ADR-0168); not shipped, not a production key store | approved (test only) |
| Libreswan (Debian `libreswan`) | 5.2 | GPL-2.0-or-later (parts BSD, public domain) | Independent IKEv2 implementation (pluto, Linux kernel ESP) as the peer of the VPN interop tests (QA-03, ADR-0178), in its own test container `tools/vpp-dev/ipsec-peer`; a separate process we do not link against; not shipped | approved (test only) |
| BIRD 2 (Debian `bird2`) | 2.17 | GPL-2.0-or-later | Independent BGP, OSPF and BFD implementation as the peer of the routing interop tests (QA-03, ADR-0178), in the test image `tools/vpp-dev/routing-interop` together with Debian's FRR, which runs the configuration the agent renders; separate processes we do not link against; not shipped | approved (test only) |
| pgx (github.com/jackc/pgx/v5) | 5.13.0 | MIT | Central PostgreSQL driver and pool (CEN-01) | approved |
| jackc/pgpassfile, jackc/pgservicefile, jackc/puddle/v2, golang.org/x/text, golang.org/x/sync | indirect via pgx | MIT / MIT / MIT / BSD-3 / BSD-3 | indirect Go deps | approved |
| coder/websocket (github.com/coder/websocket) | 1.8.15 | ISC | WebSocket server for local API live event streams (AGT-06); pure Go, no transitive deps | approved |
| minio-go (github.com/minio/minio-go/v7) | 7.4.1 | Apache-2.0 | Client for S3-compatible object stores (AWS S3, Ceph RGW, MinIO, others): optional artefact store of the Central release service (CEN-05, ADR-0163). Client library only; the AGPL MinIO server is not shipped (a test may run it as a separate container) | approved |
| miekg/pkcs11 (github.com/miekg/pkcs11) | 1.1.2 | BSD-3-Clause (bundled PKCS#11 2.40 headers: OASIS IPR Policy, as-is) | PKCS#11 binding (cgo, loads the token's module with dlopen) for the release tool's HSM signer: TUF root, targets and class keys on a token (CEN-05, SEC-02, ADR-0168). Only `gencore-release` links it; agent and Central are built without cgo and do not import it. No Go dependencies | approved |
| minio/md5-simd, minio/crc64nvme, klauspost/cpuid/v2, klauspost/crc32, zeebo/xxh3, rs/xid, dustin/go-humanize, gopkg.in/ini.v1 | indirect via minio-go (licences checked in module sources 2026-12-27) | Apache-2.0 / Apache-2.0 / MIT / BSD-3 / BSD-2 / MIT / MIT / Apache-2.0 | Checksums, CPU feature detection, request ids, size parsing, AWS credentials file | approved |
| nats.go (github.com/nats-io/nats.go) | 1.56.0 | Apache-2.0 | Client for NATS JetStream: optional durable buffer between Central's ingest gateway and ClickHouse for large fleets (CEN-06, ADR-0164) | approved |
| nats-server (github.com/nats-io/nats-server/v2) | 2.15.4 | Apache-2.0 | Embedded in Central's tests only (a JetStream server in-process); deployments run the NATS server as a separate service | approved |
| nats-io/jwt/v2, nats-io/nkeys, nats-io/nuid, minio/highwayhash, antithesishq/antithesis-sdk-go (no-op build), golang.org/x/time | indirect via nats.go and nats-server (licences checked in module sources 2026-12-27) | Apache-2.0 / Apache-2.0 / Apache-2.0 / Apache-2.0 / MIT / BSD-3 | Credentials (JWT, NKeys), ids, hashing, rate limiting | approved |
| Adobe Core 14 font metrics (Helvetica, Helvetica-Bold character widths) | AFM 4.1 data | Adobe AFM notice (use, copy and distribute permitted) | 2 tables of 95 glyph widths in `pkg/pdfdoc`, so report PDFs can measure text for PDF's built-in fonts (ADR-0111); data only, no font is embedded or shipped | approved |

### Explicitly rejected

| Component | Reason |
|---|---|
| Zenarmor / Sensei engine | proprietary |
| ipoque R&S vPACE (VPP DPI) | commercial OEM |
| ntop nProbe, nProbe Cento, n2disk | commercial |
| ntopng | GPL-3 web app; we build our own UI |
| ET Pro ruleset | commercial OEM license |
| MaxMind GeoLite2 (redistribution) | paid redistribution license |
| Grafana, Grafana Loki | AGPL-3.0 |
| Akvorado, MISP (embedded) | AGPL-3.0 |
| Elasticsearch / Kibana | SSPL/Elastic-2.0 |
| Mender server | enterprise license (client is Apache-2 but we chose RAUC) |
| Netgate TNSR / VPF | commercial; source not published |
| Snort 3 Subscriber rules | commercial |
| JA4+ methods other than JA4 (JA4S, JA4H, JA4L, JA4X, JA4SSH, JA4T and later) | FoxIO License 1.1: a vendor selling them needs an OEM licence (ADR-0102) |
| Fingerbank device database and cloud API | sold per database licence or metered API, and the API sends client data out (ADR-0100) |
| Satori DHCP fingerprint files and other community DHCP fingerprint lists | licence terms for commercial redistribution not confirmed (unverified); Gencore writes its own option 55/60 rules instead (ADR-0129) |
| libdaq (Snort DAQ), and with it the VPP snort plugin | GPL-2.0 and linked statically into the plugin (`libdaq.a`); not in Debian 13 either. IDS uses Suricata over memif (ADR-0004) |
