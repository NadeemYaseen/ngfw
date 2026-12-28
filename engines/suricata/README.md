# Suricata packaging and configuration

- Version pinned in `dataplane/VERSIONS` (`SURICATA_TAG`, tarball and SHA-256). Built with `--enable-dpdk`; GPLv2 process boundary (see license policy).
- `build.sh` builds `engines/out/gencore-suricata_<version>-<rev>_amd64.deb`. The shipped binary has no debug
  sections (about 15 MB; 127 MB with them) and keeps its symbol table. The debug information goes to
  `engines/out/suricata.debug` beside it, which is not shipped. `check-package.sh` checks a package in a clean
  Debian 13 container (version, DPDK and its memif and ring drivers, no debug sections, size, `suricata -T`,
  licence files). CI (`.github/workflows/engines.yml`) runs both when the package or the pins change, and weekly.
- The agent renders the configuration (`agent/internal/render/suricata.go`). Over memif its packet threads are
  pinned to `dataplane.ips.worker_cpus` and its management threads to `dataplane.ips.management_cpu`
  (agent.json). Over tap (the default) Suricata runs on the housekeeping CPUs. Suricata runs as DPDK *primary*
  with its own `file-prefix`, so VPP (also primary) and Suricata never share EAL state.
- Mode `ids` = copy, `ips` = inline (`copy-mode: ips`, return on the same memif). gsteer handles fail-open/closed.
- EVE goes to a unix stream socket consumed by the agent (IDS-05). The agent reloads rules with
  `ruleset-reload-rules` on the `unix-command` socket; reloads lose no inline packets (IDS-03,
  `tools/lab/ids-reload-check.sh`).
- Known constraints (from community reports, to be re-verified on PERF-04): memif has no RSS → one worker per vdev; VPP side creates N memif queue pairs.
