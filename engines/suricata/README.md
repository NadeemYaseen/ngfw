# Suricata packaging and configuration

- Version pinned in `dataplane/VERSIONS` (`SURICATA_TAG`). Built with `--enable-dpdk`; GPLv2 process boundary (see license policy).
- `suricata.yaml.tmpl` is rendered by gencore-agent per hardware profile (workers = `Plan.SuricataWorkers`)
  and per gsteer memif layout. Suricata runs as DPDK *primary* with its own `file-prefix` so VPP (also primary) and Suricata never share EAL state.
- Mode `ids` = copy, `ips` = inline (`copy-mode: ips`, return on the same memif). gsteer handles fail-open/closed.
- EVE goes to a unix stream socket consumed by the agent (IDS-05). Rule reloads via `unix-command` socket (`ruleset-reload-nonblocking`).
- Known constraints (from community reports, to be re-verified on PERF-04): memif has no RSS → one worker per vdev; VPP side creates N memif queue pairs.
