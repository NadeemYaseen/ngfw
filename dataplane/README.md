# gencore-dp — data plane build

- `VERSIONS` pins VPP/nDPI/Suricata tags. `plugins.allowlist` is the VPP plugin set.
- `scripts/build-vpp.sh` builds VPP .deb packages in Docker (needs ~12 GB disk, ~30 min on 8 cores).
- `patches/` holds Gencore patches to VPP (each with upstream change-id; rebased on every DP-10 upgrade).
- `plugins/` will hold out-of-tree Gencore plugins: gfw, gdpi, gsteer, gcap (CMake, link against vpp-dev).
- `startup.conf.tmpl` is the Go text/template the agent renders per hardware profile.
