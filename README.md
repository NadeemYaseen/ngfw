# Gencore NGFW

Software-defined Next-Generation Firewall platform with integrated network intelligence,
DPI, IDS/IPS, forensics and centralized management.

- Data plane: FD.io VPP + DPDK with Gencore plugins (zone firewall, nDPI classification, IDS steering, capture)
- Security engines: Suricata (IDS/IPS), nDPI (DPI), strongSwan + VPP IPsec, WireGuard, FRR
- Intelligence: IPFIX/flow records, session correlation, client analytics in ClickHouse
- Management: Gencore Central (Go + React + PostgreSQL + ClickHouse), standalone web UI on each appliance
- OS: GencoreOS, Debian-based immutable image with signed A/B updates

Start with `CLAUDE.md`, then `docs/STATUS.md`.
