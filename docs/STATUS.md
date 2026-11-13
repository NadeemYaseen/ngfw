# Project Status Log

Update at the end of every working session. Newest entry first.

## Current snapshot
- **Phase:** 0 (Foundations) — not started; research and planning complete.
- **Next actions:**
  1. Product owner reviews ADR-0001..0008, roadmap and OPEN-QUESTIONS.md; answers Q1–Q3 (team, hardware, market).
  2. Start tasks INF-01, INF-02, LAB-01 (repo/CI/lab) as soon as hardware is confirmed.
  3. Start DP-01 (VPP build pipeline) in the virtual lab even before hardware arrives.
- **Blockers:** hardware procurement; staffing confirmation.

## Log

### 2026-11-13 — Research and planning (Claude + Nadeem)
- Researched the landscape online (VPP/SFDP, TNSR, VyOS 1.5 VPP, OPNsense/Zenarmor, DANOS, vpp-ndpi, sfw, Suricata↔VPP memif/library experiments, GoFlow2/Akvorado, Malcolm/Arkime/Zeek, RAUC/Mender/OSTree, GeoIP and ruleset licensing).
- Conclusion: no existing foundation covers the scope; assemble permissive components + own integration (ADR-0001).
- Wrote CLAUDE.md, research docs, license policy, ADR-0001..0008, vision/scope, architecture, roadmap, performance targets, security plan, task breakdown, glossary, open questions.
- Git repository initialised in this directory.
