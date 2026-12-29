# ADR-0178: VPN and routing interoperability tested against independent implementations

- Status: accepted
- Date: 2026-12-28
- Deciders: Gencore (product owner), Nadeem Yaseen (contractor), Claude

## Context

QA-03 asks for VPN interoperability (strongSwan against Cisco, Fortinet and Linux) and routing
interoperability (FRR against other vendors).

The existing live tests check each protocol only against the same implementation the
appliance runs:

- `TestLiveIPsec` peers the appliance's strongSwan with a second strongSwan;
- the lab's routing checks peer the appliance's FRR with the lab server's FRR.

Two copies of one implementation share its interpretation of the standard, so a deviation in
it goes unnoticed. Customers' peers are other implementations.

The constraints:

- Cisco and Fortinet images need licences and their vendors' terms. That is a purchase, which
  the licence policy forbids, and it cannot run in CI.
- The test has to run on the dev VPP and in CI's live workflow, without the lab.

## Decision

1. **Test against independent open-source implementations**, each run as a separate process
   in its own test image. None of them is shipped.
   - **IPsec: Libreswan** (`tools/vpp-dev/ipsec-peer`). Its IKEv2 daemon, pluto, shares no
     code with strongSwan, and its ESP runs in the Linux kernel. It is the IPsec stack of Red
     Hat Enterprise Linux.
   - **Routing: BIRD 2** (`tools/vpp-dev/routing-interop`). Its BGP, OSPF and BFD share no code
     with FRR. It is a common route server at Internet exchanges.
2. **The appliance side is the product's own.**
   - IPsec: the shipped strongSwan configuration, the renderer and the IPsec service, through
     the helper `startAppliance` that `TestLiveIPsec` also uses.
   - Routing: the `frr.conf` the agent renders, run by Debian's FRR with the daemons the
     appliance enables, inside the dev VPP's data-plane namespace, so routes reach VPP through
     linux-cp as on the appliance.
3. **What is tested:**
   - `TestLiveIPsecInteropLibreswan`:
     - AES-GCM-256 with ECP-384 and PFS, the appliance initiating;
     - AES-CBC-256 with SHA-256 and MODP-2048, the common default of other vendors, both
       sides starting the tunnel at once;
     - for each: traffic both ways, then again after Libreswan rekeys the child SA and the IKE
       SA.
   - `TestLiveRoutingInteropBIRD`:
     - eBGP with TCP-MD5 and BFD: route into VPP's FIB, only the appliance's own network
       announced, traffic both ways, withdrawal within 3 s of a link failure, recovery;
     - OSPF area 0 with BFD and a passive LAN: adjacency, routes both ways, traffic;
     - the WAN interface leaving the configuration while FRR holds a route over it: the route
       leaves VPP.
4. **Commercial peers** (Cisco, Fortinet, Palo Alto, Juniper) are tested at a customer's or
   partner's site, with their equipment, using `docs/qa/interop-matrix.md`. That document
   lists the settings each vendor needs and the results reported so far.
5. **CI.** The live workflow runs both interop tests and `TestLiveIPsec` on every dataplane
   build.

## Alternatives considered

- **Vendor virtual appliances (Cisco CSR/Catalyst 8000v, FortiGate-VM) in CI.** Rejected:
  they need licences and accounts, their terms do not allow redistribution in CI images, and
  the licence policy excludes anything that must be bought.
- **A second strongSwan or FRR with other settings.** Rejected as the only check: it cannot
  find a deviation that both copies share. It remains the deeper functional test
  (`TestLiveIPsec` covers remote access, EAP and refusals).
- **GoBGP as the BGP peer.** Possible, but it has no OSPF, and BIRD covers BGP, OSPF and BFD
  in one daemon.

## Consequences

- Two GPL-2.0 test-only components are registered in the licence policy: Libreswan and BIRD 2.
  Neither is shipped or linked.
- The IPsec live tests run in CI for the first time.
- The first runs found a defect present since 0.0.1: routes learned over an interface stayed in
  VPP as drop entries when the interface left the configuration. It is fixed (ADR-0048
  addendum 2026-12-28).
- Measured on the dev VPP (2026-12-28): BGP route in VPP 0.3 s after FRR started, withdrawn
  0.9 to 1.2 s after a link failure with BFD at 300 ms × 3; OSPF converges in about 48 s, the
  broadcast network's wait for the designated router.
- The interop matrix collects the results from commercial peers as customers report them; a
  setting that one of them needs becomes a configuration option or a guide note.
- Task QA-03.
