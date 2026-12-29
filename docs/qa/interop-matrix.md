# VPN and routing interoperability matrix

Which peers Gencore NGFW has been tested against, how, and the settings that make them work
(QA-03, ADR-0178). Update this file when a test runs or a customer or partner reports a
result.

**Status values:**

- **tested**: run by Gencore, with the test named;
- **reported**: a customer or partner's result, with the date and the release;
- **expected**: not tested; the settings follow the vendor's documentation (unverified).

## IPsec (IKEv2)

The appliance negotiates IKEv2 only, with strongSwan; ESP runs in the data plane. Its
proposals are set per connection (`ike_proposal`, `esp_proposal`) in strongSwan's syntax.

| Peer | Status | Proposals | Notes |
| --- | --- | --- | --- |
| strongSwan 6 (Linux) | tested: `TestLiveIPsec` | `aes256gcm16-prfsha384-ecp384` / `aes256gcm16-ecp384`; remote access `aes256-sha256-modp2048` | Site-to-site with PFS, remote access with EAP-MSCHAPv2, rekeying, refusals |
| Libreswan 5.2 (Linux kernel ESP) | tested: `TestLiveIPsecInteropLibreswan` | the GCM/ECP-384 set above, and `aes256-sha256-modp2048` / `aes256-sha256-modp2048` | The appliance initiating, and both sides at once; child SA and IKE SA rekeys by the peer |
| Windows, macOS, iOS and Android built-in clients | expected (remote access; not yet tried on the devices, DP-19) | `aes256-sha256-modp2048`, the set `TestLiveIPsec` uses for remote access | The appliance's VPN CA certificate installed on the device |
| Cisco IOS-XE (ISR, Catalyst 8000) | expected | `aes256-sha256-modp2048` (IKEv2 proposal AES-CBC-256, SHA-256, group 14) / `aes256-sha256-modp2048` | Route-based: a VTI on the Cisco side. Use IP addresses as identities, or set `local_id` and `remote_id` to match its `identity local` |
| Fortinet FortiGate (FortiOS 7) | expected | `aes256-sha256-modp2048` / `aes256-sha256-modp2048` | IKEv2 in the phase 1 interface; turn on PFS in phase 2 with the same DH group; phase 2 selectors must equal `local_ts` and `remote_ts` |
| Palo Alto Networks (PAN-OS 11) | expected | `aes256gcm16-prfsha384-ecp384` / `aes256gcm16-ecp384`, or the CBC set | IKEv2 only mode; a proxy ID per selector pair |
| Juniper SRX (Junos) | expected | `aes256-sha256-modp2048` / `aes256-sha256-modp2048` | Route-based with an st0 interface; traffic selectors to match |

General advice for a new peer:

- Use the same proposal on both sides, with exactly one DH group, so neither side has to
  renegotiate.
- Make the traffic selectors identical on both sides. Some vendors narrow them, others refuse
  a mismatch.
- Identities: by default the appliance uses its address. If the peer sits behind NAT or uses
  a name, set `remote_id` to what it sends.
- Lifetimes: the shorter side rekeys. Rekeying by either side was tested against Libreswan.

## Routing

The appliance runs FRR 10 in its data-plane namespace; routes reach the data plane through
linux-cp.

| Peer | Status | Protocols | Notes |
| --- | --- | --- | --- |
| FRR 10 | tested: lab checks (ENG-01, `tools/lab/ospf-bfd-check.sh`) | BGP, OSPF, BFD | |
| BIRD 2.17 | tested: `TestLiveRoutingInteropBIRD` | eBGP with TCP-MD5 and BFD, OSPF area 0 with BFD | Route withdrawal within 3 s of a link failure with BFD at 300 ms × 3 |
| Cisco IOS-XE | expected | BGP, OSPF, BFD | BFD intervals: the slower side wins, set both |
| Juniper Junos | expected | BGP, OSPF, BFD | |
| Arista EOS | expected | BGP, OSPF, BFD | |

General advice:

- **BGP.** The appliance announces only the networks listed in `networks`, and never passes
  one neighbor's routes to another. The neighbor does not need an export filter against
  route leaks through the appliance.
- **OSPF.** Interfaces are broadcast type with the default timers (hello 10 s, dead 40 s). The
  peer must use the same timers. On a broadcast link, the first adjacency can take up to the
  dead interval while the designated router is elected.
- **BFD.** It must be enabled on both sides. The appliance's BFD runs in FRR's bfdd.
