# ADR-0088: Threat-intelligence IP feeds in the firewall

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0043 (FQDN and country objects), ADR-0022 (TUF updates), ADR-0085 (update
  mirror), ENG-05, FW-04; DPI-09 builds the domain side on the same feeds

## Context

The configuration has had `security.feeds` since FW-01:

- name, type (`ip`, `domain`, `url`, `suricata-rules`), URL, interval;
- an empty URL means "distributed by Gencore Central".

Only `suricata-rules` feeds were used, by the IDS rules manager. An `ip` feed validated and then
did nothing.

Every NGFW blocks known-bad addresses from feeds:

- Palo Alto External Dynamic Lists;
- FortiGate external threat feeds ("connectors");
- pfSense pfBlockerNG, OPNsense aliases of type URL table.

They share one shape:

- a plain-text list of addresses or networks behind a URL;
- fetched on an interval;
- used as an address object in rules.

The device keeps the last good copy when a fetch fails, and caps the list size.

The data we may ship or point to (licence register): abuse.ch's feeds (CC0), such as the Feodo
Tracker botnet C2 list. Spamhaus DROP stays blocked until its terms are confirmed.

## Decision

1. **Feeds are address objects.**
   - A policy address object of type `feed` names one or more `ip` feeds (its values).
   - It resolves to the feed's current networks and is usable wherever an address object is
     used: rule source or destination, groups.
   - This is the PAN-OS EDL / OPNsense URL-table model: the operator decides per rule what a
     list does (block outbound to C2, block inbound from scanners), and the rules show it.
2. **The agent fetches and keeps them** (`agent/internal/threatfeed`).
   - Each enabled `ip` feed with a URL is fetched over HTTPS on its interval: default 1 h, at
     least 5 min.
   - Fetches use conditional requests (ETag, Last-Modified) and are bounded: 16 MiB and
     200 000 networks.
   - **Parsing:** one IPv4/IPv6 address or CIDR per line, the first field of the line (CSV and
     "address # comment" lists work). Comment lines (`#`, `;`, `//`) and blanks are skipped.
     Anything else counts as a bad line. A list of only comments is a valid empty list (a
     feed with nothing active: abuse.ch writes `# END 0 entries`). A list with bad lines and
     no good one (an HTML error page), or more bad lines than good, is refused.
   - **Normalisation:** networks are masked, sorted and merged.
   - **Last-known-good:** the good list is cached on disk (`<data_dir>/feeds/`). A restart uses
     it at once, and a failing fetch keeps it, with the error and the age in the feed's status.
   - **Applying:** a changed list recompiles the firewall like an FQDN refresh (ADR-0043): the
     ACLs are replaced in place, with no commit.
3. **Without a URL: distributed through TUF.**
   - A feed with an empty URL takes `feeds/<name>.txt` from the signed update repository
     (`feeds` class; Central, or the update mirror of ADR-0085).
   - The agent's feeds installer validates it with the same parser before it replaces the
     copy.
   - Publishing: `gencore-release feeds --feed <name>=<url>` runs hourly from a timer on the
     host that holds the `feeds` delegation's key, followed by `publish`.
     - It fetches each upstream list and normalises it with the same parser (`pkg/feedlist`),
       so what is signed is what appliances accept.
     - It signs `feeds/<name>.txt` only when the list changed. The version is the UTC time of
       the refresh.
     - It re-signs the delegation before its 7-day expiry.
     - A failing source keeps its last signed list, and the run exits non-zero so the timer
       alerts.
4. **Built-in presets, operator's choice.**
   - The UI offers a preset with a fixed URL: abuse.ch Feodo Tracker's botnet C2 list
     (recommended; CC0, in the licence register). Other public lists (the Tor Project's exit
     list, for example) become presets once their terms are in the register.
   - The operator can add any HTTPS list.
   - Nothing is enabled by default: a list blocks traffic only through a rule that names it.
5. **Safety.**
   - The appliance's own addresses and `security.block_exceptions` (ADR-0054) are removed from
     every feed's result, so a bad list cannot cut off management.
   - A feed whose list would match everything (`0.0.0.0/0`, `::/0`, or a prefix shorter than
     /8 for IPv4 or /16 for IPv6) is refused as malformed.

## Consequences

- Blocking C2 and scanner addresses is a rule with a feed object, as on other firewalls.
- Large lists cost ACL entries: 200 000 networks reach the ACL sizes measured for country
  objects (FW-04 lab: 8 173 entries for one country). Throughput with large ACLs is FW-04's
  open hardware measurement.
- An appliance without Internet access uses feeds through Central or the mirror only.
- `domain` and `url` feeds remain unused until DPI-09 (DNS resolver and SNI enforcement). The
  validator warns about them.

## Alternatives considered

- **Feeds as a separate blocklist stage before the policy** (FortiGate's "threat feed" block
  action). Rejected: a hidden stage the rule table does not show; address objects keep one
  model and cover both directions.
- **Fetching only through Central.** Rejected: standalone appliances (most of the first
  customer's) would get nothing; TUF distribution remains for offline sites.
- **nftables sets in the host.** Rejected: the traffic is in VPP; host sets would only cover
  the appliance's own traffic.

## Addendum 2026-12-24: per-file versions

The update path treated a class as one artefact with one version. Feeds are one target per list,
signed with the same version when they change in the same run, so an appliance updated by an
update server (ADR-0085) installed only one list, and never a later version of it: its offer had
the same key as the one already answered. A Central rollout of a list whose version was older than
another list's was refused as a downgrade.

Fixed in the agent's updater: classes of independent files (`tufrepo.PerFile`: feeds, which also
carries the URL category lists, ADR-0089) keep a version per target path. Every newer target is
offered and installed, one after another, under an offer key that includes its version. An
installer may decline targets the appliance does not need (`Wanter`).

## Addendum 2026-12-29: Tor exit addresses

- **Source:** the Tor Project's TorDNSEL exit lists on Tor Metrics CollecTor
  (`recent/exit-lists/`).
  - CollecTor publishes a full list each hour, under CC0.
  - The bulk list on check.torproject.org has the same addresses but states no licence, so
    it is not used.
- **Format:** the shared parser (`pkg/feedlist`) reads TorDNSEL lists: the address of each
  `ExitAddress` line, with the format's other lines skipped. Appliances and the publisher
  therefore accept the same lists.
- **Publishing:**
  - The file names carry their time, so appliances have no stable URL to fetch.
  - `gencore-release feeds --tor-exits tor-exits` takes the newest file from the directory
    listing and signs its addresses as `feeds/tor-exits.txt`.
  - It refuses a list older than 6 h, so a stopped CollecTor shows as a failed refresh, not
    as a stale feed.
- **On the appliance:** a feed named `tor-exits` without a URL.
