# ADR-0125: Third-party flow ingestion in Central (NetFlow, IPFIX, sFlow)

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: TEL-09; extends ADR-0020 (Central telemetry ingest)

## Context

Customers want the traffic of their routers and switches next to the firewall's. Examples:

- WAN interface load on the branch router;
- top talkers on a core switch that the firewall never sees;
- east-west traffic inside a site.

These devices export NetFlow v5, NetFlow v9, IPFIX or sFlow v5, mostly sampled. Every network
traffic analyser does the same three things with such data:

1. it accepts flows only from known exporters;
2. it scales sampled counters back up by the sampling rate;
3. it names interfaces (ifIndex to ifName/ifAlias) from SNMP or a manual table.

Central already uses GoFlow2's decoder in the agent (TEL-03, BSD-3-Clause, registered).

## Decision

1. **A collector in Central.**
   - It is a UDP listener (`GENCORE_CENTRAL_FLOW_LISTEN`), off unless set. One socket takes
     NetFlow v5, NetFlow v9 and IPFIX, told apart by the version field; a second socket takes
     sFlow (`GENCORE_CENTRAL_SFLOW_LISTEN`). Defaults when enabled: 2055 and 6343.
   - It uses GoFlow2's decoders (`decoders/netflow`, `netflowlegacy`, `sflow`) and its
     protobuf producer (`producer/proto`). The producer applies the sampling rates from v5
     headers, from v9 and IPFIX option records (IEs 34, 50, 305/306) and from sFlow samples.
     We do not re-implement those rules.
   - Templates and sampling rates are kept per exporter address and observation domain.
2. **Exporters must be registered** as *flow sources* in PostgreSQL:
   - each has a name, its export addresses, an optional group, a sampling-rate override, and
     interface names;
   - packets from other addresses are dropped and counted. The last 50 unknown addresses are
     listed in the API and UI, so an operator can add a source with one click.
   - **Why:** UDP has no authentication. Industry practice is an exporter allow-list plus
     network ACLs, and registration also prevents pollution of the store.
3. **Sampling normalisation.** Stored bytes and packets are the exported counters multiplied by
   the sampling rate. The rate is taken from, in order:
   - the source's override;
   - the rate the exporter announced;
   - 1.
   The rate is stored with each row, so estimates stay recognisable.
4. **Storage.** A new ClickHouse table `gencore.ext_flows`:
   - one row per flow record: time, source, exporter, flow type, interfaces with names, 5-tuple,
     TCP flags, ToS, VLAN, ASNs, next hop, scaled counters and the rate;
   - 30-day TTL like `flows`, plus an hourly rollup per source and interface for 365 days
     (`ext_interface_1h`).
   - **Why a separate table:** `gencore.flows` is the firewall's record (zones, verdicts,
     applications, users). Mixing in rows without them would skew every firewall report and
     alert query.
5. **Interface names.** These come from the source's manual table or, when SNMP is set for the
   source, from polling IF-MIB (`ifName`, `ifAlias`, `ifHighSpeed`):
   - SNMP v2c or v3 (authPriv, SHA/AES), with the community or passwords sealed with
     Central's secrets key;
   - polled at start, every 6 hours and on demand;
   - manual names win over polled ones;
   - library: gosnmp (BSD-2-Clause), registered before use.
   - Names are written into the rows at ingest. Later renames apply to new rows only, as in
     other collectors.
6. **Bounds and visibility.**
   - Batches are written every second or every 5,000 rows, with a bounded queue that drops and
     counts when ClickHouse is slow.
   - Counters of packets, records and drops by reason are shown in the collector's status
     (Central has no metrics endpoint yet), together with the unknown exporters.
   - Each source shows when it was last seen, its flow types and its rates.

## Alternatives considered

- **Running GoFlow2's own binary** (Kafka/file outputs): it is another process and another
  configuration, has no exporter allow-list, and needs a ClickHouse Kafka pipeline. Its
  libraries give us the decoding without these.
- **Sending third-party flows through an appliance:** that ties the routers to an appliance's
  reachability and load. Central is the documented aggregation point (ADR-0020).
- **Writing into `gencore.flows`:** rejected, see 4.
- **Normalising sampling at query time:** this keeps the raw counters, but every query would
  need to know about rates. Storing scaled values together with the rate is what ntopng,
  Kentik and Akvorado do. (The vendor practice is unverified; it matches the GoFlow2
  documentation's guidance.)

## Consequences

- Central needs inbound UDP from the routers. The admin guide lists the ports and recommends
  an ACL.
- A single Central instance runs one collector. Several Central replicas behind a UDP load
  balancer each keep their own templates. Exporters resend templates periodically, so this
  only delays decoding. Hashing by source address on the balancer is documented.
- sFlow counter samples (interface counters) are not stored in this step; only flow samples
  are.
