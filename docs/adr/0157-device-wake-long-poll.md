# ADR-0157: Device wake by long-poll instead of a gRPC stream

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

AGT-07 asks for a bidirectional gRPC stream between the agent and Central for configuration
push, telemetry and commands. ADR-0015 and ADR-0018 deferred the stream: the device pulls
everything over mTLS HTTPS at each heartbeat (60 s by default), and telemetry already goes
through the gateway (ADR-0020). What is left is latency: a deploy, a licence, a secret change
or an update offer waits up to a heartbeat interval, and a deploy needs two heartbeats (commit,
then confirm).

How others do it:

- Apple MDM and Android management send a content-free push that wakes the device, which then
  pulls its commands over its normal authenticated channel.
- Fleet management agents (osquery's distributed queries, many IoT job services) long-poll
  over HTTPS.
- Firewall managers that hold a permanent connection (FortiManager's FGFM, Panorama) carry
  commands on it, at the cost of a custom transport.

Constraints: no new dependency without need; the device path must keep working through
customer proxies and NAT; Central runs as several replicas behind a load balancer; one trusted
pull path is easier to secure and test than two.

## Decision

1. **Wake, then pull.** Central tells a device that something changed; the device sends a
   heartbeat at once and fetches what changed through the existing routes. The wake carries no
   data, so it adds no new trust path.
2. **Transport: an HTTPS long-poll** on the device listener, `GET /device/v1/wait` (mTLS,
   device role). Central holds it until the device has something new, or 50 s (under the
   listener's 60 s write timeout and common proxy idle timeouts), then answers
   `{"wake": true|false}`. The device keeps one wait open beside its heartbeat loop.
3. **No missed changes.** The heartbeat reply carries `state`, a fingerprint of the desired
   configuration, secrets, licence and update offers. The device passes it to the wait;
   Central subscribes first, then compares, and answers at once when it differs.
4. **Across replicas: PostgreSQL `LISTEN/NOTIFY`.** Triggers (migration 027) notify channel
   `gencore_device_wake` with the device id when its desired version or licence assignment
   changes, and `*` when a licence file, Central secret or rollout changes. Every replica
   listens on one dedicated connection and wakes the waits it holds. Triggers cover every code
   path that changes the data, the CLI included. After a reconnection the listener wakes every
   device, since notifications sent meanwhile are lost.
5. **Deploy completes in seconds.** After a provisional commit the agent sends its confirming
   heartbeat 10 s later rather than at the interval.
6. **Bounded.** At most 4 waits per device; at most one woken heartbeat per second. A Central
   without the route (older, or answering 503) is asked again hourly. The heartbeat loop stays
   the source of truth: wake only shortens the delay.
7. **Commands.** Central-to-device commands, when one is needed, are items of the heartbeat
   reply, delivered by the same wake. None exists today: configuration, secrets, licences and
   updates are all desired state.

## Alternatives considered

- **gRPC bidirectional stream**: a new dependency (grpc-go and protobuf code generation), a
  second transport to secure, and HTTP/2 streams that some proxies and inspection devices
  break. It also needs replicas to route a command to the replica holding the stream, which
  `LISTEN/NOTIFY` gives the wake for free. Rejected while all traffic is desired state.
- **WebSocket**: the same routing problem, and an upgrade that proxies handle unevenly. Rejected.
- **Shorter heartbeat interval**: load grows with the fleet for every device, all the time, and
  a deploy still waits for two of them.

## Consequences

- Measured end to end on real binaries: with a 10-minute heartbeat interval, a deploy was
  committed and confirmed 10.2 s after it was made (`TestDeviceWakeEndToEnd`).
- Each device holds one more idle TLS connection to Central, re-established every 50 s; the
  device listener's capacity planning counts two connections per device.
- Each Central replica holds one more PostgreSQL connection, outside the pool.
- Update offers that open with a maintenance window are not notified; they arrive at the next
  heartbeat, as before.
- Supersedes the transport choice deferred in ADR-0015 and ADR-0018 (their addenda point here).
