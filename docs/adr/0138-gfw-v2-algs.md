# ADR-0138: Application-level gateways in gfw v2: FTP and TFTP

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)

## Context

Some protocols use a second connection that their first one announces. The firewall cannot
judge that second connection from its own 5-tuple:

- **FTP active mode** (`PORT`/`EPRT`): the server opens the data connection back to the client,
  so a zone default denies it.
- **FTP passive mode** (`227`/`229` replies to `PASV`/`EPSV`): the client connects to a high
  port on the server. This is usually covered by an outbound allow, but not where only port 21
  is allowed.
- **TFTP:** the server answers from a new port (RFC 1350), which is a new 5-tuple from the
  server's zone.

Stage 1, VPP's ACL plugin, has no ALG. FW-09 asks for ALGs in gfw v2.

Industry practice for the four protocols in FW-09:

- **FTP and TFTP:** every NGFW has an ALG for them, on by default (PAN-OS application
  helpers, FortiGate session helpers, Linux `nf_conntrack_ftp`/`tftp`).
- **SIP:** vendors commonly advise turning the SIP ALG off, because it breaks more deployments
  than it fixes. Modern SIP uses SBCs, STUN and ICE.
- **PPTP:** deprecated and insecure, and dropped by most current guidance.

## Decision

1. **FTP and TFTP ALGs are on by default.** `policy.defaults.disabled_algs: [ftp, tftp]` turns
   them off. There is no SIP ALG, and there is no PPTP GRE tracking: GRE can be allowed by a
   rule. This is recorded so FW-09 is not reopened for them without a customer need.

2. **Expectations.** A control connection's announcement creates an *expectation* for one data
   connection: initiator address, responder address, responder port and protocol, valid for
   30 s.
   - When the zone pair would **deny** a new connection that matches an expectation, the verdict
     becomes `allow (ALG)`: verdict 5, origin `alg`.
   - A connection the pair allows anyway keeps its rule verdict.
   - On a rejudge after a policy change, the ALG verdict stands.
   - The expectation lasts until it expires. A retransmitted SYN can make SFDP open the data
     connection's session again, so the second judgement must match too. Only the first match
     counts as `alg_allowed`.

3. **FTP.**
   - An allowed TCP connection to port 21 gets the `gfw-alg` SFDP service in both directions.
     The service reads each line of the control connection.
   - `PORT` and `EPRT` from the client must name the control connection's own client address;
     anything else is a bounce (RFC 2577) and is refused (`alg_refused`). They expect server →
     client on the announced port.
   - The server's `227` and `229` replies expect client → server on the announced port. The
     address in a `227` is not used; the control connection's server address is.
   - Only lines contained in one segment are read. Commands and these replies are short and are
     sent whole; split lines are a known limitation.
   - There is no payload rewriting. Passive FTP through source NAT works without it. Active FTP
     through source NAT needs a NAT ALG, which nat44-ed does not have, and is out of scope.

4. **TFTP.** An allowed UDP connection to port 69 expects server → client on the client's
   source port.

5. **Expectation table.**
   - It is fixed: 4,096 slots with linear probing over 16, shared by the workers under a
     spinlock.
   - New sessions skip the table lock-free whenever no expectation can still be live (now is
     past the latest expiry), so the fast path pays nothing without FTP or TFTP traffic.
   - A full probe window drops the announcement, which is counted. Any worker can create an
     expectation for a data connection that RSS gives another worker.

6. **Shadow mode.** Stage 1 has no ALG, so it still drops active-FTP data and TFTP answers
   until v2 enforces (FW-10). In shadow mode the ALG verdicts appear in the session list and the
   counters (`alg` in `GET /api/v1/firewall/v2`), and they explain where v1 and v2 differ.

## Consequences

- `TestLiveGfwV2ALG` covers passive FTP, active FTP judged `allow (ALG)`, bounce refusal and the
  off switch.
- `gfw.api` changes: `gfw_v2_set` and `gfw_v2_get_reply` gain `alg_off`, and the reply gains
  three ALG counters.
- FW-10 has to decide how ALG-allowed connections pass stage 1 until stage 1 is removed.
