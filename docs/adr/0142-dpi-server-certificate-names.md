# ADR-0142: Application from the server certificate (TLS 1.2 and older, DTLS)

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner), Claude

## Context

Since DPI-11 (ADR-0137) gdpi links nDPI 6's LGPL core, without nDPI's dual-licensed TLS
dissector. Gencore's extractors read the client hello (ADR-0128), and nDPI's public host match
turns its server name into the application. nDPI 5.0's TLS dissector also read the server's
certificate. When the client sent no server name, or one its lists did not know, it named the
application from the certificate's subjectAltName DNS names, else from the certificate subject
(its list of subjects such as `O=Windscribe` or `CN=AnyDesk Client`). It also parsed DTLS
hellos and certificates. The DPI-11 comparison listed 86 flows lost this way: 82 `loss-cert`
and 4 `loss-dtls-app`.

Under TLS 1.2 and older, and DTLS 1.2 and older, the server's certificate travels in the clear;
TLS 1.3 encrypts it. No library reads it under a licence we may use inline. nDPI's reader is in
the dual-licensed file; OpenSSL's X.509 parser could do it, but it allocates, and it is far more
code than reading two fields needs.

## Decision

1. **Gencore's reader, in `meta.c` (no nDPI dependency, like the hello extractors).**
   - `gm_tls_server` reads the server's first flight. The ServerHello comes first: a
     ServerHello that chooses TLS 1.3, a draft of it or DTLS 1.3 means the certificate is
     encrypted, so the reader stops. Then comes the Certificate message, of which it reads only
     the first certificate, the server's own, as nDPI 5.0 did. A flight that starts at the
     Certificate (the flow was first seen after its ServerHello) is read too.
   - A minimal DER reader takes three things from the certificate: the subject's common name,
     the subjectAltName DNS names in order (lower case, at most 1 KB of names), and the subject
     as `C=…, O=…, CN=…`. The subject string has the CN, C, L, ST, O and OU attributes in
     order, values cut to 63 characters, non-printable values left out, the format nDPI's
     subject list is written for.
   - Every read is bounded by the length given; the reader allocates nothing.
2. **The flow waits for the certificate.** A TLS (TCP) or DTLS client hello whose name gave no
   application and no category puts the flow in `GM_FLOW_CERT`:
   - **While it waits:** gm_feed collects the other side's bytes (in sequence over TCP;
     reassembled by message sequence and fragment offset over DTLS), and nDPI does not see the
     packets.
   - **On the certificate:** the first DNS name nDPI's host lists know names the application;
     else the subject on nDPI's subject list; else the flow is the protocol alone. This is the
     order nDPI 5.0 tried them in.
   - **Without a certificate** (TLS 1.3, a resumed session, a gap, the packet limit, the flow
     ending), the flow is the protocol the hello named: TLS, a mail protocol on its TLS port,
     or DTLS.
   - **Hellos that keep today's behaviour:** a hello whose name matched an application or only a
     category is classified at once, as nDPI 5.0 classified it at the hello.
3. **A flight without a client hello.** When a flow's first TLS or DTLS bytes are the server's
   ServerHello or Certificate, gdpi reads the certificate too. Such flows are older than the
   flow table, or only their server direction passes the appliance. They are classified from
   the certificate unless nDPI has named the flow (STUN or RTP carrying DTLS stays nDPI's). The
   flow's name is the certificate's common name when the hello gave none.
4. **DTLS client hellos** are parsed: one unfragmented hello per datagram, the cookie skipped,
   JA4 with transport `d`. They are classified as DTLS plus the name's application, unless
   nDPI has already named the flow.
5. **nDPI's subject list through a Gencore addition to the LGPL core.** The list
   (`tls_certificate_match` in `ndpi_content_match.c.inc`) is LGPL, but nDPI 6 has no public
   function to match it. `gencore_lgpl_core.c`, Gencore's LGPL file in libndpi (ADR-0137), gets
   `gencore_match_cert_subject`, which matches a subject string against that list. It is new
   code written against nDPI's internal structures, nothing taken from the removed dissectors,
   and it ships with the library's other changes (`gencore-changes`).

## Alternatives considered

- **OpenSSL `d2i_X509`.** It allocates per certificate on the worker and parses everything,
  including the public key. Rejected: more cost and attack surface than two fields need, and
  it still needs the TLS and DTLS record and handshake framing around it.
- **Classify at the hello and change the application when the certificate arrives.** Policy and
  counters would see two applications for one flow. Rejected: the policy verdict, counters and
  the classification record are made once per flow. Waiting one round trip for flows whose
  name matched nothing is what nDPI 5.0 did.
- **Copy nDPI's subject list into gdpi.** Rejected: it is LGPL data, and copying it would put
  LGPL content in proprietary code. The accessor keeps the list in the library, where it is
  updated with nDPI.
- **Match the certificate's common name against the host lists as well.** nDPI 5.0 did not, and
  it would change classifications that match today. Rejected; the common name is kept as the
  flow's name for reports and URL categories when the hello had none.

## Consequences

- **Parity with nDPI 5.0** on its 9,999 sample flows (`dataplane/test/meta.sh`): the protocol
  is now the same for 9,760 (97.6%), up from 9,686 (96.9%).
  - **Recovered:** 77 of the 86 listed flows match 5.0 again: Webex 25, Waze 12, AnyDesk,
    FortiClient, DNScrypt, KakaoTalk, Facebook, Cloudflare, Rockstar Games, Windows Update,
    Discord and others.
  - **Not certificate cases:** 8 flows were named by nDPI 5.0's caches (its Teams cache from an
    earlier flow of the same client, its Ookla cache), by its Tor name heuristic under TLS 1.3,
    or not reached after STARTTLS. They are relisted under those reasons.
  - **Upstream:** 1 flow is an nDPI 6.0 host-list change (`*.vo.msecnd.net`: Azure in 5.0,
    Microsoft365 in 6.0).
  - **Gains:** 3 flows are named where neither 5.0 nor 6.0 with its own TLS dissector names
    them (`gain-cert`).
- **Latency:** a TLS flow whose name matches nothing is classified one round trip later, when the
  server's certificate arrives, or at the packet limit. Flows with a known name are unchanged.
- **Memory:** a flow waiting for a certificate holds a 16 KB buffer over TCP, or 18 KB over DTLS,
  until the first certificate is complete. It is freed then, or when the flow gives up, the
  same bound as a client hello being reassembled. `gm_hello_t` grows by 1.5 KB; it lives on the
  worker's stack.
- **Tests:**
  - unit tests in `meta_test.c`, with a real certificate as test data: names, subject, cuts,
    TLS 1.3, a resumed session, segments and gaps, flights without a hello, DTLS hello and JA4,
    DTLS fragments out of order and retransmitted;
  - the fuzz target `fuzz_gdpi_cert`, with `fuzz_gdpi_meta` extended into the waiting state;
  - the live test `TestLiveDPICertificate`: TLS 1.2 without a server name to a server whose
    certificate names `www.youtube.com` is classified as YouTube, and TLS 1.3 to the same server
    stays plain TLS.
- **Not covered:** certificates under TLS 1.3 and QUIC (encrypted by design); fragmented DTLS
  client hellos; nDPI 5.0's caches (follow-up only if a customer needs them).
