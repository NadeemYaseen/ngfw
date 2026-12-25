#!/usr/bin/env python3
"""Compares gdpi's classification on nDPI 6's LGPL core with nDPI 5.0's (DPI-11, ADR-0137).

Test tooling, run by dataplane/test/meta.sh. Inputs are two appid_dump outputs over the same
captures, one line per flow (file, flow, protocol, category, breed, host):

  appid_compare.py REF NEW EXPECTED [--hosts5 HM5 --hosts6 HM6] [--write]

Every flow whose protocol, category or breed differs must be listed in EXPECTED (a TSV: file,
flow, reference, new, reason), each difference reviewed and explained in ADR-0137. The check
fails on a difference that is not listed, or listed with other values, and on a listed flow
that no longer differs (the list is kept exact; rerun with --write and review the change).

--write rewrites EXPECTED from the current differences. A difference already listed keeps its
reason; a new one gets a suggested reason from the rules below (HM5/HM6: `appid_dump -m`
host-list matches against each version), to be reviewed before committing.
"""

import argparse
import collections
import sys

# Protocols whose dissectors ntop dual-licenses (TLS, QUIC, DNS, DHCP), the ones nDPI reaches
# through them (DTLS, mDNS, LLMNR, STARTTLS mail, DoT/DoQ) and STUN, which hands over to DTLS.
FAMILY = {"TLS", "QUIC", "DTLS", "DNS", "DHCP", "MDNS", "LLMNR", "STUN", "SMTPS", "POPS", "IMAPS",
          "FTPS", "DoH_DoT", "RDP"}
ENCRYPTED_GQUIC = ("quic_q50", "quic_t50", "quic_t51", "gquic.pcap")


def load(path):
    rows = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 6:
                continue
            rows[(p[0], p[1])] = p[2:6]
    return rows


def load_hosts(path):
    if not path:
        return {}
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) == 2:
                out[p[0]] = p[1]
    return out


def split(name):
    parts = name.split(".", 1)
    return (parts[0], parts[1]) if len(parts) == 2 else ("", parts[0])


def suggest(key, ref, new, hm5, hm6):
    rp, np = ref[0], new[0]
    rm, ra = split(rp)
    nm, na = split(np)
    host = new[3] or ref[3]
    if rp == np:
        if rp.startswith("HTTP") or (ra in hm6 and hm5.get(host) != hm6.get(host)):
            return "upstream: nDPI 6.0's category or breed for this application"
        if ref[3] == new[3] and host and hm5.get(host) == hm6.get(host):
            return "upstream: nDPI 6.0's category or breed for this host"
        return "loss-tls-meta: category or breed from the TLS dissector (certificate, cipher checks)"
    if rp == "Unknown" and np == "DNS":
        return "gain-dns: Gencore's DNS extractor reads messages nDPI 5.0 rejects (bad lengths)"
    if not ({rm, ra} & FAMILY) and not ({nm, na} & FAMILY):
        return "upstream: nDPI 6.0 dissector or protocol list change"
    if rm in ("DTLS", "") and ra in ("DTLS",) or rm == "DTLS":
        if nm == "STUN" or na == "STUN":
            return "loss-stun-dtls: STUN hands DTLS over to the removed TLS dissector"
        if np == "DTLS":
            return "loss-dtls-app: the DTLS hello and certificate are not parsed by Gencore"
    if rm == "QUIC" and np == "QUIC" and any(s in key[0] for s in ENCRYPTED_GQUIC):
        return "loss-gquic-encrypted: Google QUIC Q050/T050/T051 Initials are not decrypted"
    if host and hm5.get(host, "") != hm6.get(host, "") and na == (hm6.get(host) or na):
        return "upstream: nDPI 6.0's host lists name %s differently" % host
    if host and not ref[3] and new[3] and hm6.get(host) == na:
        return "gain-sni: Gencore's extractor reads a client hello nDPI 5.0 missed"
    if rm in ("TLS", "SMTPS", "POPS", "IMAPS", "FTPS") and (np in ("TLS", rm) or nm == rm):
        if not host or hm5.get(host, "") != ra:
            return "loss-cert: nDPI 5.0 named it from the server certificate"
    return "review"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ref")
    ap.add_argument("new")
    ap.add_argument("expected")
    ap.add_argument("--hosts5")
    ap.add_argument("--hosts6")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    ref, new = load(a.ref), load(a.new)
    if ref.keys() != new.keys():
        print("appid_compare: the two dumps have different flows", file=sys.stderr)
        return 2
    exp = {}
    try:
        with open(a.expected, encoding="utf-8") as f:
            for line in f:
                if line.startswith("#") or not line.strip():
                    continue
                p = line.rstrip("\n").split("\t")
                exp[(p[0], p[1])] = p[2:5]
    except FileNotFoundError:
        pass
    hm5, hm6 = load_hosts(a.hosts5), load_hosts(a.hosts6)

    diffs = {}
    for k in sorted(ref, key=lambda k: (k[0], int(k[1]))):
        r, n = ref[k], new[k]
        if r[:3] != n[:3]:
            diffs[k] = ("|".join(r[:3]), "|".join(n[:3]))
    same = sum(1 for k in ref if ref[k][0] == new[k][0])
    print("APPID flows %d, same protocol %d, protocol differs %d, any difference %d"
          % (len(ref), same, len(ref) - same, len(diffs)))

    if a.write:
        with open(a.expected, "w", encoding="utf-8") as f:
            f.write("# Reviewed classification differences, nDPI 5.0 (reference) against gdpi on nDPI 6's\n")
            f.write("# LGPL core (DPI-11, ADR-0137). Generated by appid_compare.py --write; reasons reviewed.\n")
            f.write("# file\tflow\treference protocol|category|breed\tgdpi\treason\n")
            for k, (r, n) in diffs.items():
                old = exp.get(k)
                reason = old[2] if old and old[0] == r and old[1] == n else suggest(k, ref[k], new[k], hm5, hm6)
                f.write("%s\t%s\t%s\t%s\t%s\n" % (k[0], k[1], r, n, reason))
        print("appid_compare: wrote %d differences to %s" % (len(diffs), a.expected))
        return 0

    bad = 0
    for k, (r, n) in diffs.items():
        e = exp.get(k)
        if not e or e[0] != r or e[1] != n:
            print("APPID-NEW %s#%s: %s -> %s%s" % (k[0], k[1], r, n,
                  " (listed as %s -> %s)" % (e[0], e[1]) if e else ""))
            bad += 1
    for k, e in exp.items():
        if k not in diffs:
            print("APPID-GONE %s#%s: listed %s -> %s, now the same as the reference" % (k[0], k[1], e[0], e[1]))
            bad += 1
    reasons = collections.Counter(exp[k][2].split(":")[0] for k in diffs if k in exp)
    for r, c in sorted(reasons.items()):
        print("APPID reason %-22s %d" % (r, c))
    if bad:
        print("appid_compare: %d differences not as reviewed in %s" % (bad, a.expected))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
