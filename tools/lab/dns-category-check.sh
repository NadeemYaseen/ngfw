#!/usr/bin/env bash
# DPI-09 lab check, the resolver path (ADR-0094): a deny rule for a web category makes the
# appliance's resolver (Unbound RPZ) answer NXDOMAIN for the category's sites, for the rule's
# clients, and logs the block (ADR-0153). Run on the lab host:
#   tools/lab/dns-category-check.sh [install.conf]
# The lab's WAN has no Internet. For this check only, the server VM forwards and masquerades
# 10.2.0.0/24 out of its management link, and the appliance gets a default route to it, so the
# appliance can download UT1's gambling list and resolve names that are not blocked; the
# appliance's resolver is turned on for the lan (forwarding to 1.1.1.1) if it is not. Checks, with
# the client asking the appliance's resolver (10.1.0.1):
#   - 888casino.com, www.888casino.com and bet365.com: NXDOMAIN;
#   - example.com and wikipedia.org: answered;
#   - GET /api/v1/analytics/dns/blocks lists the blocked names with the client's address;
#   - with the rule removed, 888casino.com resolves again.
# Everything is restored at the end: the appliance's configuration, the server's forwarding and
# masquerade.
set -uo pipefail
# shellcheck disable=SC2029,SC2154 # commands for the VMs are built here; lab.env and api.sh set the variables

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/lab.env"
# shellcheck disable=SC1091
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"

fail=0
ok()  { printf '\e[1;32m  PASS\e[0m %s\n' "$*"; }
bad() { printf '\e[1;31m  FAIL\e[0m %s\n' "$*"; fail=1; }
# shellcheck disable=SC2086
rsh() { local vm=$1; shift; local ipvar="IP_MGMT_$vm"; ssh $SSH_OPTS "gencore@${!ipvar}" "$@"; }
work=$(mktemp -d)
# shellcheck disable=SC1091
source "$here/api.sh"
api_login "${1:-}" || exit 1
commit() {
  local r
  r=$(api PUT /api/v1/config/candidate "$1")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "candidate refused: $r" >&2; return 1; fi
  printf '{"message":"%s"}' "$2" >"$work/commit.json"
  r=$(api POST /api/v1/config/commit "$work/commit.json")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "commit refused: $r" >&2; return 1; fi
  sleep 5
}
RES=$IP_LAN_appliance

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/route.json" "$work/deny.json" "$IP_WAN_server" <<'EOF'
import json, sys, uuid
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
c["network"].setdefault("static_routes", []).append({"prefix": "0.0.0.0/0", "next_hop": sys.argv[5], "description": "dns-category-check"})
# The appliance's resolver for the lan, forwarding to 1.1.1.1 (only a configured resolver enforces).
c["network"].setdefault("dns", {}).setdefault("resolver", {"listen_interfaces": ["lan"], "upstreams": ["1.1.1.1"]})
json.dump(c, open(sys.argv[3], "w"))
p = c["policy"]
p.setdefault("app_objects", []).append({"name": "dc-gambling", "web_categories": ["gambling"]})
p["rules"] = [{"id": str(uuid.uuid4()), "name": "dc no gambling", "enabled": True, "from": ["lan"], "to": ["wan"],
               "apps": ["dc-gambling"], "action": "deny"}] + p["rules"]
json.dump(c, open(sys.argv[4], "w"))
EOF

fwd0=$(rsh server "cat /proc/sys/net/ipv4/ip_forward")
cleanup() {
  echo "== restoring"
  if commit "$work/base.json" "DPI-09 resolver lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rsh server "sudo nft delete table ip dnscattest 2>/dev/null; echo ${fwd0:-0} | sudo tee /proc/sys/net/ipv4/ip_forward >/dev/null" || true
  rm -rf "$work"
}
trap cleanup EXIT

echo "== server: forwarding and masquerade of 10.2.0.0/24 out of mgmt (this check only)"
rsh server "echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward >/dev/null && sudo nft add table ip dnscattest && sudo nft add chain ip dnscattest post '{ type nat hook postrouting priority 100; }' && sudo nft add rule ip dnscattest post ip saddr 10.2.0.0/24 oifname mgmt masquerade" || exit 1
echo "== appliance: default route via $IP_WAN_server and the resolver, then the deny rule for gambling"
commit "$work/route.json" "DPI-09 resolver lab check: default route" || exit 1
commit "$work/deny.json" "DPI-09 resolver lab check: deny gambling" || exit 1
loaded=""
for _ in $(seq 1 60); do
  api GET /api/v1/security/url-categories >"$work/cats.json"
  if python3 -I -c 'import json,sys; c=[x for x in json.load(open(sys.argv[1])).get("in_use") or [] if x["name"]=="gambling"]; sys.exit(0 if c and c[0].get("domains",0)>1000 and c[0].get("dns") else 1)' "$work/cats.json"; then loaded=1; break; fi
  sleep 5
done
python3 -I -c 'import json,sys; print("  ", [x for x in json.load(open(sys.argv[1])).get("in_use") or [] if x["name"]=="gambling"])' "$work/cats.json"
[ -n "$loaded" ] && ok "gambling list loaded and enforced by the resolver" || { bad "gambling list not loaded for the resolver"; exit 1; }
sleep 5

rcode() { rsh client "dig +time=3 +tries=2 @$RES $1 A" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
for n in 888casino.com www.888casino.com bet365.com; do
  r=$(rcode $n); [ "$r" = NXDOMAIN ] && ok "$n: NXDOMAIN" || bad "$n: ${r:-no answer} (want NXDOMAIN)"
done
for n in example.com wikipedia.org; do
  r=$(rcode $n); a=$(rsh client "dig +short +time=3 @$RES $n A" | head -1)
  [ "$r" = NOERROR ] && [ -n "$a" ] && ok "$n: answered ($a)" || bad "$n: ${r:-no answer} '$a'"
done
sleep 5
api GET "/api/v1/analytics/dns/blocks?window=15m" >"$work/blocks.json"
python3 -I - "$work/blocks.json" "$IP_LAN_client" <<'EOF' && ok "the DNS block log names the sites and the client" || bad "DNS block log"
import json, sys
d = json.load(open(sys.argv[1])); client = sys.argv[2]
recent = d.get("recent") or []
names = {r["name"].rstrip(".") for r in recent if r.get("client") == client}
print("  recent:", [(r.get("name"), r.get("client"), r.get("list"), r.get("rule"), r.get("action")) for r in recent[:6]])
sys.exit(0 if {"888casino.com", "bet365.com"} <= names else 1)
EOF

echo "== the rule removed"
commit "$work/route.json" "DPI-09 resolver lab check: rule removed" || exit 1
sleep 5
r=$(rcode 888casino.com); [ "$r" = NOERROR ] && ok "888casino.com resolves again" || bad "888casino.com without the rule: ${r:-no answer}"

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
