#!/usr/bin/env bash
# TEL-07 lab check (ADR-0129, ADR-0154): a real DHCP client's device record and the resolver's
# answers for Internet names. Run on the lab host:
#   tools/lab/tel07-check.sh [install.conf]
# The lab's WAN has no Internet. For this check only, the server VM forwards and masquerades
# 10.2.0.0/24 out of its management link, and the appliance gets a default route to it, its
# resolver on the lan (forwarding to 1.1.1.1) and a DHCP server on the lan.
# On the client VM, systemd-networkd takes a lease on a macvlan (MAC 00:16:3e:5a:01:02, host
# name gc-lab-client) with its default settings, so its parameter request list is networkd's
# own; the lease's routes get metric 9999, below the VM's own, and the VM keeps its host name.
# dig then asks the appliance's resolver for Internet names from the leased address. Checks:
#   - GET /analytics/dhcp-devices: the MAC, host name, option 55 fingerprint and the device
#     type and OS family classified from it;
#   - GET /analytics/dns-answers: example.com and wikipedia.org answered to the leased address;
#   - GET /analytics/clients/<leased address>: the device section.
# Everything is restored at the end.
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
MAC=00:16:3e:5a:01:02
HOST=gc-lab-client

api GET /api/v1/config/running >"$work/running.json"
lanif=$(python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1]))["config"]; print([z for z in c["policy"]["zones"] if z["name"]=="lan"][0]["interfaces"][0])' "$work/running.json")
python3 -I - "$work/running.json" "$work/base.json" "$work/tel.json" "$IP_WAN_server" "$lanif" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
n = c["network"]
n.setdefault("static_routes", []).append({"prefix": "0.0.0.0/0", "next_hop": sys.argv[4], "description": "tel07-check"})
n.setdefault("dns", {}).setdefault("resolver", {"listen_interfaces": ["lan"], "upstreams": ["1.1.1.1"]})
n.setdefault("dhcp", {})["server"] = {"subnets": [{"interface": sys.argv[5], "subnet": "10.1.0.0/24",
                                                   "pools": ["10.1.0.150-10.1.0.160"], "lease_time": "1h"}]}
json.dump(c, open(sys.argv[3], "w"))
EOF

fwd0=$(rsh server "cat /proc/sys/net/ipv4/ip_forward")
cdev=$(rsh client "ip -o route get $IP_WAN_server" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
ai0=$(rsh client "cat /proc/sys/net/ipv4/conf/$cdev/arp_ignore"); aa0=$(rsh client "cat /proc/sys/net/ipv4/conf/$cdev/arp_announce")
cleanup() {
  echo "== restoring"
  rsh client "sudo ip rule del priority 150 2>/dev/null; sudo ip route flush table 150 2>/dev/null; sudo sysctl -qw net.ipv4.conf.$cdev.arp_ignore=$ai0 net.ipv4.conf.$cdev.arp_announce=$aa0; sudo ip link del gcdhcp0 2>/dev/null; sudo rm -f /etc/systemd/network/90-gcdhcp.network; sudo networkctl reload" || true
  if commit "$work/base.json" "TEL-07 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rsh server "sudo nft delete table ip tel07test 2>/dev/null; echo ${fwd0:-0} | sudo tee /proc/sys/net/ipv4/ip_forward >/dev/null" || true
  rm -rf "$work"
}
trap cleanup EXIT

echo "== server: forwarding and masquerade of 10.2.0.0/24 out of mgmt (this check only)"
rsh server "echo 1 | sudo tee /proc/sys/net/ipv4/ip_forward >/dev/null && sudo nft add table ip tel07test && sudo nft add chain ip tel07test post '{ type nat hook postrouting priority 100; }' && sudo nft add rule ip tel07test post ip saddr 10.2.0.0/24 oifname mgmt masquerade" || exit 1
echo "== appliance: default route, resolver and DHCP server on the lan ($lanif)"
commit "$work/tel.json" "TEL-07 lab check: resolver and DHCP server" || exit 1
sleep 5

echo "== client: systemd-networkd DHCP on macvlan gcdhcp0 ($MAC) over $cdev"
rsh client "printf '[Match]\nName=gcdhcp0\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n\n[DHCPv4]\nRouteMetric=9999\nUseHostname=no\nSendHostname=yes\nHostname=$HOST\n' | sudo tee /etc/systemd/network/90-gcdhcp.network >/dev/null && sudo networkctl reload && sudo ip link add link $cdev gcdhcp0 type macvlan mode bridge && sudo ip link set gcdhcp0 address $MAC && sudo ip link set gcdhcp0 up" || exit 1
lease=""
for _ in $(seq 1 30); do
  lease=$(rsh client "ip -4 -o addr show dev gcdhcp0" | sed -n 's/.* inet \([0-9.]*\)\/.*/\1/p' | head -1)
  [ -n "$lease" ] && break
  sleep 1
done
[ -n "$lease" ] && ok "networkd leased $lease" || { bad "no DHCP lease on gcdhcp0"; exit 1; }
# The VM's own lan NIC is on the same subnet: without these, the lease's packets leave through
# it and it answers ARP for the lease (Linux "ARP flux"), so the appliance would link the lease
# to the NIC's MAC instead of the macvlan's.
rsh client "sudo sysctl -qw net.ipv4.conf.$cdev.arp_ignore=1 net.ipv4.conf.$cdev.arp_announce=2 && sudo ip route replace 10.1.0.0/24 dev gcdhcp0 src $lease table 150 && sudo ip rule add from $lease table 150 priority 150 && sudo ip neigh flush dev $cdev" || exit 1

for n in example.com wikipedia.org; do
  a=$(rsh client "dig +short +time=3 -b $lease @$IP_LAN_appliance $n A" | head -1)
  [ -n "$a" ] && ok "$n resolved by the appliance for $lease ($a)" || bad "$n: no answer"
done
echo "== waiting for the records (up to 90 s)"
for _ in $(seq 1 18); do
  sleep 5
  api GET "/api/v1/analytics/dhcp-devices?window=1h&q=$MAC" >"$work/dhcp.json"
  api GET "/api/v1/analytics/dns-answers?window=1h&ip=$lease" >"$work/dns.json"
  # The client page names the device by its identity row, which the lease source writes once it
  # has polled Kea (every few seconds, then a 5 s flush).
  api GET "/api/v1/analytics/clients/$lease?window=1h" >"$work/client.json"
  python3 -I - "$work/dhcp.json" "$work/dns.json" "$work/client.json" "$MAC" <<'EOF' && break
import json, sys
dev = [d for d in json.load(open(sys.argv[1])).get("devices") or [] if d["mac"].lower() == sys.argv[4]]
qs = {a["query"].rstrip(".") for a in json.load(open(sys.argv[2])).get("answers") or []}
ident = json.load(open(sys.argv[3])).get("identity") or {}
sys.exit(0 if dev and {"example.com", "wikipedia.org"} <= qs and ident.get("mac", "").lower() == sys.argv[4] else 1)
EOF
done
python3 -I - "$work/dhcp.json" "$work/dns.json" "$work/client.json" "$MAC" "$HOST" <<'EOF' || fail=1
import json, sys
mac, host = sys.argv[4], sys.argv[5]
dev = [d for d in json.load(open(sys.argv[1])).get("devices") or [] if d["mac"].lower() == mac]
answers = json.load(open(sys.argv[2])).get("answers") or []
client = json.load(open(sys.argv[3]))
good = True
def check(cond, what):
    global good
    print(("\033[1;32m  PASS\033[0m " if cond else "\033[1;31m  FAIL\033[0m ") + what)
    good = good and cond
d = dev[0] if dev else {}
print("  dhcp device:", {k: d.get(k) for k in ("mac", "hostname", "vendor_class", "fingerprint", "os_family", "device_type", "addr", "messages")})
check(bool(dev), "dhcp_devices has the MAC")
check(d.get("hostname") == host, f"its host name is {host}")
check(bool(d.get("fingerprint")), "its option 55 fingerprint is recorded")
check(d.get("os_family") == "Linux", f"OS family from the fingerprint: {d.get('os_family')!r} (want 'Linux')")
for q in ("example.com", "wikipedia.org"):
    a = [x for x in answers if x["query"].rstrip(".") == q]
    print(f"  dns answer {q}:", [(x.get("rcode"), x.get("answers"), x.get("client")) for x in a[:2]])
    check(any(x.get("rcode") in ("NOERROR", 0, "0") and x.get("answers") for x in a), f"dns_answers has {q} answered to the client")
dv = client.get("device") or {}
print("  client device:", {k: dv.get(k) for k in ("type", "os", "vendor", "confidence", "random_mac", "mac_vendor")},
      "identity:", {k: (client.get("identity") or {}).get(k) for k in ("mac", "hostname", "user_source")})
check(not dv.get("random_mac"), f"{mac} is not a private MAC on the client page")
check(dv.get("os") == "Linux", f"the client page's OS: {dv.get('os')!r}")
sys.exit(0 if good else 1)
EOF

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
