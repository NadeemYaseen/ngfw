#!/usr/bin/env bash
# End-to-end smoke test for the virtual lab (INF-03 acceptance): client -> appliance (VPP) -> server.
#   1. ICMP from client to server through the appliance
#   2. iperf3 TCP from client to server (reports Gbit/s; virtio lab is not a performance number)
#   3. NAT44 translation present on the appliance for the client's flow
#   4. (optional) reflexive ACL sessions present
#   5. data plane node errors (informational)
#   6. when the gdpi plugin is loaded: an HTTP session classified by nDPI in VPP (ADR-0032), and
#      application control: HTTP to Wikipedia is blocked by the lab's app rule, GitHub passes
#      (ADR-0034)
#   7. when the agent runs gencore-suricata: two demo attacks raise IDS alerts that reach the
#      agent's EVE consumer (ADR-0033)
#   8. with gsteer and an inline profile: Suricata drops a request its drop rule matches, and
#      other requests pass (ADR-0035); a rule without a profile is not inspected (ADR-0038).
#      A bundle install has no lab demo rules: the drop rule is then added as a custom rule
#      (security.custom_rules) for the check, and the original configuration committed back
#   9. when the appliance serves DHCP: the client obtains a lease through VPP (Kea in the netns)
#  10. when routing is configured: every BGP session Established, every OSPF neighbor Full
#      (ADR-0048), and BFD up where enabled
#  11. CPU isolation (OS-11): VPP's worker CPUs isolated and quiet, measured over 10 s: local
#      timer interrupts, forced context switches of the worker threads, other threads there
# Exit non-zero on any failure. Run from the host after `lab.sh up` and `lab.sh provision`, or
# after a bundle install with its install.conf as the argument (the API checks log in with its
# admin password): tools/lab/smoke-test.sh [install.conf]
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/lab.env"
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"

fail=0
ok()   { printf '\e[1;32m  PASS\e[0m %s\n' "$*"; }
bad()  { printf '\e[1;31m  FAIL\e[0m %s\n' "$*"; fail=1; }
# shellcheck disable=SC2086
rsh()  { local vm=$1; shift; local ipvar="IP_MGMT_$vm"; ssh $SSH_OPTS "gencore@${!ipvar}" "$@"; }

# Right after provisioning, VPP's DPDK links and neighbour entries take a few seconds to come up
# (first run on nested KVM, 2026-11-26): wait for the appliance to answer before judging.
# shellcheck disable=SC1091
source "$here/api.sh"
# The API checks need a login; without one they fail rather than pass unseen.
api_ok=0
api_login "${1:-}" && api_ok=1

reachable() { local i; for i in $(seq 30); do rsh client "ping -c 1 -W 1 $1" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

echo "== 1. connectivity"
reachable "$IP_LAN_appliance" || true
reachable "$IP_WAN_server" || true
if rsh client "ping -c 3 -W 2 $IP_WAN_server" >/dev/null 2>&1; then ok "client -> server ICMP via appliance"; else bad "client cannot ping server ($IP_WAN_server)"; fi
if rsh client "ping -c 1 -W 2 $IP_LAN_appliance" >/dev/null 2>&1; then ok "client -> appliance lan address"; else bad "client cannot ping appliance lan ($IP_LAN_appliance)"; fi

echo "== 2. TCP throughput (iperf3, 10 s)"
rsh server "pkill iperf3 >/dev/null 2>&1; nohup iperf3 -s -D >/dev/null 2>&1" || true
sleep 1
json=$(rsh client "iperf3 -c $IP_WAN_server -t 10 -P 4 -J" 2>/dev/null || true)
if [ -n "$json" ] && grep -q '"end"' <<<"$json"; then
  gbps=$(echo "$json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(round(d["end"]["sum_received"]["bits_per_second"]/1e9,2))' 2>/dev/null || true)
  if [ -n "$gbps" ] && [ "$gbps" != "0.0" ]; then ok "iperf3 client -> server: ${gbps} Gbit/s"; else bad "iperf3 ran but moved no data"; fi
else
  bad "iperf3 run failed"
fi

echo "== 3. NAT44 sessions on appliance"
nat=$(rsh appliance "sudo vppctl show nat44 sessions" 2>/dev/null || true)
if grep -q "$IP_LAN_client" <<<"$nat"; then
  ok "nat44 session(s) for $IP_LAN_client present"
  echo "$nat" | grep -m3 "$IP_LAN_client" | sed 's/^/       /'
else
  bad "no nat44 sessions for $IP_LAN_client (output: $(echo "$nat" | head -3 | tr '\n' ' '))"
fi

echo "== 4. reflexive ACL sessions (informational unless SMOKE_ACL=1)"
acl=$(rsh appliance "sudo vppctl show acl-plugin sessions" 2>/dev/null || true)
if grep -qiE 'sessions|total' <<<"$acl"; then ok "acl-plugin session table readable"; else
  if [ "${SMOKE_ACL:-1}" = "1" ]; then bad "acl-plugin sessions not readable"; else echo "  SKIP acl disabled"; fi
fi

echo "== 5. data plane health"
errs=$(rsh appliance "sudo vppctl show errors" 2>/dev/null | grep -Ei 'drop|error' | grep -vE ' 0 ' | head -5 || true)
if [ -z "$errs" ]; then ok "no notable node errors"; else echo "  INFO node counters:"; echo "$errs" | sed 's/^/       /'; fi

# An HTTP server on the WAN side for the application and IDS checks.
web() {
  rsh server "ss -ltn | grep -q ':8080 ' || setsid -f python3 -m http.server 8080 --directory /tmp </dev/null >/dev/null 2>&1"
  sleep 1
}

echo "== 6. application identification (gdpi, when installed)"
gd=$(rsh appliance "sudo vppctl show gdpi" 2>/dev/null || true)
if grep -q 'enabled on' <<<"$gd"; then
  web
  code=$(rsh client "curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Host: www.github.com' http://$IP_WAN_server:8080/" || true)
  sleep 1
  apps=$(rsh appliance "sudo vppctl show gdpi summary" 2>/dev/null || true)
  if grep -q 'HTTP' <<<"$apps"; then ok "nDPI in VPP classified the HTTP session"; echo "$apps" | grep -E 'HTTP|flows:' | sed 's/^/       /'
  else bad "no HTTP application in show gdpi summary: $(echo "$apps" | head -3 | tr '\n' ' ')"; fi
  ap=$(rsh appliance "sudo vppctl show gdpi app-policy" 2>/dev/null || true)
  if grep -q 'deny' <<<"$ap"; then
    blocked=$(rsh client "curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Host: www.wikipedia.org' http://$IP_WAN_server:8080/" || true)
    if [ "$code" = 200 ] && [ "$blocked" != 200 ]; then ok "application control: GitHub HTTP $code, Wikipedia blocked (HTTP ${blocked:-none})"
      rsh appliance "sudo vppctl show gdpi app-policy" 2>/dev/null | grep -E 'blocked' | sed 's/^/       /'
      # The agent's rule hits carry the block count of the app rule (ADR-0034).
      n=$(api GET /api/v1/firewall/rule-hits 2>/dev/null |
        python3 -I -c 'import json,sys; print(sum(r.get("app_blocked", 0) for r in json.load(sys.stdin)["rules"] if r["name"] == "Block Wikipedia"))' 2>/dev/null || echo 0)
      if [ "${n:-0}" -ge 1 ]; then ok "rule hits: \"Block Wikipedia\" blocked $n flows"
      else bad "rule hits: no app_blocked count on \"Block Wikipedia\""; fi
    else bad "application control: GitHub HTTP $code (want 200), Wikipedia HTTP $blocked (want blocked)"; fi
  fi
else
  echo "  SKIP gdpi not loaded or not enabled"
fi

echo "== 7. intrusion detection (agent-managed Suricata, when installed)"
alerts() { rsh appliance "curl -s http://127.0.0.1:9090/metrics" 2>/dev/null | awk '/^gencore_eve_events_total\{type="alert"\}/ {print $2+0; f=1} END {if (!f) print 0}'; }
if rsh appliance "systemctl is-active -q gencore-suricata" 2>/dev/null; then
  # "ruleset installed" in the agent's log is not enough: Suricata takes half a minute to load it
  # and uses it only from "rule reload complete" on. An engine that keeps running without rules is
  # a failure (found by the 0.0.5 release test). The state after the log's last start or reload:
  rules_state() {
    rsh appliance "sudo cat /var/log/gencore-suricata/suricata.log" 2>/dev/null | awk '
      /no rules were loaded/ { n = 0 }
      match($0, /[0-9]+ rules successfully loaded/) { n = substr($0, RSTART, RLENGTH) + 0 }
      /rule reload starting/ { s = "loading" }
      /Engine started|rule reload complete/ { s = n > 0 ? "loaded" : "empty" }
      END { print s, n + 0 }'
  }
  state=""
  for _ in $(seq 36); do
    state=$(rules_state)
    [ "${state% *}" = loaded ] && break
    sleep 5
  done
  if [ "${state% *}" = loaded ]; then ok "Suricata runs with ${state#* } rules"
  else bad "Suricata runs without its rules ($state)"; fi
  web
  before=$(alerts)
  if rsh appliance "grep -qs 9000001 /var/lib/gencore/suricata/rules/local.rules"; then
    # The lab provisioning's demo rules: 9000001 (sqlmap user agent) and 9000002 (path
    # traversal), tools/demo/demo.rules.
    want=2
    rsh client "curl -s -o /dev/null -m 5 -A 'sqlmap/1.8' http://$IP_WAN_server:8080/; curl -s -o /dev/null -m 5 --path-as-is 'http://$IP_WAN_server:8080/../../etc/passwd'" || true
  else
    # An appliance set up by the installer has only the managed feeds (ET Open): the classic
    # IDS self-test (testmynids.org) — a response containing "uid=0(root)" — matches the stock
    # rule "GPL ATTACK_RESPONSE id check returned root".
    want=1
    rsh server "mkdir -p /tmp/smoke-www && echo 'uid=0(root) gid=0(root) groups=0(root)' > /tmp/smoke-www/id.txt"
    rsh server "ss -ltn | grep -q ':8082 ' || setsid -f python3 -m http.server 8082 --directory /tmp/smoke-www </dev/null >/dev/null 2>&1"; sleep 1
    rsh client "curl -s -o /dev/null -m 5 http://$IP_WAN_server:8082/id.txt" || true
  fi
  after=$before
  for _ in $(seq 20); do after=$(alerts); [ "$after" -ge $((before + want)) ] && break; sleep 1; done
  if [ "$after" -ge $((before + want)) ]; then ok "IDS alerts reached the agent ($before -> $after)"
  else bad "IDS alerts $before -> $after (want +$want); journalctl -u gencore-suricata, /var/log/gencore-suricata/"; fi
  # Managed rulesets (ADR-0037): the feed was fetched and installed.
  rs=$(api GET /api/v1/security/rulesets 2>/dev/null || true)
  if [ $api_ok = 0 ]; then bad "ruleset: no API login (give the install.conf)"
  elif grep -q '"name"' <<<"$rs"; then
    line=$(python3 -I -c 'import json,sys; f=json.load(sys.stdin)["feeds"][0]; print(f["name"], f["rules"], f["drops"], f.get("error",""))' <<<"$rs" 2>/dev/null || true)
    read -r rname rcount rdrops rerr <<<"$line"
    if [ "${rcount:-0}" -gt 0 ] && [ -z "${rerr:-}" ]; then ok "ruleset $rname installed: $rcount rules, $rdrops turned into drop"
    else bad "ruleset: $line"; fi
  fi
else
  echo "  SKIP gencore-suricata not running"
fi

echo "== 8. inline IPS (gsteer, when the profile is inline)"
gst=$(rsh appliance "sudo vppctl show gsteer" 2>/dev/null || true) # not piped: grep -q + pipefail
if grep -qE ': (inline|per-flow \(fallback inline\))' <<<"$gst"; then
  web
  # Signature 9000004 (drop: a web shell request), tools/demo/demo.rules. The lab provisioning
  # installs those rules; on a bundle install, add the rule through the configuration as a
  # customer would (IDS-06), and put the configuration back afterwards.
  ips_restore=""
  if ! rsh appliance "sudo sh -c 'grep -qs sid:9000004 /var/lib/gencore/suricata/rules/*.rules'"; then
    if [ "$api_ok" = 1 ]; then
      ips_work=$(mktemp -d)
      api GET /api/v1/config/running >"$ips_work/running.json"
      if python3 -I - "$ips_work/running.json" "$here/../demo/demo.rules" "$ips_work/base.json" "$ips_work/test.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[3], "w"))
rule = next(l for l in open(sys.argv[2]) if "sid:9000004;" in l).strip()
sec = c.setdefault("security", {})
sec["custom_rules"] = (sec.get("custom_rules", "").rstrip("\n") + "\n" + rule + "\n").lstrip("\n")
json.dump(c, open(sys.argv[4], "w"))
PY
      then
        ips_commit() { # ips_commit <config file> <message>
          local r
          r=$(api PUT /api/v1/config/candidate "$1")
          if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "candidate refused: $r" >&2; return 1; fi
          printf '{"message":"%s"}' "$2" >"$ips_work/commit.json"
          r=$(api POST /api/v1/config/commit "$ips_work/commit.json")
          if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "commit refused: $r" >&2; return 1; fi
        }
        # Suricata reloads the whole ruleset (about 30 s for ET Open on the lab VM): wait for the
        # reload the commit starts to complete, not just for the rule file.
        reloads() { rsh appliance "sudo grep -c 'rule reload complete' /var/log/gencore-suricata/suricata.log 2>/dev/null" || echo 0; }
        n0=$(reloads)
        if ips_commit "$ips_work/test.json" "smoke test: demo drop rule"; then
          ips_restore=1
          echo "  INFO drop rule 9000004 added as a custom rule for this check"
          for _ in $(seq 180); do
            [ "$(reloads)" -gt "$n0" ] && break; sleep 1
          done
          [ "$(reloads)" -gt "$n0" ] || echo "  INFO Suricata did not report a completed rule reload within 3 minutes"
        fi
      fi
    fi
  fi
  pass=$(rsh client "curl -s -o /dev/null -w '%{http_code}' -m 5 http://$IP_WAN_server:8080/" || true)
  dropped=$(rsh client "curl -s -o /dev/null -w '%{http_code}' -m 5 http://$IP_WAN_server:8080/uploads/cmd.php" || true)
  st=$(rsh appliance "sudo vppctl show gsteer" 2>/dev/null || true)
  if [ "$pass" = 200 ] && [ "$dropped" = 000 ] && grep -q 'Suricata healthy' <<<"$st"; then
    ok "inline IPS: normal HTTP $pass, drop-rule request blocked"
    grep -E '^ +(sent|released|dropped) ' <<<"$st" | sed 's/^/       /'
  else bad "inline IPS: normal HTTP $pass (want 200), drop-rule request HTTP $dropped (want none); $(head -1 <<<"$st")"; fi
  if [ -n "$ips_restore" ]; then
    if ips_commit "$ips_work/base.json" "smoke test: original configuration"; then echo "  INFO original configuration committed back"
    else bad "original configuration not restored: commit $ips_work/base.json by hand"; fi
  fi
  # Per rule (ADR-0038): the same request to 8081 matches a rule without an IPS profile. The lab
  # provisioning (provision/agent.sh) adds that rule; an appliance set up by the customer
  # installer has none, and there 8081 is inspected like the rest.
  perrule=$(rsh appliance "sudo python3 -c \"import json; d=json.load(open('/etc/gencore/agent.json')).get('data_dir','/var/lib/gencore'); n=json.load(open(d+'/config/index.json'))['running']; print('yes' if 'http-8081' in open(d+'/config/versions/%09d.json' % n).read() else 'no')\"" 2>/dev/null || echo no)
  rsh server "ss -ltn | grep -q ':8081 ' || setsid -f python3 -m http.server 8081 --directory /tmp </dev/null >/dev/null 2>&1"; sleep 1
  other=$(rsh client "curl -s -o /dev/null -w '%{http_code}' -m 5 http://$IP_WAN_server:8081/uploads/cmd.php" || true)
  if [ "$perrule" != yes ]; then
    echo "  SKIP per-rule inspection: the running policy has no uninspected rule for TCP 8081"
  elif grep -q 'per-flow' <<<"$st"; then
    if [ "$other" = 404 ]; then ok "per-rule inspection: the same request under a rule without a profile passes (HTTP $other)"
    else bad "per-rule inspection: request under the uninspected rule HTTP $other (want 404 from the server)"; fi
  fi
else
  echo "  SKIP gsteer not loaded or no inline interface"
fi

echo "== 9. DHCP server (Kea in the data-plane namespace, when enabled)"
if rsh appliance "systemctl is-active --quiet kea-dhcp4-server"; then
  # A one-shot DISCOVER/REQUEST on the LAN port; the lease is discarded (no script, own file).
  lease=$(rsh client "sudo timeout 20 /sbin/dhclient -d -v -1 -sf /usr/bin/true -lf /var/tmp/smoke.lease lan 2>&1" | grep -m1 DHCPACK || true)
  if [ -n "$lease" ]; then ok "DHCP: ${lease#*DHCPACK }"; else bad "DHCP: no lease from the appliance on the LAN"; fi
else
  echo "  SKIP the DHCP server is not enabled"
fi

echo "== 10. dynamic routing (FRR in the data-plane namespace, when configured)"
if rsh appliance "systemctl is-active --quiet frr"; then
  bgp=$(rsh appliance "sudo ip netns exec dataplane vtysh -c 'show bgp summary json'" 2>/dev/null || true)
  ospf=$(rsh appliance "sudo ip netns exec dataplane vtysh -c 'show ip ospf neighbor json'" 2>/dev/null || true)
  bfd=$(rsh appliance "sudo ip netns exec dataplane vtysh -c 'show bfd peers json'" 2>/dev/null || true)
  res=$(python3 - "$bgp" "$ospf" "$bfd" <<'PY'
import json, sys
def load(s, d):
    try: return json.loads(s) if s.strip() else d
    except ValueError: return d
bgp, ospf, bfd = load(sys.argv[1], {}), load(sys.argv[2], {}), load(sys.argv[3], [])
for fam in bgp.values():
    for a, p in (fam.get("peers") or {}).items():
        print(("ok" if p.get("state") == "Established" else "bad"), "BGP %s AS %s: %s, %s prefixes received" % (a, p.get("remoteAs"), p.get("state"), p.get("pfxRcd", 0)))
for rid, ns in (ospf.get("neighbors") or {}).items():
    for n in ns:
        st = n.get("nbrState") or n.get("state", "")
        print(("ok" if st.startswith("Full") else "bad"), "OSPF %s on %s: %s" % (rid, n.get("ifaceName", ""), st))
for p in bfd:
    print(("ok" if p.get("status") == "up" else "bad"), "BFD %s: %s" % (p.get("peer"), p.get("status")))
PY
)
  if [ -z "$res" ]; then echo "  SKIP FRR runs but has no neighbors"; fi
  while read -r verdict msg; do
    [ -z "$verdict" ] && continue
    if [ "$verdict" = ok ]; then ok "$msg"; else bad "$msg"; fi
  done <<<"$res"
else
  echo "  SKIP no dynamic routing configured"
fi

echo "== 11. CPU isolation of VPP's workers (measured over 10 s)"
iso=$(rsh appliance "sudo python3 -" <<'PY' 2>/dev/null || true
import glob, os, re, time

def cpus(path):
    out = set()
    try:
        text = open(path).read().strip()
    except OSError:
        return out
    for part in filter(None, text.split(",")):
        a, _, b = part.partition("-")
        if not (a.isdigit() and (b == "" or b.isdigit())):
            continue  # "(null)": not configured
        out.update(range(int(a), int(b or a) + 1))
    return out

def workers():
    # VPP's worker threads are named vpp_wk_N; their CPU is the one they run on.
    pid = os.popen("pidof vpp").read().split()
    res = {}
    for task in glob.glob("/proc/%s/task/*" % pid[0]) if pid else []:
        if open(task + "/comm").read().strip().startswith("vpp_wk"):
            res[int(open(task + "/stat").read().rsplit(")", 1)[1].split()[36])] = task
    return res

def loc():
    for line in open("/proc/interrupts"):
        if line.strip().startswith("LOC:"):
            return [int(x) for x in line.split()[1:] if x.isdigit()]
    return []

def nvcsw(task):
    m = re.search(r"nonvoluntary_ctxt_switches:\s+(\d+)", open(task + "/status").read())
    return int(m.group(1)) if m else 0

def others(ws):
    # User threads that ran on a worker CPU (kernel per-CPU threads have no command line).
    seen = set()
    for task in glob.glob("/proc/[0-9]*/task/[0-9]*"):
        try:
            cpu = int(open(task + "/stat").read().rsplit(")", 1)[1].split()[36])
            comm = open(task + "/comm").read().strip()
            if cpu in ws and not comm.startswith("vpp_wk") and open(task.split("/task/")[0] + "/cmdline").read():
                seen.add("%s@%d" % (comm, cpu))
        except (OSError, IndexError, ValueError):
            pass
    return seen

isolated, nohz = cpus("/sys/devices/system/cpu/isolated"), cpus("/sys/devices/system/cpu/nohz_full")
ws = workers()
l0, c0 = loc(), {c: nvcsw(t) for c, t in ws.items()}
seen = set()
for _ in range(10):
    seen |= others(ws)
    time.sleep(1)
l1, c1 = loc(), {c: nvcsw(t) for c, t in ws.items()}
print("info isolated CPUs: %s; nohz_full: %s; VPP workers on CPUs %s" % (sorted(isolated) or "none", sorted(nohz) or "none", sorted(ws)))
if not ws:
    print("bad no VPP worker threads found")
elif not isolated:
    # The same numbers without isolation, as the baseline the isolation is measured against.
    for c in sorted(ws):
        ticks = (l1[c] - l0[c]) / 10.0 if c < len(l1) else -1
        print("info CPU %d (not isolated): timer interrupts %.0f/s, forced context switches %d in 10 s" % (c, ticks, c1[c] - c0[c]))
    print("info other threads on the worker CPUs: %s" % (", ".join(sorted(seen)) or "none"))
    print("skip worker CPUs not isolated (CPU_ISOLATION=off, before the reboot, or a 0.0.1 install)")
else:
    for c in sorted(ws):
        ticks = (l1[c] - l0[c]) / 10.0 if c < len(l1) else -1
        sw = c1[c] - c0[c]
        ok = c in isolated and sw <= 20 and ticks <= 50
        print("%s CPU %d: isolated %s, timer interrupts %.0f/s, forced context switches %d in 10 s" % ("ok" if ok else "bad", c, "yes" if c in isolated else "NO", ticks, sw))
    print(("bad" if seen else "ok") + " other threads on the worker CPUs: %s" % (", ".join(sorted(seen)) or "none"))
PY
)
while read -r verdict msg; do
  case "$verdict" in
  ok) ok "$msg" ;; bad) bad "$msg" ;; skip) echo "  SKIP $msg" ;; info) echo "  INFO $msg" ;;
  esac
done <<<"$iso"
[ -n "$iso" ] || bad "cannot measure the CPU isolation on the appliance"

[ $fail -eq 0 ] && { echo "SMOKE TEST PASSED"; exit 0; } || { echo "SMOKE TEST FAILED"; exit 1; }
