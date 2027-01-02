#!/usr/bin/env bash
# IPDR lab check (ADR-0183, guide 9.6) on the lab appliance. Run on the lab host:
#   tools/lab/ipdr-check.sh [install.conf]
# Setup (this check only): a user "labofficer" with the role ipdr, a user "labauditor" with the
# role auditor, and RADIUS accounting from the client VM.
# Checks, with real traffic through the data plane:
#   - the client logs in by RADIUS accounting and connects to the server; the server notes the
#     public address, port and time it saw, as an outside complainant would;
#   - the officer signs in, opens a case and asks who had that address and port at that time: the
#     answer names the user, the client's address and the inside port, and is certain;
#   - another port, never used, gives no subscriber;
#   - a search without a case or reason is refused;
#   - the officer reaches nothing but IPDR; the auditor does not reach IPDR or the NAT log;
#   - the signed evidence is genuine, a changed copy is not; the PDF report is made;
#   - the case is still there after the agent restarted; the archive holds it;
#   - the portal's sign-in page is served.
# The original configuration is committed again at the end. The case and its search stay:
# nothing of a case can be deleted.
# shellcheck disable=SC2029,SC2154 # commands for the VMs are built here; lab.env and api.sh set the variables
set -uo pipefail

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
# shellcheck disable=SC2086
rcp() { local vm=$1 src=$2 dst=$3; local ipvar="IP_MGMT_$vm"; scp -q $SSH_OPTS "$src" "gencore@${!ipvar}:$dst"; }
work=$(mktemp -d)
# shellcheck disable=SC1091
source "$here/api.sh"
api_login "${1:-}" || exit 1
admin=$api_token
as() { api_token=$1; shift; api "$@"; }
# code TOKEN METHOD PATH: the status of a request
code() { rsh appliance "curl -sk -o /dev/null -w '%{http_code}' -X $2 -H 'Authorization: Bearer $1' $api_base$3"; }
# field FILE EXPRESSION: a value of a JSON file (d)
field() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2" 2>/dev/null; }
commit() {
  local r
  r=$(as "$admin" PUT /api/v1/config/candidate "$1")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "candidate refused: $r" >&2; return 1; fi
  printf '{"message":"%s"}' "$2" >"$work/commit.json"
  r=$(as "$admin" POST /api/v1/config/commit "$work/commit.json")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "commit refused: $r" >&2; return 1; fi
  sleep 8
}
cleanup() {
  echo "== restoring"
  if commit "$work/base.json" "IPDR lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED"; fi
  rsh client "rm -f /tmp/ipdr-client.py" || true
  rsh server "rm -f /tmp/ipdr-server.py /tmp/ipdr-seen" || true
  rm -rf "$work"
}

echo "== appliance: users and RADIUS accounting"
pw="lab-$(head -c 12 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9')-Password-1"
secret=$(head -c 18 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9')
as "$admin" GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work" "$IP_LAN_client" <<'EOF' || exit 1
import json, sys
w, client = sys.argv[1:]
c = json.load(open(w + "/running.json"))["config"]
json.dump(c, open(w + "/base.json", "w"))
users = c["system"].setdefault("admin_users", [])
for n, r in (("labofficer", "ipdr"), ("labauditor", "auditor")):
    users.append({"name": n, "role": r, "password_hash": "secret://user-%s-password" % n})
c.setdefault("identity", {})["radius_accounting"] = {"clients": [{"address": client, "secret": "secret://lab-ipdr-radius"}]}
json.dump(c, open(w + "/ipdr.json", "w"))
EOF
trap cleanup EXIT
printf '{"value":"%s"}' "$secret" >"$work/secret.json"
as "$admin" PUT /api/v1/secrets/lab-ipdr-radius "$work/secret.json" >/dev/null
commit "$work/ipdr.json" "IPDR lab check" || { bad "configuration"; exit 1; }
login() { # login NAME: sets its password and prints a session token
  printf '{"new_password":"%s"}' "$pw" >"$work/pw.json"
  as "$admin" PUT "/api/v1/auth/users/$1/password" "$work/pw.json" >/dev/null
  printf '{"username":"%s","password":"%s"}' "$1" "$pw" | rsh appliance "curl -sk -H 'Content-Type: application/json' --data-binary @- $api_base/api/v1/auth/login" |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin)["token"])' 2>/dev/null
}
officer=$(login labofficer)
auditor=$(login labauditor)
if [ -n "$officer" ] && [ -n "$auditor" ]; then ok "both users sign in"; else bad "the users cannot sign in"; exit 1; fi

echo "== who may see what"
r=""
for p in config/running analytics/clients analytics/sessions auth/users audit; do r="$r $(code "$officer" GET "/api/v1/$p")"; done
if [ "$r" = " 403 403 403 403 403" ]; then ok "the officer reaches nothing but IPDR"; else bad "the officer's requests elsewhere:$r"; fi
r="$(code "$officer" GET /api/v1/ipdr/overview) $(code "$auditor" GET /api/v1/ipdr/overview) $(code "$auditor" GET /api/v1/analytics/nat-log) $(code "$auditor" GET /api/v1/config/running)"
if [ "$r" = "200 403 403 200" ]; then ok "the officer reaches IPDR; the auditor neither IPDR nor the NAT log"; else bad "IPDR by role: $r"; fi
r=$(rsh appliance "curl -sk -w ' %{http_code}' $api_base/ipdr/login" | tail -c 400)
if grep -q '200$' <<<"$r" && grep -qi '</html>' <<<"$r"; then ok "the portal's sign-in page is served"; else bad "/ipdr/login: $r"; fi

echo "== a subscriber logs in and connects"
cat >"$work/ipdr-client.py" <<'EOF'
# Accounting-Start for lab-subscriber at this address, then one TCP connection: prints its port.
import hashlib, socket, struct, sys, time
appliance, server, me, secret, kind = sys.argv[1:6]
def attr(t, v): return bytes([t, len(v) + 2]) + v
ip = lambda s: socket.inet_aton(s)
a = attr(40, struct.pack(">I", 1 if kind == "start" else 2)) + attr(1, b"lab-subscriber") + attr(44, b"lab-ipdr-1") + attr(8, ip(me)) + attr(4, ip(me)) + attr(31, b"02-00-5E-00-00-42")
h = struct.pack(">BBH", 4, 1, 20 + len(a))
p = h + hashlib.md5(h + bytes(16) + a + secret.encode()).digest() + a
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((me, 0)); s.settimeout(3)
for _ in range(3):
    s.sendto(p, (appliance, 1813))
    try:
        if s.recv(4096)[0] == 5: break
    except TimeoutError: pass
else:
    sys.exit("no Accounting-Response")
if kind == "start":
    time.sleep(3)
    c = socket.create_connection((server, 8099), timeout=8, source_address=(me, 0))
    c.sendall(b"hello"); c.recv(16); print(c.getsockname()[1]); time.sleep(1); c.close()
EOF
cat >"$work/ipdr-server.py" <<'EOF'
# Takes one connection and notes who it came from, and a moment half a second into it: the clocks
# of this machine and the appliance differ by some milliseconds.
import socket, sys, time
l = socket.create_server((sys.argv[1], 8099)); l.settimeout(60)
c, a = l.accept(); c.recv(16); c.sendall(b"ok")
open("/tmp/ipdr-seen", "w").write("%s %d %d" % (a[0], a[1], time.time() * 1000 + 500))
time.sleep(3)
EOF
rcp client "$work/ipdr-client.py" /tmp/ipdr-client.py
rcp server "$work/ipdr-server.py" /tmp/ipdr-server.py
rsh server "rm -f /tmp/ipdr-seen; nohup python3 -I /tmp/ipdr-server.py $IP_WAN_server >/dev/null 2>&1 &"
sleep 1
inport=$(rsh client "python3 -I /tmp/ipdr-client.py $IP_LAN_appliance $IP_WAN_server $IP_LAN_client $secret start" 2>&1 | tail -1)
read -r pub pport at <<<"$(rsh server "cat /tmp/ipdr-seen" 2>/dev/null)"
if [ -n "${at:-}" ] && [[ "$inport" =~ ^[0-9]+$ ]]; then ok "the server saw $pub port $pport; the client used port $inport"; else bad "connection: client '$inport', server '${pub:-}'"; exit 1; fi
if [ "$pub" != "$IP_LAN_client" ]; then ok "the address was translated"; else bad "the client's address was not translated"; fi

echo "== the request is answered"
echo '{"title":"Lab request","agency":"Lab police","reference":"LAB-1","legal_basis":"lab"}' >"$work/case.json"
as "$officer" POST /api/v1/ipdr/cases "$work/case.json" >"$work/c.json"
case_id=$(field "$work/c.json" 'd["case"]["id"]')
if [ -n "$case_id" ]; then ok "case $(field "$work/c.json" 'd["case"]["number"]') opened"; else bad "case: $(head -c 300 "$work/c.json")"; exit 1; fi
ask() { # ask PORT [case] [time]: a search into r.json
  python3 -I -c 'import json,sys
b={"requests":[{"kind":"public","address":sys.argv[1],"port":int(sys.argv[2]),"at":int(sys.argv[3]),"proto":"tcp"}]}
if sys.argv[4]: b["case_id"]=sys.argv[4]
print(json.dumps(b))' "$pub" "$1" "${3:-$at}" "${2:-}" >"$work/q.json"
  as "$officer" POST /api/v1/ipdr/searches "$work/q.json" >"$work/r.json"
}
ask "$pport"
if [ -z "$(field "$work/r.json" 'd["search"]["id"]')" ]; then ok "a search without a case or reason is refused"; else bad "a search without a reason was done"; fi
want="match 1 lab-subscriber $IP_LAN_client $inport exact"
got=""
for _ in $(seq 1 24); do
  ask "$pport" "$case_id"
  got=$(field "$work/r.json" '"%s %d %s %s %s %s" % (lambda a: (a["status"], len(a["candidates"]), *[a["candidates"][0][k] for k in ("user","inside","inside_port","certainty")]))(d["answers"][0])')
  [ "$got" = "$want" ] && break
  sleep 5
done
if [ "$got" = "$want" ]; then ok "the answer: $got"; else bad "the answer is '$got', want '$want': $(head -c 900 "$work/r.json")"; fi
cp "$work/r.json" "$work/answer.json"
other=$((pport > 30000 ? pport - 7 : pport + 7))
ask "$other" "$case_id"
if [ "$(field "$work/r.json" '[c["user"] for c in d["answers"][0]["candidates"]]')" = "[]" ]; then ok "port $other, never used, names nobody"; else bad "port $other: $(head -c 500 "$work/r.json")"; fi

echo "== evidence"
sid=$(field "$work/answer.json" 'd["search"]["id"]')
as "$officer" GET "/api/v1/ipdr/searches/$sid/files/json" >"$work/evidence.json"
as "$officer" POST /api/v1/ipdr/verify "$work/evidence.json" >"$work/v1.json"
sed 's/lab-subscriber/lab-somebody-e/g' "$work/evidence.json" >"$work/forged.json"
as "$officer" POST /api/v1/ipdr/verify "$work/forged.json" >"$work/v2.json"
r="$(field "$work/v1.json" 'd["valid"]') $(field "$work/v2.json" 'd["valid"]')"
if [ "$r" = "True False" ]; then ok "the signed evidence is genuine, a changed copy is not"; else bad "verification: $r ($(head -c 300 "$work/v1.json"))"; fi
as "$officer" GET "/api/v1/ipdr/searches/$sid/files/pdf" >"$work/s.pdf"
as "$officer" GET "/api/v1/ipdr/cases/$case_id/report" >"$work/c.pdf"
if [ "$(head -c 5 "$work/s.pdf")$(head -c 5 "$work/c.pdf")" = "%PDF-%PDF-" ]; then ok "the PDF reports are made ($(stat -c %s "$work/s.pdf") and $(stat -c %s "$work/c.pdf") bytes)"; else bad "PDF reports"; fi

echo "== a restart of the data plane ends its translations"
# Nothing logs their end, so a later question must not name the subscriber of before.
rsh appliance "sudo systemctl restart vpp"
restarted=$(date +%s)
got=""
for _ in $(seq 1 36); do
  sleep 5
  ask "$pport" "$case_id" $(((restarted + 180) * 1000)) # records up to 2 minutes away are shown as near ones
  got=$(field "$work/r.json" '"%s %d" % (d["answers"][0]["status"], len(d["answers"][0]["candidates"]))')
  [ "$got" = "none 0" ] && break
done
if [ "$got" = "none 0" ]; then ok "after the restart the port names nobody"; else bad "after a restart of the data plane the answer is '$got': $(head -c 900 "$work/r.json")"; fi
ask "$pport" "$case_id" $(((restarted + 10) * 1000))
got=$(field "$work/r.json" '" ".join(c["certainty"] for c in d["answers"][0]["candidates"])')
if [ "$got" = near ]; then ok "seconds after it, the subscriber of before is only the nearest record"; else bad "seconds after the restart the certainty is '$got', want near"; fi
ask "$pport" "$case_id"
got=$(field "$work/r.json" '"%s %s" % (d["answers"][0]["status"], d["answers"][0]["candidates"][0]["user"])')
if [ "$got" = "match lab-subscriber" ]; then ok "the time before it still has its answer"; else bad "the earlier time's answer is '$got'"; fi

echo "== the records last"
for _ in $(seq 1 30); do rsh appliance "curl -s http://127.0.0.1:9090/readyz | grep -q '\"status\":\"ready\"'" && break; sleep 3; done
rsh client "python3 -I /tmp/ipdr-client.py $IP_LAN_appliance $IP_WAN_server $IP_LAN_client $secret stop" || bad "Accounting-Stop"
rsh appliance "sudo systemctl restart gencore-agent"
for _ in $(seq 1 30); do rsh appliance "curl -s http://127.0.0.1:9090/readyz | grep -q '\"status\":\"ready\"'" && break; sleep 3; done
api_login "${1:-}" && admin=$api_token
officer=$(login labofficer)
as "$officer" GET "/api/v1/ipdr/cases/$case_id" >"$work/c2.json"
n=$(field "$work/c2.json" 'len(d["searches"])')
if [ "${n:-0}" -ge 2 ]; then ok "after a restart the case has its $n searches"; else bad "case after a restart: $(head -c 300 "$work/c2.json")"; fi
as "$admin" GET /api/v1/ipdr/archive >"$work/a.zip"
if python3 -I -c 'import sys,zipfile; sys.exit(0 if "cases/%s.json" % sys.argv[2] in zipfile.ZipFile(sys.argv[1]).namelist() else 1)' "$work/a.zip" "$case_id" 2>/dev/null; then ok "the archive holds the case"; else bad "archive"; fi
# The stored login has ended, and the earlier time still has its answer.
got2=""
for _ in $(seq 1 12); do
  ask "$pport" "$case_id"
  got2=$(field "$work/r.json" '"%s %s" % (d["answers"][0]["candidates"][0]["user"], d["answers"][0]["candidates"][0]["login"]["stop"] > 0)')
  [ "$got2" = "lab-subscriber True" ] && break
  sleep 5
done
if [ "$got2" = "lab-subscriber True" ]; then ok "the same answer after the subscriber logged out"; else bad "answer after the logout: '$got2'"; fi

if [ "$fail" = 0 ]; then echo "IPDR CHECK PASSED"; else echo "IPDR CHECK FAILED"; fi
exit "$fail"
