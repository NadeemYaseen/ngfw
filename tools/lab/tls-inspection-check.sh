#!/usr/bin/env bash
# DPI-10 lab check (ADR-0181): TLS inspection end to end on the lab appliance. Run on the lab host:
#   tools/lab/tls-inspection-check.sh [install.conf]
# Setup (this check only):
#   - the server VM gets 198.51.100.10/32 (an "Internet" address: gdpi steers only connections
#     that follow the default route) and serves HTTPS on it with a lab CA's certificates for
#     tls-test.lab and tls-bypass.lab; UDP 443 echo for the QUIC check;
#   - the client routes that address through the appliance (its default route is management);
#   - the appliance gets a default route via the server, and TLS inspection for the client's
#     network with tls-bypass.lab never decrypted and full URLs logged.
# Checks:
#   - gencore-tlsproxy runs as a dynamic user without capabilities;
#   - the server's lab CA is not trusted by the appliance: the client gets the block page, signed
#     by the inspection CA (the server is not reached with an unverified certificate);
#   - with the lab CA trusted by the appliance: the client, trusting only the inspection CA, gets
#     the page; the certificate it sees is issued by the inspection CA;
#   - tls-bypass.lab is passed through: the client sees the server's own certificate;
#   - QUIC (UDP 443) from the client is dropped, UDP to another port passes;
#   - GET /api/v1/analytics/web/inspected lists the full URL with status 200, and the bypass;
#   - with Suricata running, the decrypted copy reaches it (ADR-0182, see that section).
# TLS_PERF=1 then measures throughput (see the end of the script).
# Everything is restored at the end (not with TLS_CHECK_KEEP=1, to look around).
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
commit() {
  local r
  r=$(api PUT /api/v1/config/candidate "$1")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "candidate refused: $r" >&2; return 1; fi
  printf '{"message":"%s"}' "$2" >"$work/commit.json"
  r=$(api POST /api/v1/config/commit "$work/commit.json")
  if grep -qE '"error"|"status":[45][0-9][0-9]' <<<"$r"; then echo "commit refused: $r" >&2; return 1; fi
  sleep 8
}
SITE=198.51.100.10
LANNET=${IP_LAN_client%.*}.0/24

api GET /api/v1/config/running >"$work/running.json"
python3 -I - "$work/running.json" "$work/base.json" "$work/tls.json" "$IP_WAN_server" "$LANNET" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
json.dump(c, open(sys.argv[2], "w"))
routes = c["network"].setdefault("static_routes", [])
if not any(r.get("prefix") == "0.0.0.0/0" for r in routes):
    routes.append({"prefix": "0.0.0.0/0", "next_hop": sys.argv[4], "description": "tls-inspection-check"})
c.setdefault("security", {})["tls_inspection"] = {"enabled": True, "notice_accepted": True, "sources": [sys.argv[5]],
    "bypass_domains": ["tls-bypass.lab"], "log_urls": True}
json.dump(c, open(sys.argv[3], "w"))
EOF

cleanup() {
  if [ -n "${TLS_CHECK_KEEP:-}" ]; then echo "== TLS_CHECK_KEEP: the setup is left in place ($work)"; return; fi
  echo "== restoring"
  if commit "$work/base.json" "DPI-10 lab check: original configuration"; then echo "  original configuration committed"; else echo "  RESTORE FAILED: $work/base.json"; fi
  rsh appliance "sudo rm -f /usr/local/share/ca-certificates/gencore-lab-tls.crt && sudo update-ca-certificates >/dev/null 2>&1" || true
  if [ -n "${restore_rules:-}" ]; then
    rsh appliance "sudo cp -a /tmp/local.rules.tlscheck /var/lib/gencore/suricata/rules/local.rules && sudo rm -f /tmp/local.rules.tlscheck && sudo systemctl reload gencore-suricata" ||
      echo "  RESTORE FAILED: local.rules (copy in /tmp/local.rules.tlscheck on the appliance)"
  fi
  rsh client "rm -f /tmp/two.py" || true
  rsh client "sudo ip route del $SITE/32 2>/dev/null; sudo ip route del 198.51.100.11/32 2>/dev/null; rm -f /tmp/tlsload" || true
  # [t]: the pattern must not match this command's own shell, or pkill ends it here.
  rsh server "sudo pkill -f '[t]ls-lab-serve.py'; sudo pkill -x tlsload; sudo ip addr del $SITE/32 dev lo 2>/dev/null
    sudo ip addr del 198.51.100.11/32 dev lo 2>/dev/null; rm -rf /tmp/tlslab" || true
  rm -rf "$work"
}
trap cleanup EXIT

echo "== server: lab CA, certificates and HTTPS on $SITE"
rsh server "sudo ip addr add $SITE/32 dev lo 2>/dev/null; mkdir -p /tmp/tlslab && cd /tmp/tlslab &&
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=Gencore lab TLS CA' \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -keyout ca.key -out ca.pem 2>/dev/null &&
  for n in tls-test.lab tls-bypass.lab; do
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=\$n -keyout \$n.key -out \$n.csr 2>/dev/null &&
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' \$n >\$n.ext &&
    openssl x509 -req -in \$n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile \$n.ext -out \$n.pem 2>/dev/null || exit 1
  done" || { bad "server setup"; exit 1; }
cat >"$work/tls-lab-serve.py" <<'EOF'
# HTTPS on 443 (certificate by SNI), UDP echo on 443 and 4433: the DPI-10 lab check's server.
import http.server, socket, ssl, sys, threading
site, d = sys.argv[1], "/tmp/tlslab"
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"tls-inspection-ok " + self.path.encode() + b"\n"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ctxs = {}
for n in ("tls-test.lab", "tls-bypass.lab"):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(f"{d}/{n}.pem", f"{d}/{n}.key"); ctxs[n] = c
main = ctxs["tls-test.lab"]
main.sni_callback = lambda s, name, _c: setattr(s, "context", ctxs.get(name, main))
srv = http.server.ThreadingHTTPServer((site, 443), H)
srv.socket = main.wrap_socket(srv.socket, server_side=True)
def echo(port):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((site, port))
    while True:
        b, a = u.recvfrom(2048); u.sendto(b, a)
for p in (443, 4433):
    threading.Thread(target=echo, args=(p,), daemon=True).start()
srv.serve_forever()
EOF
rcp server "$work/tls-lab-serve.py" /tmp/tlslab/tls-lab-serve.py || { bad "copy server"; exit 1; }
rsh server "sudo sh -c 'nohup python3 -I /tmp/tlslab/tls-lab-serve.py $SITE >/tmp/tlslab/serve.log 2>&1 &'"
rsh server "cat /tmp/tlslab/ca.pem" >"$work/labca.pem"

echo "== appliance: default route via the server and TLS inspection for $LANNET"
commit "$work/tls.json" "DPI-10 lab check: TLS inspection" || exit 1
active=""
for _ in $(seq 1 30); do
  if [ "$(rsh appliance "systemctl is-active gencore-tlsproxy")" = active ]; then active=1; break; fi
  sleep 2
done
if [ -n "$active" ]; then ok "gencore-tlsproxy is running"; else bad "gencore-tlsproxy is not running: $(rsh appliance "sudo journalctl -u gencore-tlsproxy -n 5 --no-pager")"; fi
pid=$(rsh appliance "systemctl show -p MainPID --value gencore-tlsproxy")
caps=$(rsh appliance "grep -E '^(Uid|CapEff)' /proc/$pid/status 2>/dev/null | tr -s '\t ' ' '")
if grep -q "CapEff: 0000000000000000" <<<"$caps" && ! grep -qE "Uid: 0 " <<<"$caps"; then ok "the proxy runs unprivileged ($(tr '\n' ' ' <<<"$caps"))"; else bad "the proxy's privileges: $caps"; fi

api GET /api/v1/security/tls-inspection/ca >"$work/ca.json"
python3 -I -c 'import json,sys; open(sys.argv[2],"w").write(json.load(open(sys.argv[1]))["pem"])' "$work/ca.json" "$work/insp.pem" || { bad "no inspection CA"; exit 1; }
# The client's default route is its management link: the site goes through the appliance.
rsh client "sudo ip route replace $SITE/32 via $IP_LAN_appliance" || bad "client route"
rcp client "$work/insp.pem" /tmp/insp.pem
rcp client "$work/labca.pem" /tmp/labca.pem
curl_site() { rsh client "curl -s -m 10 --cacert /tmp/$1 --resolve $2:443:$SITE -w ' http=%{http_code}' https://$2$3"; }

echo "== the server's CA is not trusted by the appliance: block page"
r=$(curl_site insp.pem tls-test.lab /inspected?q=1)
if grep -q "This site is blocked" <<<"$r" && grep -q "http=403" <<<"$r"; then ok "unverified server refused with the block page"; else bad "unverified server: $r"; fi

echo "== the lab CA trusted by the appliance"
rcp appliance "$work/labca.pem" /tmp/gencore-lab-tls.crt
rsh appliance "sudo install -m 0644 /tmp/gencore-lab-tls.crt /usr/local/share/ca-certificates/gencore-lab-tls.crt && sudo update-ca-certificates >/dev/null 2>&1 && sudo systemctl restart gencore-tlsproxy" || bad "trust the lab CA"
sleep 3
r=$(curl_site insp.pem tls-test.lab "/inspected?q=1")
if grep -q "tls-inspection-ok /inspected?q=1" <<<"$r" && grep -q "http=200" <<<"$r"; then ok "decrypted: the page arrives, the client trusting only the inspection CA"; else bad "decrypted request: $r"; fi
issuer=$(rsh client "echo | openssl s_client -connect $SITE:443 -servername tls-test.lab 2>/dev/null | openssl x509 -noout -issuer")
if grep -q "TLS inspection CA" <<<"$issuer"; then ok "the client sees the inspection CA's certificate ($issuer)"; else bad "issuer seen by the client: $issuer"; fi
r=$(curl_site labca.pem tls-bypass.lab /bypassed)
if grep -q "tls-inspection-ok /bypassed" <<<"$r"; then ok "tls-bypass.lab passed through with the server's own certificate"; else bad "bypass: $r"; fi

echo "== QUIC"
q443=$(rsh client "python3 -I -c 'import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b\"q\",(sys.argv[1],int(sys.argv[2]))); print(s.recvfrom(64)[0])' $SITE 443 2>&1 | tail -1")
q4433=$(rsh client "python3 -I -c 'import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b\"q\",(sys.argv[1],int(sys.argv[2]))); print(s.recvfrom(64)[0])' $SITE 4433 2>&1 | tail -1")
if grep -q timed <<<"$q443" && grep -q "b'q'" <<<"$q4433"; then ok "UDP 443 dropped, UDP 4433 passes"; else bad "QUIC: 443 '$q443', 4433 '$q4433'"; fi

echo "== the log"
seen=""
for _ in $(seq 1 20); do
  api GET "/api/v1/analytics/web/inspected?window=1h&q=tls-" >"$work/log.json"
  if python3 -I -c '
import json,sys
r=json.load(open(sys.argv[1])).get("recent") or []
req=[x for x in r if x.get("url")=="https://tls-test.lab/inspected?q=1" and x.get("status")==200]
byp=[x for x in r if x.get("sni")=="tls-bypass.lab" and x.get("action")=="bypass"]
blk=[x for x in r if x.get("sni")=="tls-test.lab" and x.get("action")=="block"]
sys.exit(0 if req and byp and blk else 1)' "$work/log.json"; then seen=1; break; fi
  sleep 5
done
if [ -n "$seen" ]; then ok "the log has the request's full URL, the bypass and the refusal"; else bad "log: $(head -c 600 "$work/log.json")"; fi

# ADR-0182: the decrypted copy reaches Suricata. Two lab rules in local.rules (restored at the
# end): an alert on a decrypted URL, which must reach the analytics with the real server port,
# and a drop, which must end the real connection (alert-driven blocking, gdpi): a second request
# on the same client connection then gets no answer, while one after the alert-only match does.
if [ "$(rsh appliance "systemctl is-active gencore-suricata")" = active ]; then
  echo "== the IDS/IPS sees the decrypted traffic"
  if rsh appliance "sudo grep -q '\"ids_copy\"' /etc/gencore/tlsproxy/tlsproxy.json && sudo grep -q 'interface: gc-tlscopy' /etc/gencore/suricata/suricata.yaml && sudo ip -n dataplane link show gc-tlscopy >/dev/null"; then
    ok "the copy is configured: proxy, Suricata's capture and gc-tlscopy"
  else
    bad "copy not configured: $(rsh appliance "sudo grep -o '\"ids_[a-z]*\": *[^,]*' /etc/gencore/tlsproxy/tlsproxy.json; sudo grep 'interface:' /etc/gencore/suricata/suricata.yaml; sudo ip -n dataplane -br link show gc-tlscopy" 2>&1 | tr '\n' ' ')"
  fi
  lr=/var/lib/gencore/suricata/rules/local.rules
  restore_rules=1
  started_ms=$(($(date +%s) * 1000))
  # Only a reload message after this line counts (an earlier run's restore left one).
  logn=$(rsh appliance "sudo wc -l < /var/log/gencore-suricata/suricata.log")
  rsh appliance "sudo cp -a $lr /tmp/local.rules.tlscheck && printf '%s\n' \
    'alert http any any -> any any (msg:\"gencore lab decrypted copy alert\"; flow:to_server,established; http.uri; content:\"/gencore-ids-copy-alert\"; sid:9018291; rev:1;)' \
    'drop http any any -> any any (msg:\"gencore lab decrypted copy drop\"; flow:to_server,established; http.uri; content:\"/gencore-ids-copy-drop\"; sid:9018292; rev:1;)' \
    | sudo tee -a $lr >/dev/null && sudo systemctl reload gencore-suricata" || bad "add the lab rules"
  # A reload of the full ruleset takes a while; Suricata logs when it is done.
  reloaded=""
  for _ in $(seq 1 90); do
    if rsh appliance "sudo tail -n +$((logn + 1)) /var/log/gencore-suricata/suricata.log | grep -q 'rule reload complete'"; then reloaded=1; break; fi
    sleep 2
  done
  [ -n "$reloaded" ] || bad "Suricata did not report the rule reload"
  cat >"$work/two.py" <<'EOF'
# Two requests on one TLS connection, the second after a pause: "second: <status line>" or
# "second: none (<error>)".
import socket, ssl, sys, time
site, ca, first, second = sys.argv[1:5]
ctx = ssl.create_default_context(cafile=ca)
s = ctx.wrap_socket(socket.create_connection((site, 443), timeout=8), server_hostname="tls-test.lab")
def get(path):
    s.sendall(("GET %s HTTP/1.1\r\nHost: tls-test.lab\r\n\r\n" % path).encode())
    b = s.recv(4096)
    if not b:
        raise EOFError("closed")
    return b.split(b"\r\n")[0].decode()
print("first:", get(first))
time.sleep(10)
try:
    print("second:", get(second))
except Exception as e:
    print("second: none (%s)" % type(e).__name__)
EOF
  rcp client "$work/two.py" /tmp/two.py
  r=$(rsh client "python3 -I /tmp/two.py $SITE /tmp/insp.pem /gencore-ids-copy-alert?x=1 /after-the-alert")
  if grep -q "first: HTTP/1.1 200" <<<"$r" && grep -q "second: HTTP/1.1 200" <<<"$r"; then ok "an alert-only match leaves the connection working ($(tr '\n' ' ' <<<"$r"))"
  else bad "alert-only connection: $r"; fi
  r=$(rsh client "python3 -I /tmp/two.py $SITE /tmp/insp.pem /gencore-ids-copy-drop /after-the-drop")
  if grep -q "first: HTTP/1.1 200" <<<"$r" && grep -q "second: none" <<<"$r"; then ok "a drop rule on the decrypted copy ended the real connection ($(tr '\n' ' ' <<<"$r"))"
  else bad "drop on the copy: $r; $(rsh appliance "sudo journalctl -u gencore-agent --since -2min --no-pager | grep -i 'blocked by alert' | tail -2")"; fi
  seen=""
  for _ in $(seq 1 20); do
    api GET "/api/v1/analytics/alerts?window=1h&q=gencore%20lab%20decrypted" >"$work/alerts.json"
    if python3 -I -c '
import json,sys
a=json.load(open(sys.argv[1])).get("alerts") or []
want={9018291, 9018292}
got={x.get("sid") for x in a if x.get("dst_port")==443 and x.get("action")=="allowed" and x.get("ts",0)>=int(sys.argv[2])}
sys.exit(0 if want <= got else 1)' "$work/alerts.json" "$started_ms"; then seen=1; break; fi
    sleep 5
  done
  if [ -n "$seen" ]; then ok "both alerts are in the analytics, server port 443, action allowed"; else bad "alerts: $(head -c 700 "$work/alerts.json")"; fi
fi

[ "$fail" = 0 ] && echo "TLS INSPECTION CHECK PASSED" || echo "TLS INSPECTION CHECK FAILED"

# TLS_PERF=1: throughput (ADR-0181 follow-up), with tools/lab/tlsload against a second address
# (PERF_SITE): bulk (4 connections, 64 MiB responses) and handshakes (16 workers, a new
# connection per 1 KiB request), each decrypted, bypassed (spliced by the proxy) and with
# inspection off (VPP only); the proxy's CPU during the decrypted runs. Lab VM figures, not
# hardware ones.
if [ -n "${TLS_PERF:-}" ] && [ "$fail" = 0 ]; then
  PERF_SITE=198.51.100.11
  PERF_SECS=${TLS_PERF_SECS:-20}
  echo "== throughput: $PERF_SITE, ${PERF_SECS}s per run"
  # A static build (CGO_ENABLED=0 go build -o tools/lab/tlsload/tlsload ./tools/lab/tlsload), or
  # built here when Go is installed.
  bin=${TLS_LOAD_BIN:-$here/tlsload/tlsload}
  if [ ! -x "$bin" ]; then
    (cd "$here/../.." && CGO_ENABLED=0 go build -o "$work/tlsload" ./tools/lab/tlsload) || { bad "build tlsload (set TLS_LOAD_BIN)"; exit 1; }
    bin=$work/tlsload
  fi
  rsh server "sudo pkill -x tlsload; rm -f /tmp/tlslab/tlsload"; rsh client "rm -f /tmp/tlsload"
  { rcp server "$bin" /tmp/tlslab/tlsload && rcp client "$bin" /tmp/tlsload; } || { bad "copy tlsload"; exit 1; }
  rsh server "sudo ip addr add $PERF_SITE/32 dev lo 2>/dev/null; cd /tmp/tlslab && sudo sh -c 'nohup ./tlsload serve -addr $PERF_SITE:443 \
    -cert tls-test.lab.pem,tls-bypass.lab.pem -key tls-test.lab.key,tls-bypass.lab.key >/tmp/tlslab/load.log 2>&1 &'"
  rsh client "sudo ip route replace $PERF_SITE/32 via $IP_LAN_appliance" || bad "client route to $PERF_SITE"
  sleep 1
  rsh appliance "nproc; grep -m1 'model name' /proc/cpuinfo" | tr '\n' ' ' | sed 's/^/  appliance CPUs: /'; echo
  proxy_cpu() { rsh appliance "pid=\$(systemctl show -p MainPID --value gencore-tlsproxy); awk '{print \$14+\$15}' /proc/\$pid/stat"; }
  load() { # name sni ca args...
    local name=$1 sni=$2 ca=$3; shift 3
    local r
    r=$(rsh client "/tmp/tlsload run -addr $PERF_SITE:443 -sni $sni -ca /tmp/$ca -d ${PERF_SECS}s $*")
    printf '  %-28s %s\n' "$name" "$r"
    echo "$name $r" >>"$work/perf.txt"
  }
  t0=$(proxy_cpu)
  load "decrypted bulk" tls-test.lab insp.pem -c 4 -size 67108864
  t1=$(proxy_cpu)
  load "decrypted handshakes" tls-test.lab insp.pem -c 16 -size 1024 -new
  t2=$(proxy_cpu)
  awk -v a="$t0" -v b="$t1" -v c="$t2" -v s="$PERF_SECS" 'BEGIN { printf "  proxy CPU: bulk %.2f cores, handshakes %.2f cores\n", (b-a)/100/s, (c-b)/100/s }'
  load "bypassed bulk" tls-bypass.lab labca.pem -c 4 -size 67108864
  load "bypassed handshakes" tls-bypass.lab labca.pem -c 16 -size 1024 -new
  python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); c["security"]["tls_inspection"]["enabled"]=False; json.dump(c,open(sys.argv[2],"w"))' \
    "$work/tls.json" "$work/off.json"
  if commit "$work/off.json" "DPI-10 lab check: inspection off for the baseline"; then
    load "off bulk" tls-test.lab labca.pem -c 4 -size 67108864
    load "off handshakes" tls-test.lab labca.pem -c 16 -size 1024 -new
  else
    bad "inspection off for the baseline"
  fi
  rsh server "sudo pkill -x tlsload; sudo ip addr del $PERF_SITE/32 dev lo 2>/dev/null"
  rsh client "sudo ip route del $PERF_SITE/32 2>/dev/null; rm -f /tmp/tlsload"
  if grep -q '"errors":[1-9]' "$work/perf.txt"; then bad "errors during the throughput runs"; fi
fi
exit "$fail"
