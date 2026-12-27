#!/usr/bin/env bash
# Privilege separation on the lab appliance (OS-06 step B, ADR-0158, ADR-0165): every engine
# file, unit action, namespace socket, route, tunnel, command and control socket goes through
# gencore-privd, and the appliance still does its job. Run from the host:
#   tools/lab/privsep-check.sh --installed [install.conf]
#      the installed release as it runs (AGENT_PRIVSEP=on, B4): the agent and capd run as
#      gencore-agent, the agent with no capability but CAP_NET_BIND_SERVICE; then 2 to 4
#   tools/lab/privsep-check.sh <gencore-agent binary> [install.conf]
#   1. installs the binary and gencore-privd's unit, turns privsep on with the agent as root
#      (privd_user root), starts privd and restarts the agent
#   2. the smoke test and the feature checks, unchanged
#   3. the B2/B3 paths directly: a ping and a traceroute from the data plane, the routing
#      state, the boot security and OS status, the VPN status
#   4. privd refused nothing and the agent logged no privd error meanwhile
#   5. puts the original binary and configuration back (KEEP=1 leaves privsep on)
# Exit non-zero on any failure.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/lab.env"
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"

bin=${1:?usage: privsep-check.sh --installed|<gencore-agent binary> [install.conf]}
conf=${2:-}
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

since=$(rsh appliance "date '+%Y-%m-%d %H:%M:%S'")
if [ "$bin" = --installed ]; then
  echo "== the installed release (B4)"
  [ "$(rsh appliance "systemctl show -p User --value gencore-agent")" = gencore-agent ] &&
    ok "gencore-agent's unit runs it as gencore-agent" || bad "gencore-agent's unit does not set User=gencore-agent (AGENT_PRIVSEP=on?)"
  pid=$(rsh appliance "systemctl show -p MainPID --value gencore-agent")
  st=$(rsh appliance "cat /proc/$pid/status")
  uid=$(awk '/^Uid:/ {print $2}' <<<"$st"); want=$(rsh appliance "id -u gencore-agent")
  [ -n "$uid" ] && [ "$uid" = "$want" ] && ok "the agent runs as uid $uid" || bad "the agent runs as uid ${uid:-?}, not gencore-agent ($want)"
  # CAP_NET_BIND_SERVICE is bit 10: 0x400.
  for c in CapEff CapPrm CapBnd; do
    v=$(awk -v k="$c:" '$1 == k {print $2}' <<<"$st")
    [ "$((16#${v:-ffff}))" = 1024 ] && ok "$c only CAP_NET_BIND_SERVICE" || bad "$c=$v, want 0000000000000400"
  done
  cpid=$(rsh appliance "systemctl show -p MainPID --value gencore-capd")
  cuid=$(rsh appliance "awk '/^Uid:/ {print \$2}' /proc/$cpid/status")
  [ "$cuid" = "$want" ] && ok "capd runs as gencore-agent" || bad "capd runs as uid ${cuid:-?}"
  restore() { rm -rf "$work"; }
  trap restore EXIT
else
agent_bin=$(rsh appliance "systemctl show -p ExecStart --value gencore-agent | sed -n 's/.*path=\([^ ;]*\).*/\1/p'")
agent_bin=${agent_bin:-/usr/local/bin/gencore-agent}
echo "== installing $bin as $agent_bin with renderers.privsep on"
rcp appliance "$bin" /tmp/gencore-agent.privsep
rcp appliance "$here/../install/units/gencore-privd.service" /tmp/gencore-privd.service
rsh appliance "set -e
  sudo cp -a $agent_bin $agent_bin.pre-privsep
  sudo cp -a /etc/gencore/agent.json /etc/gencore/agent.json.pre-privsep
  sudo install -m 0755 /tmp/gencore-agent.privsep $agent_bin
  sed 's|^ExecStart=.*|ExecStart=$agent_bin privd -config /etc/gencore/agent.json|' /tmp/gencore-privd.service |
    sudo tee /etc/systemd/system/gencore-privd.service >/dev/null
  sudo jq '.renderers.privsep = true | .renderers.privd_user = \"root\"' /etc/gencore/agent.json.pre-privsep |
    sudo tee /etc/gencore/agent.json >/dev/null
  sudo systemctl daemon-reload
  sudo systemctl restart gencore-privd
  sudo systemctl restart gencore-agent"

restore() {
  [ "${KEEP:-0}" = 1 ] && { echo "== KEEP=1: privsep left on"; return; }
  echo "== restoring the original agent and configuration"
  rsh appliance "sudo install -m 0755 $agent_bin.pre-privsep $agent_bin && sudo mv /etc/gencore/agent.json.pre-privsep /etc/gencore/agent.json &&
    sudo rm -f $agent_bin.pre-privsep && sudo systemctl restart gencore-agent && sudo systemctl stop gencore-privd &&
    sudo rm -f /etc/systemd/system/gencore-privd.service && sudo systemctl daemon-reload"
  rm -rf "$work"
}
trap restore EXIT

fi

# Ready five checks in a row, 2 s apart (as the boot gate, ADR-0052): the health server answers
# before the first reconcile, which can still fail.
streak=0
for _ in $(seq 90); do
  if rsh appliance "curl -sf -o /dev/null http://127.0.0.1:9090/readyz"; then streak=$((streak + 1)); else streak=0; fi
  [ "$streak" -ge 5 ] && break
  sleep 2
done
if [ "$streak" -ge 5 ]; then ok "agent ready with privsep"; else
  bad "agent not ready with privsep"
  rsh appliance "curl -s http://127.0.0.1:9090/readyz; echo; sudo journalctl -u gencore-agent --since '$since' --no-pager -o cat | grep -E 'level=(ERROR|WARN)' | cut -c1-240 | tail -10"
fi
rsh appliance "systemctl is-active -q gencore-privd" && ok "gencore-privd active" || bad "gencore-privd not active"

echo "== smoke test"
"$here/smoke-test.sh" ${conf:+"$conf"} || bad "smoke test"
echo "== feature checks"
"$here/feature-checks.sh" ${conf:+"$conf"} || bad "feature checks"

echo "== privileged paths through privd"
api_login ${conf:+"$conf"} || { bad "API login"; exit 1; }
srv=$IP_WAN_server
printf '{"host":"%s","count":2}' "$srv" >"$work/ping.json"
out=$(api POST /api/v1/diagnostics/ping "$work/ping.json")
if grep -q '2 received\|2 packets received' <<<"$out"; then ok "ping from the data plane"; else bad "ping from the data plane: ${out:0:300}"; fi
printf '{"host":"%s"}' "$srv" >"$work/tr.json"
out=$(api POST /api/v1/diagnostics/traceroute "$work/tr.json")
if grep -q "$srv" <<<"$out"; then ok "traceroute from the data plane"; else bad "traceroute: ${out:0:300}"; fi
for p in /api/v1/routing/status /api/v1/system/boot-security /api/v1/system/os /api/v1/vpn/status /api/v1/network/pppoe; do
  code=$(rsh appliance "curl -sk -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer $api_token' $api_base$p")
  case $code in 200|404) ok "GET $p ($code)" ;; *) bad "GET $p: HTTP $code" ;; esac
done

echo "== privd refusals and errors since the start"
denied=$(rsh appliance "sudo journalctl -u gencore-privd --since '$since' --no-pager -o cat | grep -c 'denied\|not one privd runs\|not allowed' || true")
if [ "${denied:-0}" = 0 ]; then ok "privd refused nothing"; else
  bad "privd refused $denied requests:"; rsh appliance "sudo journalctl -u gencore-privd --since '$since' --no-pager -o cat | grep 'denied\|not one privd runs\|not allowed' | sort | uniq -c | head -20"
fi
perr=$(rsh appliance "sudo journalctl -u gencore-agent --since '$since' --no-pager -o cat | grep -i 'privd' | grep -ci 'err\|fail\|warn' || true")
if [ "${perr:-0}" = 0 ]; then ok "agent logged no privd error"; else
  bad "agent logged $perr privd errors:"; rsh appliance "sudo journalctl -u gencore-agent --since '$since' --no-pager -o cat | grep -i privd | grep -i 'err\|fail\|warn' | cut -c1-240 | sort | uniq -c | head -20"
fi
denied=$(rsh appliance "sudo journalctl -u gencore-agent -u gencore-capd --since '$since' --no-pager -o cat | grep -ci 'permission denied\|operation not permitted' || true")
if [ "${denied:-0}" = 0 ]; then ok "no permission errors in the agent's or capd's log"; else
  bad "$denied permission errors:"; rsh appliance "sudo journalctl -u gencore-agent -u gencore-capd --since '$since' --no-pager -o cat | grep -i 'permission denied\|operation not permitted' | sed 's/^time=[^ ]* //' | cut -c1-240 | sort | uniq -c | head -20"
fi
cmds=$(rsh appliance "sudo journalctl -u gencore-privd --since '$since' --no-pager -o cat | grep -c 'privd: command' || true")
echo "  privd ran $cmds commands"
exit $fail
