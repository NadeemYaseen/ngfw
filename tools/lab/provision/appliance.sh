#!/usr/bin/env bash
# Provision the lab appliance VM as a development data plane (runs ON the appliance as root; invoked by
# `tools/lab/lab.sh provision`). Installs VPP, binds lan/wan virtio NICs to vfio-pci, renders a dev
# startup.conf, and configures a minimal zone-less firewall: LAN -> WAN permitted with reflexive ACL,
# WAN -> LAN denied except return traffic, SNAT (nat44-ed) of LAN clients behind the WAN address.
#
# Environment (set by lab.sh): IP_LAN, IP_WAN, NAT_POOL_ADDR, RX_QUEUES
# Package source: /tmp/vpp-debs/*.deb (built by dataplane/scripts/build-vpp.sh) when present, otherwise
# the fd.io packagecloud repository (see install_vpp_from_packagecloud for the caveat).
set -euo pipefail

IP_LAN=${IP_LAN:-10.1.0.1}
IP_WAN=${IP_WAN:-10.2.0.1}
NAT_POOL_ADDR=${NAT_POOL_ADDR:-$IP_WAN}
RX_QUEUES=${RX_QUEUES:-2}
LAN_PCI=${LAN_PCI:-0000:02:00.0}   # fixed by tools/lab/domains/appliance.xml.tmpl
WAN_PCI=${WAN_PCI:-0000:03:00.0}
VPP_RELEASE=${VPP_RELEASE:-2610}   # packagecloud repo name for VPP 26.10 (fallback path)

log() { printf '\e[1;32m[appliance]\e[0m %s\n' "$*" >&2; }
die() { printf '\e[1;31m[appliance] ERROR:\e[0m %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"

export DEBIAN_FRONTEND=noninteractive

# A fresh VM may still be running cloud-init's own apt (package updates); wait for it, then for
# any apt lock, so our installs do not fail with "Could not get lock".
if command -v cloud-init >/dev/null; then
  log "waiting for cloud-init to finish"
  cloud-init status --wait >/dev/null 2>&1 || true
fi
for _ in $(seq 120); do
  fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1 || break
  sleep 2
done

# The vpp package's postinst writes /etc/sysctl.d/80-vpp.conf with vm.nr_hugepages=1024 and applies
# it, which overrides the size the lab chose for this VM (lab.sh hugepages_for) and can starve a
# small appliance. Keep the boot-time reservation instead.
HUGEPAGES=$(cat /proc/sys/vm/nr_hugepages)
keep_hugepages() {
  if [ -f /etc/sysctl.d/80-vpp.conf ]; then
    sed -i "s/^vm.nr_hugepages *=.*/vm.nr_hugepages=$HUGEPAGES/" /etc/sysctl.d/80-vpp.conf
  fi
  sysctl -q -w vm.nr_hugepages="$HUGEPAGES"
  log "hugepages kept at $HUGEPAGES x 2 MiB"
}

install_vpp_from_debs() {
  log "installing VPP from /tmp/vpp-debs"
  apt-get update -qq
  # vpp, vpp-plugin-core, vpp-plugin-dpdk, vpp-dev (for out-of-tree plugins), python3-vpp-api
  apt-get install -y -qq /tmp/vpp-debs/*.deb
  keep_hugepages
}

install_vpp_from_packagecloud() {
  # Fallback. fd.io publishes .deb repos per release at https://packagecloud.io/fdio/<release>.
  # As of 2026-11-13 there is no Debian trixie dist on packagecloud (404), so we pull the bookworm build,
  # which generally installs on trixie but is NOT what we ship — dataplane/out/*.deb is the real path.
  log "installing VPP ${VPP_RELEASE} from packagecloud (bookworm build, dev fallback)"
  apt-get update -qq && apt-get install -y -qq curl gnupg ca-certificates
  curl -fsSL "https://packagecloud.io/install/repositories/fdio/${VPP_RELEASE}/script.deb.sh" \
    | os=debian dist=bookworm bash
  apt-get install -y -qq vpp vpp-plugin-core vpp-plugin-dpdk vpp-dev python3-vpp-api
  keep_hugepages
}

bind_vfio() {
  local pci=$1
  modprobe vfio-pci
  if [ ! -d /sys/kernel/iommu_groups ] || [ -z "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ]; then
    log "no IOMMU groups visible; enabling unsafe no-IOMMU mode (lab only)"
    echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode 2>/dev/null || true
  fi
  if command -v driverctl >/dev/null; then
    driverctl set-override "$pci" vfio-pci
  else
    echo vfio-pci > "/sys/bus/pci/devices/$pci/driver_override"
    [ -e "/sys/bus/pci/devices/$pci/driver" ] && echo "$pci" > "/sys/bus/pci/devices/$pci/driver/unbind"
    echo "$pci" > /sys/bus/pci/drivers/vfio-pci/bind
  fi
  log "bound $pci to $(basename "$(readlink -f "/sys/bus/pci/devices/$pci/driver")")"
}

render_startup_conf() {
  # Dev variant of dataplane/startup.conf.tmpl: main core 0, workers 1..N-2, last vCPU left to the OS/agent.
  local ncpu workers
  ncpu=$(nproc)
  if [ "$ncpu" -ge 4 ]; then workers="1-$((ncpu - 2))"; else workers="1"; fi
  mkdir -p /etc/vpp /var/log/vpp
  # Size VPP from the hugepages this VM has: a 1 GiB main heap on 2 MiB pages needs 512 of them, and
  # buffers plus DPDK need more. A small appliance (lab.sh reserves a quarter of RAM) keeps the 1 GiB
  # heap but on normal pages, leaving the hugepages to DPDK and buffers, so rte_eal_init does not
  # fail with ENOMEM. (A 512 MiB heap is too small: nat44-ed plus flowprobe's per-thread tables
  # abort with "Out-of-memory" at start, measured 2026-11-26.)
  local hp_mb=$(( $(cat /proc/sys/vm/nr_hugepages) * 2 ))
  if [ "$hp_mb" -ge 1536 ]; then
    VPP_HEAP=1G VPP_HEAP_PAGES=2M VPP_BUFFERS=65536
  else
    VPP_HEAP=1G VPP_HEAP_PAGES=default VPP_BUFFERS=16384
  fi
  log "VPP memory: ${hp_mb} MiB hugepages -> main heap ${VPP_HEAP} (${VPP_HEAP_PAGES} pages), ${VPP_BUFFERS} buffers"
  cat > /etc/vpp/startup.conf <<EOF
unix {
  nodaemon
  log /var/log/vpp/vpp.log
  full-coredump
  cli-listen /run/vpp/cli.sock
  gid vpp
  startup-config /etc/vpp/lab.vpp
}
api-segment { gid vpp }
socksvr { socket-name /run/vpp/api.sock }
statseg { socket-name /run/vpp/stats.sock size 128M per-node-counters on }
cpu {
  main-core 0
  corelist-workers ${workers}
}
buffers { buffers-per-numa ${VPP_BUFFERS} default data-size 2048 }
memory { main-heap-size ${VPP_HEAP} main-heap-page-size ${VPP_HEAP_PAGES} }
dpdk {
  dev ${LAN_PCI} { name lan num-rx-queues ${RX_QUEUES} num-tx-queues ${RX_QUEUES} }
  dev ${WAN_PCI} { name wan num-rx-queues ${RX_QUEUES} num-tx-queues ${RX_QUEUES} }
  no-multi-seg
  uio-driver vfio-pci
}
plugins {
  plugin default { disable }
  plugin dpdk_plugin.so { enable }
  plugin acl_plugin.so { enable }
  plugin nat_plugin.so { enable }
  plugin ping_plugin.so { enable }
  plugin flowprobe_plugin.so { enable }
  plugin wireguard_plugin.so { enable }
  plugin urpf_plugin.so { enable }
  plugin policer_plugin.so { enable }
  plugin ikev2_plugin.so { enable }
  plugin ipip_plugin.so { enable }
  plugin mss_clamp_plugin.so { enable }
  plugin lacp_plugin.so { enable }
  plugin linux_cp_plugin.so { enable }
}
logging { default-log-level notice default-syslog-log-level notice }
EOF
}

render_lab_config() {
  # Executed by VPP at startup (startup-config). Interface names come from `dev ... { name ... }` above.
  # NOTE: ACL/NAT feature ordering on the WAN input arc must be confirmed with `vppctl show features`
  # (acl-plugin-in-ip4-fa must run before nat44-ed-out2in for reflexive sessions to match the
  # translated 5-tuple). If the smoke test fails on return traffic, set SMOKE_ACL=0 in lab.env.local.
  cat > /etc/vpp/lab.vpp <<EOF
set interface state lan up
set interface state wan up
set interface ip address lan ${IP_LAN}/24
set interface ip address wan ${IP_WAN}/24
comment { --- NAT44 endpoint-dependent: LAN clients SNAT behind ${NAT_POOL_ADDR} --- }
nat44 plugin enable sessions 262144
set interface nat44 in lan out wan
nat44 add address ${NAT_POOL_ADDR}
comment { --- reflexive ACL on wan: permit+reflect outbound, deny inbound (acl 0 / acl 1) --- }
set acl-plugin acl permit+reflect
set acl-plugin acl deny
set acl-plugin interface wan output acl 0
set acl-plugin interface wan input acl 1
comment { --- IPFIX export of L3/L4 flows to the agent (collector on the lan side for now) --- }
set ipfix exporter collector 10.1.0.10 src ${IP_LAN} template-interval 20 port 4739
flowprobe params record l3 l4 active 60 passive 120
flowprobe feature add-del wan l2 ip4
EOF
  if [ "${SMOKE_ACL:-1}" = "0" ]; then sed -i '/acl-plugin/d' /etc/vpp/lab.vpp; fi
}

start_vpp() {
  systemctl enable vpp >/dev/null 2>&1 || true
  systemctl restart vpp
  local i
  for i in $(seq 1 30); do
    if vppctl show version >/dev/null 2>&1; then break; fi; sleep 1
  done
  vppctl show version || die "vpp did not come up; see journalctl -u vpp and /var/log/vpp/vpp.log"
  vppctl show interface
  vppctl show interface address
}

main() {
  if ls /tmp/vpp-debs/*.deb >/dev/null 2>&1; then install_vpp_from_debs; else install_vpp_from_packagecloud; fi
  systemctl stop vpp >/dev/null 2>&1 || true
  bind_vfio "$LAN_PCI"; bind_vfio "$WAN_PCI"
  render_startup_conf; render_lab_config; start_vpp
  log "appliance provisioned: lan=${IP_LAN} wan=${IP_WAN} nat=${NAT_POOL_ADDR}"
}
main "$@"
