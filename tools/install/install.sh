#!/usr/bin/env bash
# Gencore NGFW installer for a Debian 13 (trixie) server (docs/guide/admin-guide.md).
#
#   sudo ./install.sh install.conf                 install (or repair) this release
#   sudo ./install.sh --upgrade [install.conf]      upgrade an installed appliance to this release
#        [--previous <unpacked bundle of the installed release>]
#   sudo ./install.sh --rollback [snapshot]         go back to the release before the last upgrade
#   install.sh --firstboot install.conf             GencoreOS first boot (ADR-0063): the image has
#                                                   the packages and static setup; this runs the rest
#
# An upgrade (ADR-0052) reuses the settings the installation kept in /etc/gencore/install.conf
# (an appliance installed by 0.0.1 needs its install.conf once), never touches the admin password
# or the running configuration, snapshots the installation first, and rolls back by itself when
# the new release does not become ready.
#
# Runs from the unpacked bundle (tools/install/bundle.sh): debs/, bin/gencore-agent,
# clickhouse/schema/*.sql and, for an offline ClickHouse, clickhouse/debs/. It is safe to run
# again: it reinstalls the packages and rewrites the generated files, and writes the initial
# configuration only while the appliance still runs its factory configuration.
#
# The tier (edge, enterprise, datacenter, virtual) is detected; GENCORE_TIER forces one. It sets
# the default worker count on a first install (ADR-0084); a recorded VPP_WORKERS is kept.
# Steps: checks; packages; kernel settings (IOMMU, hugepages); NICs to vfio-pci; VPP's
# startup.conf; ClickHouse (local, remote or none); the agent (config, admin password, unit);
# the initial network and policy, committed through the agent's API.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

log() { printf '\e[1;32m[gencore]\e[0m %s\n' "$*" >&2; }
warn() { printf '\e[1;33m[gencore] WARNING:\e[0m %s\n' "$*" >&2; }
die() { printf '\e[1;31m[gencore] ERROR:\e[0m %s\n' "$*" >&2; exit 1; }

mode=install
previous=
# GencoreOS first boot (ADR-0063): packages, the agent, the static setup and the rollback copy are
# in the image already; no questions on a terminal; kernel arguments go to the boot partition.
firstboot=0
args=()
while [ $# -gt 0 ]; do
  case "$1" in
  --upgrade) mode=upgrade; shift ;;
  --firstboot) firstboot=1; shift ;;
  --previous)
    previous=$(cd "${2:-/nonexistent}" 2>/dev/null && pwd) && [ -d "$previous/debs" ] ||
      die "--previous needs the unpacked bundle of the installed release (with debs/)"
    shift 2 ;;
  --rollback) shift; [ "$(id -u)" = 0 ] || die "run as root"; exec "$here/gencore-rollback" "$@" ;;
  -*) die "unknown option $1 (see the top of install.sh)" ;;
  *) args+=("$1"); shift ;;
  esac
done
[ "${#args[@]}" -le 1 ] || die "one settings file at most (got ${args[*]})"
set -- "${args[@]}"
[ "$(id -u)" = 0 ] || die "run as root (sudo ./install.sh install.conf)"
STATE=/var/lib/gencore-agent
SETTINGS=/etc/gencore/install.conf
if [ "$mode" = upgrade ]; then
  [ -x /usr/local/bin/gencore-agent ] && [ -f /etc/gencore/agent.json ] ||
    die "no Gencore installation to upgrade here: install with ./install.sh install.conf"
  conf=${1:-$SETTINGS}
  [ -f "$conf" ] || die "the installed release did not keep its settings (0.0.1): run ./install.sh --upgrade <the install.conf it was installed with> once"
else
  conf=${1:-$here/install.conf}
fi
[ -f "$conf" ] || die "no configuration file $conf (copy install.conf.example and edit it)"
# shellcheck disable=SC1090
. "$conf"

# --- defaults and checks -------------------------------------------------------------------

# This server's Ethernet ports: PCI address, Linux name, MAC, link, IPv4 address, model.
ethernet_ports() {
  local n dev pci addr
  printf '  %-14s %-12s %-18s %-6s %-18s %s\n' PCI NAME MAC LINK ADDRESS MODEL
  for n in /sys/class/net/*; do
    [ -e "$n/device" ] && [ "$(cat "$n/type" 2>/dev/null)" = 1 ] || continue
    dev=$(readlink -f "$n/device")
    # A virtio NIC's device is the virtio device; the PCI function is its parent.
    [ "$(basename "$(readlink -f "$dev/subsystem")")" = virtio ] && dev=$(dirname "$dev")
    [ "$(basename "$(readlink -f "$dev/subsystem")")" = pci ] || continue
    pci=$(basename "$dev")
    addr=$(ip -4 -br addr show dev "$(basename "$n")" 2>/dev/null | awk '{print $3}')
    printf '  %-14s %-12s %-18s %-6s %-18s %s\n' "$pci" "$(basename "$n")" "$(cat "$n/address")" \
      "$(cat "$n/operstate")" "${addr:--}" "$(lspci -s "$pci" 2>/dev/null | sed 's/^[^ ]* [^:]*: //' | cut -c1-50)"
  done
  # Ports already given to the data plane (an earlier installation) have no Linux name.
  for d in /sys/bus/pci/drivers/vfio-pci/0000:*; do
    [ -e "$d" ] && printf '  %-14s %-12s (bound to vfio-pci: already a data port)\n' "$(basename "$d")" -
  done
  return 0
}
HOSTNAME_FW=${HOSTNAME_FW:-gencore-fw}
TIMEZONE=${TIMEZONE:-UTC}
DNS_SERVERS=${DNS_SERVERS:-}
NTP_SERVERS=${NTP_SERVERS:-pool.ntp.org}
MGMT_LISTEN=${MGMT_LISTEN:-:443}
MGMT_FILTER=${MGMT_FILTER:-on}
AGENT_PRIVSEP=${AGENT_PRIVSEP:-on}
# First boot without CLICKHOUSE in the answers takes the hardware plan's choice (ADR-0087).
clickhouse_given=${CLICKHOUSE:+1}
CLICKHOUSE=${CLICKHOUSE:-local}
CLICKHOUSE_MEMORY_RATIO=${CLICKHOUSE_MEMORY_RATIO:-0.25}
IPS_MODE=${IPS_MODE:-ids}
ET_OPEN=${ET_OPEN:-yes}
FLOW_RETENTION_DAYS=${FLOW_RETENTION_DAYS:-30}
SESSION_RETENTION_DAYS=${SESSION_RETENTION_DAYS:-90}
NAT_RETENTION_DAYS=${NAT_RETENTION_DAYS:-180}
FLOW_ACTIVE=${FLOW_ACTIVE:-30s}
FLOW_IDLE=${FLOW_IDLE:-60s}
HUGEPAGES=${HUGEPAGES:-}
VPP_WORKERS=${VPP_WORKERS:-}
CPU_ISOLATION=${CPU_ISOLATION:-auto}
DMZ_PCI=${DMZ_PCI:-}
DMZ_ADDRESS=${DMZ_ADDRESS:-}
WAN_GATEWAY=${WAN_GATEWAY:-}
# How VPP takes the data ports (ADR-0172): dpdk (vfio-pci, needs an IOMMU), af_xdp (on the
# kernel's own driver), or auto: dpdk, or af_xdp on a virtual machine without an IOMMU.
PORT_DRIVER=${PORT_DRIVER:-auto}

[ -n "${LAN_PCI:-}" ] && [ -n "${WAN_PCI:-}" ] || die "set LAN_PCI and WAN_PCI in $conf"
[ -n "${LAN_ADDRESS:-}" ] || die "set LAN_ADDRESS (for example 192.168.10.1/24) in $conf"
[ -n "${WAN_ADDRESS:-}" ] || die "set WAN_ADDRESS (an address/prefix, or dhcp) in $conf"
case "$CLICKHOUSE" in local | none | http://* | https://*) ;; *) die "CLICKHOUSE must be local, none or a URL" ;; esac
case "$IPS_MODE" in off | ids | ips) ;; *) die "IPS_MODE must be off, ids or ips" ;; esac
case "$PORT_DRIVER" in auto | dpdk | af_xdp) ;; *) die "PORT_DRIVER must be auto, dpdk or af_xdp" ;; esac
for d in "$FLOW_RETENTION_DAYS" "$SESSION_RETENTION_DAYS" "$NAT_RETENTION_DAYS"; do
  [[ "$d" =~ ^[0-9]+$ ]] && [ "$d" -ge 1 ] || die "retention days must be whole numbers of 1 or more"
done
. /etc/os-release
[ "${ID:-}" = debian ] && [ "${VERSION_ID:-}" = 13 ] || warn "tested on Debian 13 (trixie); this is $PRETTY_NAME"
[ "$(uname -m)" = x86_64 ] || die "x86_64 only"
grep -qw sse4_2 /proc/cpuinfo || die "the CPU lacks SSE4.2 (needed by VPP, DPDK and Suricata's pattern matcher)"
for pci in "$LAN_PCI" "$WAN_PCI" ${DMZ_PCI:+"$DMZ_PCI"}; do
  [ -e "/sys/bus/pci/devices/$pci" ] || die "no PCI device $pci on this server (install.conf.example's addresses are examples). This server's Ethernet ports:
$(ethernet_ports)
Set LAN_PCI and WAN_PCI in $conf to two ports without an address (not the management port)."
  if [ -d "/sys/bus/pci/devices/$pci/net" ]; then
    for nic in /sys/bus/pci/devices/"$pci"/net/*; do
      n=$(basename "$nic")
      if grep -q inet <<<"$(ip -4 addr show dev "$n")" || grep -q "dev $n" <<<"$(ip route)"; then
        die "$pci is $n, which has an address or a route: is it the management NIC? Data ports must be unused by Linux"
      fi
    done
  fi
done
# All online CPUs: after the reboot, isolcpus keeps this shell off the data plane's worker CPUs,
# and plain nproc counts only the CPUs a process may use.
ncpu=$(nproc --all)
memmb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
[ "$ncpu" -ge 4 ] || die "at least 4 CPU cores are needed (found $ncpu)"
[ "$memmb" -ge 7000 ] || warn "8 GB of RAM or more is recommended (found ${memmb} MB)"
if [ "$CLICKHOUSE" = local ] && [ "$memmb" -lt 15000 ] && { [ "$firstboot" = 0 ] || [ -n "$clickhouse_given" ]; }; then
  warn "a local ClickHouse with Suricata needs 16 GB or more; found ${memmb} MB"
fi
agent_bin=$here/bin/gencore-agent
if [ "$firstboot" = 1 ]; then
  agent_bin=/usr/local/bin/gencore-agent
  [ "$mode" = install ] || die "--firstboot installs; it does not upgrade"
else
  ls "$here"/debs/vpp_*.deb >/dev/null 2>&1 || die "no VPP packages in $here/debs (run from the unpacked bundle)"
fi
[ -x "$agent_bin" ] || die "no $agent_bin"

# Without a password in its answers, first boot commits the initial configuration with a random
# one and removes it at the end: the web UI's first login sets it (ADR-0063).
temp_password=0
if [ "$firstboot" = 1 ] && [ -z "${ADMIN_PASSWORD:-}" ]; then
  ADMIN_PASSWORD=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
  temp_password=1
fi
if [ "$mode" = install ]; then
  if [ -z "${ADMIN_PASSWORD:-}" ]; then
    read -r -s -p "Password for the web UI account 'admin' (12+ characters): " ADMIN_PASSWORD; echo
    read -r -s -p "Again: " again; echo
    [ "$ADMIN_PASSWORD" = "$again" ] || die "the passwords differ"
  fi
  [ "${#ADMIN_PASSWORD}" -ge 12 ] || die "the admin password needs 12 characters or more"
fi
[ -x "$here/gencore-rollback" ] || die "no $here/gencore-rollback (run from the unpacked bundle)"
new_version=$("$agent_bin" -version | awk '{print $2}')

# --- upgrade: snapshot first, roll back on any failure (ADR-0052) ---------------------------
snap=
old_version=
if [ "$mode" = upgrade ]; then
  old_version=$(/usr/local/bin/gencore-agent -version 2>/dev/null | awk '{print $2}')
  old_version=${old_version:-unknown}
  log "upgrading $old_version to $new_version; traffic stops while VPP restarts (about a minute)"
  snap=/var/lib/gencore/upgrade/$(date -u +%Y%m%dT%H%M%SZ)-$old_version
  install -d -m 0700 "$snap"
  # A stopped agent leaves a consistent configuration store.
  systemctl stop gencore-agent 2>/dev/null || true
  # Everything the installer writes. What does not exist yet is listed as absent, so a rollback
  # removes it (a new release's GRUB drop-in or units must not outlive it).
  keep=() absent=()
  for f in usr/local/bin/gencore-agent etc/gencore var/lib/gencore-agent etc/vpp/startup.conf \
    etc/iproute2/rt_protos.d/gencore.conf etc/systemd/system/vpp.service.d \
    etc/systemd/system/kea-dhcp4-server.service.d etc/systemd/system/kea-dhcp6-server.service.d etc/systemd/system/unbound.service.d \
    etc/systemd/system/frr.service.d etc/clickhouse-server/config.d/gencore.xml usr/lib/gencore \
    etc/systemd/system/strongswan.service.d etc/strongswan.d/zz-gencore.conf etc/systemd/system/snmpd.service.d \
    etc/default/grub.d/90-gencore-isolation.cfg etc/sysctl.d/80-vpp.conf \
    etc/systemd/system/gencore-hugepages.service etc/systemd/system/gencore-capd.service \
    etc/systemd/system/gencore-capd.service.d etc/systemd/resolved.conf.d/10-gencore.conf \
    etc/systemd/system/gencore-agent.service.d usr/lib/tmpfiles.d/gencore.conf \
    usr/share/doc/gencore usr/share/gencore/release-signers usr/local/sbin/gencore-upgrade; do
    if [ -e "/$f" ]; then keep+=("$f"); else absent+=("$f"); fi
  done
  for f in /etc/systemd/system/gencore-*.service /etc/systemd/system/gencore-*.timer; do
    case "$f" in */gencore-hugepages.service | */gencore-capd.service) continue ;; esac
    [ -e "$f" ] && keep+=("${f#/}")
  done
  printf '%s\n' "${absent[@]}" > "$snap/absent"
  # The telemetry spool and downloaded rulesets are caches, packet captures too large (the
  # rollback moves all three back); sockets cannot be archived.
  tar -C / --exclude=var/lib/gencore-agent/telemetry --exclude=var/lib/gencore-agent/rulesets \
    --exclude=var/lib/gencore-agent/captures \
    --exclude='*.sock' -czpf "$snap/files.tar.gz" "${keep[@]}" || die "cannot snapshot the installation into $snap"
  dpkg-query -W -f '${Package}=${Version}\n' | grep -E '^(vpp|libvppinfra|gencore-)' > "$snap/packages" || true
  echo "$old_version" > "$snap/version"
  if [ -n "$previous" ]; then
    install -d "$snap/debs" && cp "$previous"/debs/*.deb "$snap/debs/"
  elif [ -d "/var/lib/gencore/releases/$old_version/debs" ]; then
    cp -al "/var/lib/gencore/releases/$old_version/debs" "$snap/debs"
  else
    warn "the packages of $old_version are not on this appliance: a rollback restores the agent and its configuration but keeps the new VPP packages (pass --previous <unpacked $old_version bundle> to include them)"
  fi
  # Keep the two newest snapshots.
  ls -1d /var/lib/gencore/upgrade/*/ 2>/dev/null | sort | head -n -2 | xargs -r rm -rf
  log "snapshot of $old_version: $snap"
  on_exit() {
    local rc=$?
    trap - EXIT
    if [ "$rc" != 0 ]; then
      warn "the upgrade to $new_version failed; rolling back to $old_version"
      if "$here/gencore-rollback" "$snap"; then
        printf '\e[1;31m[gencore] ERROR:\e[0m upgrade failed; %s restored from %s\n' "$old_version" "$snap" >&2
      else
        printf '\e[1;31m[gencore] ERROR:\e[0m upgrade failed and the rollback did not complete: run gencore-rollback %s, then contact support\n' "$snap" >&2
      fi
    fi
    exit "$rc"
  }
  trap on_exit EXIT
fi

export DEBIAN_FRONTEND=noninteractive

# --- packages ------------------------------------------------------------------------------
# A freshly installed Debian runs its daily apt jobs (and cloud-init its own) shortly after
# boot: wait for them rather than fail on the dpkg lock, and let every apt-get wait too.
wait_apt() {
  local i
  for i in $(seq 120); do
    # unattended-upgrade-shutdown waits for ever and holds no lock: only real runs count.
    { pgrep -x 'apt|apt-get|dpkg' || pgrep -f '^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)'; } >/dev/null || return 0
    [ "$i" = 1 ] && log "waiting for another package manager run to finish (Debian's automatic updates)"
    sleep 5
  done
  die "another package manager run has not finished after 10 minutes: $({ pgrep -ax 'apt|apt-get|dpkg'; pgrep -af '^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)'; } | head -3 | tr '\n' ' ')"
}
if [ "$firstboot" = 0 ]; then
echo 'DPkg::Lock::Timeout "600";' > /etc/apt/apt.conf.d/90gencore-lock-timeout
wait_apt
log "installing packages (Debian's dependencies come from the configured apt sources)"
apt-get update -qq
apt-get install -y -qq curl ca-certificates gnupg python3 driverctl pciutils iproute2 iputils-ping traceroute \
  kea-dhcp4-server kea-dhcp6-server unbound frr ppp pppoe nftables snmpd \
  charon-systemd strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins openvpn tpm2-tools >/dev/null
# vpp-dbg, vpp-dev and the dev headers are for building plugins, not for running.
mapfile -t debs < <(ls "$here"/debs/*.deb | grep -vE '/(vpp-dbg|vpp-dev|libvppinfra-dev|vpp-plugin-devtools)_')
apt-get install -y -qq --reinstall "${debs[@]}" >/dev/null || die "package installation failed"
fi
gsteer=0; gdpi=0; gfw=0; gshape=0; ids=0
dpkg -s gencore-vpp-plugin-gsteer >/dev/null 2>&1 && gsteer=1
dpkg -s gencore-vpp-plugin-gfw >/dev/null 2>&1 && gfw=1
dpkg -s gencore-vpp-plugin-gshape >/dev/null 2>&1 && gshape=1
dpkg -s gencore-vpp-plugin-gdpi >/dev/null 2>&1 && gdpi=1
dpkg -s gencore-suricata >/dev/null 2>&1 && ids=1
[ "$IPS_MODE" = ips ] && [ "$gsteer" = 0 ] && die "IPS_MODE=ips needs gencore-vpp-plugin-gsteer in debs/"

# --- CPU and memory layout (OS-11, OS-02; pkg/hwprofile.EditionLayout) --------------------
# VPP's main thread and workers on the data ports' NUMA node, workers on physical cores first;
# the worker CPUs isolated from the kernel's scheduler, timer tick, RCU and IRQs.
case "$CPU_ISOLATION" in auto | off) ;; *) die "CPU_ISOLATION is auto or off, not $CPU_ISOLATION" ;; esac
layout=$("$agent_bin" hwlayout -ports "$LAN_PCI,$WAN_PCI${DMZ_PCI:+,$DMZ_PCI}" ${VPP_WORKERS:+-workers "$VPP_WORKERS"}) ||
  die "cannot place the data plane on this server's CPUs (VPP_WORKERS=$VPP_WORKERS)"
VPP_MAIN=0 ISOLATE=0 NUMA_NODE=0 NUMA_NODES=1 KERNEL_ARGS=
while IFS='=' read -r k v; do
  v=${v#\'}; v=${v%\'}
  case "$k" in VPP_MAIN | VPP_WORKERS | HOUSEKEEPING | ISOLATE | NUMA_NODE | NUMA_NODES | KERNEL_ARGS | HUGEPAGES_DEFAULT | CLICKHOUSE_DEFAULT) printf -v "$k" '%s' "$v" ;; esac
done <<<"$layout"
if [ "$firstboot" = 1 ] && [ -z "$clickhouse_given" ]; then
  CLICKHOUSE=${CLICKHOUSE_DEFAULT:-none}
  [ "$CLICKHOUSE" = local ] || log "no local ClickHouse: ${memmb} MB of memory (15000 or more, or CLICKHOUSE=local in the answers, runs it)"
fi
[ "$CPU_ISOLATION" = off ] && ISOLATE=0 KERNEL_ARGS=
log "data plane: main thread CPU $VPP_MAIN, workers CPUs $VPP_WORKERS (NUMA node $NUMA_NODE of $NUMA_NODES), isolated: $([ "$ISOLATE" = 1 ] && echo yes || echo no)"

# --- kernel: IOMMU, hugepages, isolation ---------------------------------------------------
if [ -z "$HUGEPAGES" ]; then
  # 2 MiB pages for VPP's buffers and DPDK, from the hardware plan (ADR-0084): 2 GB on 16 GB and
  # more, else 1 GB.
  HUGEPAGES=${HUGEPAGES_DEFAULT:-512}
fi
if [ "$NUMA_NODES" -gt 1 ]; then
  # NUMA-local: the pages on the data ports' node; every other node keeps enough for the buffer
  # pool VPP creates on each node (about 2.4 KiB a buffer). The kernel spreads vm.nr_hugepages
  # over all nodes, so a unit sets them per node at boot instead.
  remote=$(((HUGEPAGES >= 768 ? 65536 : 16384) * 2432 / 2097152 + 16))
  echo "vm.nr_hugepages = 0" > /etc/sysctl.d/80-vpp.conf
  cat > /etc/systemd/system/gencore-hugepages.service <<UNIT
[Unit]
Description=Gencore: NUMA-local 2 MiB hugepages for VPP (node $NUMA_NODE)
DefaultDependencies=no
After=systemd-sysctl.service
Before=vpp.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'for n in /sys/devices/system/node/node[0-9]*; do p=$remote; [ "\$\${n##*node}" = $NUMA_NODE ] && p=$HUGEPAGES; echo \$\$p > \$\$n/hugepages/hugepages-2048kB/nr_hugepages; done'

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable gencore-hugepages.service >/dev/null 2>&1
  systemctl restart gencore-hugepages.service || warn "cannot reserve the hugepages per NUMA node now; the reboot will"
  log "hugepages: $HUGEPAGES on NUMA node $NUMA_NODE, $remote on each other node"
else
  echo "vm.nr_hugepages = $HUGEPAGES" > /etc/sysctl.d/80-vpp.conf
  sysctl -q -w vm.nr_hugepages="$HUGEPAGES" || true
  if [ -e /etc/systemd/system/gencore-hugepages.service ]; then
    systemctl disable --now gencore-hugepages.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/gencore-hugepages.service
  fi
fi
reboot_needed=0
if [ "$firstboot" = 1 ]; then
  # GencoreOS: the image's command line has the IOMMU arguments; this machine's isolation
  # arguments go to the ESP, outside both slots (ADR-0062 §4), where GRUB reads them
  # (gencore/cmdline.cfg, ADR-0081 §4). They apply from the next boot: gencore-firstboot reboots
  # when they changed.
  esp=
  for d in /efi /boot; do
    ls "$d/" >/dev/null 2>&1 && [ "$(stat -f -c %T "$d")" = msdos ] && { esp=$d; break; }
  done
  if [ -n "$esp" ]; then
    install -d "$esp/gencore"
    printf '%s\n' "$KERNEL_ARGS" > "$esp/gencore/cmdline"
    printf '# Written by first boot (ADR-0063 §5): this machine'"'"'s kernel arguments.\nset gc_device_args="%s"\n' \
      "$KERNEL_ARGS" > "$esp/gencore/cmdline.cfg.new"
    mv "$esp/gencore/cmdline.cfg.new" "$esp/gencore/cmdline.cfg"
    log "kernel arguments for this machine in $esp/gencore/cmdline.cfg"
    for a in $KERNEL_ARGS; do grep -qw -- "$a" /proc/cmdline || reboot_needed=1; done
    [ -z "$KERNEL_ARGS" ] && grep -qw isolcpus /proc/cmdline && reboot_needed=1
    # Under Secure Boot the signed kernel image uses its built-in command line: a reboot would
    # not apply the arguments. gencore-cpu-isolation applies the isolation at run time instead
    # (ADR-0174), now and on every boot.
    sb=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
    if [ -r "$sb" ] && [ "$(od -An -tu1 -j4 -N1 "$sb" | tr -d ' ')" = 1 ]; then
      reboot_needed=0
      systemctl restart gencore-cpu-isolation.service 2>/dev/null ||
        warn "Secure Boot: CPU isolation at run time failed (journalctl -u gencore-cpu-isolation)"
      log "Secure Boot: CPU isolation applied at run time ($(grep '^MODE=' /run/gencore-os/cpu-isolation 2>/dev/null))"
    fi
  else
    warn "no boot partition mounted: kernel arguments ($KERNEL_ARGS) not recorded"
  fi
else
# The isolation lives in its own GRUB drop-in, rewritten when the layout changes.
grubcfg=/etc/default/grub.d/90-gencore-isolation.cfg
if [ -n "$KERNEL_ARGS" ]; then
  want="# Written by the Gencore installer: VPP's worker CPUs isolated (OS-11). CPU_ISOLATION=off in install.conf removes it.
GRUB_CMDLINE_LINUX_DEFAULT=\"\$GRUB_CMDLINE_LINUX_DEFAULT $KERNEL_ARGS\""
  if [ "$(cat "$grubcfg" 2>/dev/null)" != "$want" ]; then
    install -d /etc/default/grub.d
    printf '%s\n' "$want" > "$grubcfg"
    update-grub >/dev/null 2>&1 || warn "update-grub failed: add '$KERNEL_ARGS' to the kernel command line yourself"
  fi
elif [ -e "$grubcfg" ]; then
  rm -f "$grubcfg"
  update-grub >/dev/null 2>&1 || true
fi
# The isolation applies from the next boot.
for a in $KERNEL_ARGS; do grep -qw -- "$a" /proc/cmdline || reboot_needed=1; done
[ -z "$KERNEL_ARGS" ] && grep -qw isolcpus /proc/cmdline && reboot_needed=1
if ! grep -qE 'intel_iommu=on|amd_iommu=on|iommu=pt' /proc/cmdline; then
  if [ -f /etc/default/grub ] && ! grep -q 'iommu=pt' /etc/default/grub; then
    iommu=intel_iommu=on; grep -qw svm /proc/cpuinfo && iommu=amd_iommu=on
    sed -i "s/^GRUB_CMDLINE_LINUX_DEFAULT=\"/GRUB_CMDLINE_LINUX_DEFAULT=\"$iommu iommu=pt /" /etc/default/grub
    update-grub >/dev/null 2>&1 || warn "update-grub failed: add '$iommu iommu=pt' to the kernel command line yourself"
  fi
  reboot_needed=1
fi

fi

# --- NICs to vfio-pci (persistent through driverctl), or AF_XDP ----------------------------
# vfio-pci needs an active IOMMU (VT-d/AMD-Vi), or a kernel built with vfio's no-IOMMU mode,
# which Debian's is not. A virtual machine or cloud instance without one gives its ports to VPP
# with AF_XDP on the kernel's driver (ADR-0172); a server without one says what to do, before
# anything is stopped.
xdp=0
[ "$PORT_DRIVER" = af_xdp ] && xdp=1
# How each port reaches DPDK (OS-07, ADR-0179: gencore-agent nics): vfio-pci; kernel, for
# ConnectX, whose DPDK driver shares the port with mlx5_core and needs no IOMMU; or af_xdp, a
# card without a DPDK driver in the build.
declare -A port_bind
need_iommu=0
for pci in "$LAN_PCI" "$WAN_PCI" ${DMZ_PCI:+"$DMZ_PCI"}; do
  port_bind[$pci]=$("$agent_bin" nics -binding "$pci") || die "cannot tell how to use port $pci (gencore-agent nics)"
  [ "${port_bind[$pci]}" = kernel ] || need_iommu=1
  if [ $xdp = 0 ] && [ "$PORT_DRIVER" = dpdk ] && [ "${port_bind[$pci]}" = af_xdp ]; then
    die "port $pci ($(basename "$(readlink -f "/sys/bus/pci/devices/$pci/driver")")) has no DPDK driver in this release. Use another card, or set PORT_DRIVER=af_xdp (gencore-agent nics lists the cards)"
  fi
done
if [ $xdp = 0 ] && [ "$PORT_DRIVER" = auto ]; then
  for pci in "$LAN_PCI" "$WAN_PCI" ${DMZ_PCI:+"$DMZ_PCI"}; do
    if [ "${port_bind[$pci]}" = af_xdp ]; then
      xdp=1
      warn "port $pci has no DPDK driver in this release: the data ports use AF_XDP on the kernel's drivers, at a lower packet rate (gencore-agent nics lists the cards)"
      break
    fi
  done
fi
if [ $xdp = 0 ] && [ $need_iommu = 1 ] && { [ ! -d /sys/kernel/iommu_groups ] || [ -z "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ]; }; then
  virt=$(systemd-detect-virt 2>/dev/null || true)
  if ! grep -qE 'intel_iommu=on|amd_iommu=on|iommu=pt' /proc/cmdline; then
    echo "*** System restart required (Gencore: kernel command line) ***" > /run/reboot-required
    die "the IOMMU is not active yet: the installer added it to the kernel command line. Reboot, then run the installer again (sudo reboot; sudo ./install.sh $conf)"
  elif [ "$PORT_DRIVER" = auto ] && [ -n "$virt" ] && [ "$virt" != none ]; then
    xdp=1
    warn "this $virt machine has no IOMMU: the data ports use AF_XDP on the kernel's drivers, at a lower packet rate than DPDK (give the VM a virtual IOMMU or its NICs by passthrough for DPDK: guide 2.2)"
  else
    die "this machine has no active IOMMU, which the data ports need (vfio-pci).
  On a server: enable VT-d (Intel) or AMD-Vi / IOMMU in the BIOS or UEFI setup.
  On a virtual machine: pass the data NICs through from the host (PCI passthrough, recommended),
  or give the VM a virtual IOMMU and NICs that use it (guide, section 2.2: QEMU/KVM, Proxmox).
  Or set PORT_DRIVER=af_xdp to run the ports on the kernel's drivers, at a lower packet rate.
  Then run the installer again."
  fi
fi
# A running VPP holds its ports open, and rebinding them would wait for it: stop it first.
systemctl stop gencore-agent 2>/dev/null || true
systemctl stop vpp 2>/dev/null || true
# The kernel interface of a PCI port (a virtio NIC's is under its virtio device).
kernel_if() { local n; for n in /sys/bus/pci/devices/"$1"/net/* /sys/bus/pci/devices/"$1"/virtio*/net/*; do [ -e "$n" ] && { basename "$n"; return 0; }; done; return 1; }
declare -A port_if
if [ $xdp = 1 ]; then
  for pci in "$LAN_PCI" "$WAN_PCI" ${DMZ_PCI:+"$DMZ_PCI"}; do
    # A port an earlier installation gave to vfio-pci goes back to its kernel driver.
    if [ -n "$(driverctl list-overrides 2>/dev/null | awk -v p="$pci" '$1 == p {print $2}')" ]; then
      timeout 60 driverctl unset-override "$pci" >/dev/null 2>&1 || die "cannot give $pci back to its kernel driver"
      udevadm settle 2>/dev/null || true
    fi
    port_if[$pci]=$(kernel_if "$pci") || die "$pci has no kernel network interface (its driver: $(basename "$(readlink -f "/sys/bus/pci/devices/$pci/driver")"))"
    log "port $pci: AF_XDP on ${port_if[$pci]} ($(basename "$(readlink -f "/sys/bus/pci/devices/$pci/driver")"))"
  done
else
  if [ $need_iommu = 1 ]; then
    modprobe vfio-pci
    echo vfio-pci > /etc/modules-load.d/vfio-pci.conf
  fi
  for pci in "$LAN_PCI" "$WAN_PCI" ${DMZ_PCI:+"$DMZ_PCI"}; do
    if [ "${port_bind[$pci]}" = kernel ]; then
      # ConnectX: DPDK's mlx5 driver opens the port through verbs beside mlx5_core.
      modprobe ib_uverbs && modprobe mlx5_ib || die "port $pci: cannot load the verbs modules (ib_uverbs, mlx5_ib) that DPDK's mlx5 driver needs"
      printf 'ib_uverbs\nmlx5_ib\n' > /etc/modules-load.d/gencore-mlx5.conf
      log "port $pci stays on mlx5_core (DPDK's mlx5 driver shares it)"
      continue
    fi
    if [ "$(driverctl list-overrides 2>/dev/null | awk -v p="$pci" '$1 == p {print $2}')" = vfio-pci ] &&
      [ "$(basename "$(readlink -f "/sys/bus/pci/devices/$pci/driver")")" = vfio-pci ]; then
      log "port $pci already on vfio-pci"
      continue
    fi
    timeout 60 driverctl set-override "$pci" vfio-pci >/dev/null 2>&1 || die "cannot bind $pci to vfio-pci"
    log "port $pci bound to $(basename "$(readlink -f "/sys/bus/pci/devices/$pci/driver")")"
  done
fi

# --- VPP -----------------------------------------------------------------------------------
nworkers=$(python3 -c "import sys; print(sum(int(b or a)-int(a)+1 for a,_,b in (p.partition('-') for p in sys.argv[1].split(','))))" "$VPP_WORKERS")
# AF_XDP ports (ADR-0172): VPP's unit readies their kernel side before VPP starts, as the agent
# has no CAP_NET_ADMIN: an XDP program a stopped VPP left would keep the sockets from binding, and
# VPP does not bring the link up. The names are the kernel's, stable for a PCI device; networkd
# leaves the ports alone (first boot's 10-gencore-data-*.network).
if [ $xdp = 1 ]; then
  mkdir -p /etc/systemd/system/vpp.service.d
  {
    echo "# Written by install.sh: the AF_XDP data ports (ADR-0172)."
    echo "[Service]"
    for pci in "$LAN_PCI" "$WAN_PCI" ${DMZ_PCI:+"$DMZ_PCI"}; do
      # The kernel's own IPv6 (link-local address, router solicitations) would speak with VPP's MAC.
      echo "ExecStartPre=-/usr/sbin/sysctl -qw net.ipv6.conf.${port_if[$pci]}.disable_ipv6=1"
      echo "ExecStartPre=-/usr/sbin/ip link set dev ${port_if[$pci]} xdp off"
      echo "ExecStartPre=/usr/sbin/ip link set dev ${port_if[$pci]} up"
    done
  } > /etc/systemd/system/vpp.service.d/30-gencore-af-xdp.conf
else
  rm -f /etc/systemd/system/vpp.service.d/30-gencore-af-xdp.conf
fi
heap_pages=2M; buffers=65536
# DPDK gives devices virtual addresses as DMA addresses (IOVA as VA) by default, which needs an
# IOMMU at least 48 bits wide. Virtual IOMMUs are often narrower (QEMU's default and VMware's:
# 39 bits), and rte_eal_init then fails with "Cannot allocate memory": use physical addresses
# there (VPP runs as root, which PA mode needs).
iova=
for cap in /sys/class/iommu/dmar*/intel-iommu/cap; do
  [ -r "$cap" ] || continue
  mgaw=$(( ((0x$(cat "$cap") >> 16) & 0x3f) + 1 ))
  if [ "$mgaw" -lt 48 ]; then
    iova="  iova-mode pa"
    log "the IOMMU is $mgaw bits wide (under 48): the data plane uses physical DMA addresses"
    break
  fi
done
[ "$HUGEPAGES" -lt 768 ] && heap_pages=default && buffers=16384
dev() { printf '  dev %s { name %s num-rx-queues %s num-tx-queues %s }\n' "$1" "$2" "$nworkers" "$nworkers"; }
# AF_XDP ports (ADR-0172): the agent creates them; DPDK has no ports and stays off.
dpdk_plugin=enable
[ $xdp = 1 ] && dpdk_plugin=disable
plugins="  plugin default { disable }
  plugin dpdk_plugin.so { $dpdk_plugin }
  plugin af_xdp_plugin.so { enable }
  plugin tap_plugin.so { enable }
  plugin linux_cp_plugin.so { enable }
  plugin linux_nl_plugin.so { enable }
  plugin acl_plugin.so { enable }
  plugin nat_plugin.so { enable }
  plugin dhcp_plugin.so { enable }
  plugin ping_plugin.so { enable }
  plugin flowprobe_plugin.so { enable }
  plugin wireguard_plugin.so { enable }
  plugin urpf_plugin.so { enable }
  plugin policer_plugin.so { enable }
  plugin ikev2_plugin.so { enable }
  plugin ipip_plugin.so { enable }
  plugin mss_clamp_plugin.so { enable }
  plugin lacp_plugin.so { enable }
  plugin pppoe_plugin.so { enable }
  plugin det44_plugin.so { enable }
  plugin nat64_plugin.so { enable }
  plugin vrrp_plugin.so { enable }
  plugin lldp_plugin.so { enable }
  plugin npt66_plugin.so { enable }"
# Every plugin the agent drives must be here (CGNAT det44, NAT64, HA's VRRP, LLDP neighbours):
# tools/install/plugins_test.go checks it against the agent's VPP bindings.
# gfw logs denied connections (ADR-0056); gfw v2 runs on SFDP's services (ADR-0130).
[ "$gfw" = 1 ] && plugins="$plugins
  plugin sfdp_services_plugin.so { enable }
  plugin gfw_plugin.so { enable }"
[ "$gdpi" = 1 ] && plugins="$plugins
  plugin gdpi_plugin.so { enable }"
# gshape shapes the interfaces of network.shapers (ADR-0059).
[ "$gshape" = 1 ] && plugins="$plugins
  plugin gshape_plugin.so { enable }"
[ "$gsteer" = 1 ] && plugins="$plugins
  plugin gsteer_plugin.so { enable }
  plugin memif_plugin.so { enable }"
cat > /etc/vpp/startup.conf <<EOF
# Generated by the Gencore installer ($(date -u +%Y-%m-%d)). VPP owns the data ports; the
# gencore-agent programs everything else through VPP's API.
unix {
  nodaemon
  log /var/log/vpp/vpp.log
  full-coredump
  cli-listen /run/vpp/cli.sock
  gid vpp
}
api-segment { gid vpp }
socksvr { socket-name /run/vpp/api.sock }
statseg { socket-name /run/vpp/stats.sock size 128M per-node-counters on }
cpu {
  main-core $VPP_MAIN
  corelist-workers $VPP_WORKERS
}
buffers { buffers-per-numa $buffers default data-size 2048 }
memory { main-heap-size 1G main-heap-page-size $heap_pages }
$( [ $xdp = 1 ] || printf 'dpdk {\n%s\n%s\n%s\n  uio-driver vfio-pci\n%s\n}\n' "$(dev "$LAN_PCI" lan)" "$(dev "$WAN_PCI" wan)" "$( [ -n "$DMZ_PCI" ] && dev "$DMZ_PCI" dmz )" "$iova")
plugins {
$plugins
}
linux-cp { default netns dataplane lcp-sync }
# SFDP's session table for gfw v2 (ADR-0130): 2^18 sessions, about 90 MB of the main heap, taken
# only once security.firewall_engine turns v2 on.
sfdp { sessions-log2 18 }
logging { default-log-level notice default-syslog-log-level notice }
EOF
# Machine-independent files, drop-ins and unit states, shared with the GencoreOS image (ADR-0062).
[ "$firstboot" = 1 ] || "$here/static-setup.sh" "$here"
systemctl daemon-reload
systemctl stop gencore-agent 2>/dev/null || true
systemctl enable vpp >/dev/null 2>&1
# The VPP package starts vpp.service as it installs, before the hugepages and ports are set up:
# it fails at once, systemd restarts it five times in two seconds, and its start limit (5 in
# 10 s) then refused this start when the steps above took less than 10 s (lab, QA-04 on a
# VMware-like VM, 2026-12-25). Clear that count first.
systemctl reset-failed vpp 2>/dev/null || true
systemctl restart vpp
for _ in $(seq 60); do vppctl show version >/dev/null 2>&1 && break; sleep 1; done
vppctl show version >/dev/null 2>&1 || die "VPP did not start: journalctl -u vpp, /var/log/vpp/vpp.log"
# VPP's CLI answers before DPDK has created the ports (on a VM with a vIOMMU, about a second
# later): wait for them.
# The CLI's whole output first: with pipefail, `vppctl | grep -q` fails when grep exits at the
# first match and vppctl then writes into the closed pipe.
vpp_has_port() { local out; out=$(vppctl show interface 2>/dev/null) && grep -q "^$1 " <<<"$out"; }
for name in lan wan ${DMZ_PCI:+dmz}; do
  [ $xdp = 1 ] && break # the agent creates AF_XDP ports
  for _ in $(seq 60); do vpp_has_port "$name" && break; sleep 1; done
  vpp_has_port "$name" || die "VPP has no port '$name': check the PCI address and the IOMMU (dmesg | grep -i vfio)"
done
log "VPP $(vppctl show version | awk '{print $2}') owns the data ports (workers $VPP_WORKERS)"

# --- ClickHouse ----------------------------------------------------------------------------
if [ "$firstboot" = 1 ] && [ "$CLICKHOUSE" = local ] && ! command -v clickhouse-server >/dev/null; then
  warn "this image has no ClickHouse: no connection history (CLICKHOUSE=none; name a server in the answers to keep it)"
  CLICKHOUSE=none
fi
ch_url=$CLICKHOUSE
if [ "$CLICKHOUSE" = local ]; then
  ch_url=http://127.0.0.1:8123
  if ! command -v clickhouse-server >/dev/null; then
    if ls "$here"/clickhouse/debs/*.deb >/dev/null 2>&1; then
      log "installing ClickHouse from the bundle"
      apt-get install -y -qq "$here"/clickhouse/debs/*.deb >/dev/null
    else
      log "installing ClickHouse from packages.clickhouse.com (LTS)"
      curl -fsSL https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key | gpg --dearmor -o /usr/share/keyrings/clickhouse-keyring.gpg
      echo "deb [signed-by=/usr/share/keyrings/clickhouse-keyring.gpg] https://packages.clickhouse.com/deb lts main" > /etc/apt/sources.list.d/clickhouse.list
      # The version the Gencore schema is tested with (dataplane/VERSIONS-style pin).
      v=26.8.75.5
      apt-get update -qq && apt-get install -y -qq "clickhouse-common-static=$v" "clickhouse-server=$v" "clickhouse-client=$v" >/dev/null
      apt-mark hold clickhouse-common-static clickhouse-server clickhouse-client >/dev/null
    fi
  fi
  # Local only, and bounded so the data plane and Suricata keep their memory.
  mkdir -p /etc/clickhouse-server/config.d
  cat > /etc/clickhouse-server/config.d/gencore.xml <<EOF
<clickhouse>
  <listen_host>127.0.0.1</listen_host>
  <max_server_memory_usage_to_ram_ratio>$CLICKHOUSE_MEMORY_RATIO</max_server_memory_usage_to_ram_ratio>
</clickhouse>
EOF
  systemctl enable --now clickhouse-server >/dev/null 2>&1
  systemctl restart clickhouse-server
fi
if [ "$CLICKHOUSE" != none ]; then
  for _ in $(seq 60); do curl -sf "$ch_url/ping" >/dev/null && break; sleep 1; done
  curl -sf "$ch_url/ping" >/dev/null || die "ClickHouse at $ch_url does not answer"
  for f in "$here"/clickhouse/schema/*.sql; do
    # One statement per request: the HTTP interface runs a single query. Statements are split
    # as Central's migrator does (pkg/chschema): comment lines dropped, a statement ends at a
    # line ending with ';' (a ';' inside a trailing comment does not end it).
    python3 - "$f" "$ch_url" <<'EOF'
import sys, urllib.request
stmts, cur = [], []
for l in open(sys.argv[1]).read().split("\n"):
    t = l.strip()
    if t.startswith("--"):
        continue
    cur.append(l)
    if t.endswith(";"):
        stmts.append("\n".join(cur).strip()[:-1])
        cur = []
stmts.append("\n".join(cur))
for stmt in [s.strip() for s in stmts if s.strip()]:
    req = urllib.request.Request(sys.argv[2] + "/", data=stmt.encode(), method="POST")
    try:
        urllib.request.urlopen(req, timeout=60).read()
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        if "already exists" not in body:
            sys.exit("schema %s: %s" % (sys.argv[1], body[:400]))
EOF
  done
  # How long connection history is kept: flow records, the sessions built from them, and the
  # NAT log.
  for t in "flows ts $FLOW_RETENTION_DAYS" "sessions start_ts $SESSION_RETENTION_DAYS" "nat_events ts $NAT_RETENTION_DAYS"; do
    set -- $t
    curl -sf "$ch_url/" --data-binary "ALTER TABLE gencore.$1 MODIFY TTL toDateTime($2) + INTERVAL $3 DAY" >/dev/null ||
      die "cannot set the retention of gencore.$1"
  done
  log "ClickHouse ready at $ch_url (database gencore; flows kept $FLOW_RETENTION_DAYS days, sessions $SESSION_RETENTION_DAYS, NAT log $NAT_RETENTION_DAYS)"
fi

# --- the agent -----------------------------------------------------------------------------
[ "$firstboot" = 1 ] || install -m 0755 "$here/bin/gencore-agent" /usr/local/bin/gencore-agent
# Third-party notices (DOC-02); System › About shows them.
[ "$firstboot" = 1 ] || install -D -m 0644 "$here/THIRD-PARTY-NOTICES.txt" /usr/share/doc/gencore/THIRD-PARTY-NOTICES.txt
# Zeek's licence texts (its package has none; ADR-0126), when the bundle has the Zeek sensor.
if [ "$firstboot" != 1 ] && [ -d "$here/licenses/zeek" ]; then
  install -d -m 0755 /usr/share/doc/gencore/zeek && install -m 0644 "$here"/licenses/zeek/* /usr/share/doc/gencore/zeek/
fi
install -d -m 0750 "$STATE" /etc/gencore
install -d -m 0755 /var/lib/gencore/suricata/rules
[ -f /var/lib/gencore/suricata/rules/local.rules ] || : > /var/lib/gencore/suricata/rules/local.rules
renderers=false; [ "$ids" = 1 ] && renderers=true
# The management filter (ADR-0070) keeps the host's SSH reachable: its ports as sshd has them.
# No SSH server: none ([0]). sshd present but not readable: 22.
case "$MGMT_FILTER" in on|off) ;; *) die "MGMT_FILTER must be on or off, not $MGMT_FILTER" ;; esac
case "$AGENT_PRIVSEP" in on|off) ;; *) die "AGENT_PRIVSEP must be on or off, not $AGENT_PRIVSEP" ;; esac
if command -v sshd >/dev/null 2>&1; then
  ssh_ports=$(sshd -T 2>/dev/null | awk '$1 == "port" && $2 ~ /^[0-9]+$/ {print $2}
    $1 == "listenaddress" {n = split($2, a, ":"); if (a[n] ~ /^[0-9]+$/) print a[n]}' | sort -un | paste -sd, -)
  ssh_ports=${ssh_ports:-22}
else
  ssh_ports=0
fi
python3 - > /etc/gencore/agent.json <<EOF
import json
cfg = {
  "data_dir": "$STATE", "listen_addr": "127.0.0.1:9090", "log_format": "text",
  "vpp": {"api_socket": "/run/vpp/api.sock", "stats_socket": "/run/vpp/stats.sock"},
  "api": {"listen_addr": "$MGMT_LISTEN", "host_filter": "$MGMT_FILTER", "ssh_ports": [$ssh_ports]},
  "dataplane": {"enabled": True, "netns": "dataplane",
                "ports": {n: ({"host": h, "driver": "af_xdp"} if $xdp else {"device": n})
                          for n, h in [("lan", "${port_if[$LAN_PCI]:-}"), ("wan", "${port_if[$WAN_PCI]:-}")]
                          + ([("dmz", "${port_if[${DMZ_PCI:-x}]:-}")] if "$DMZ_PCI" else [])},
                # Flow records leave the data plane after FLOW_ACTIVE for long connections and
                # FLOW_IDLE after the last packet: connection history lags by about that much.
                "flows": {"active": "$FLOW_ACTIVE", "passive": "$FLOW_IDLE"},
                "ips": {"transport": "tap"}},
  "renderers": {"enabled": $( [ "$renderers" = true ] && echo True || echo False ),
                "privsep": $( [ "$AGENT_PRIVSEP" = on ] && echo True || echo False ), "privd_user": "gencore-agent"},
  "telemetry": {"disabled": $( [ "$CLICKHOUSE" = none ] && echo True || echo False ),
                "clickhouse_url": "$ch_url", "eve_socket": "$STATE/eve.sock"},
  "updates": {"disabled": True},
}
print(json.dumps(cfg, indent=2))
EOF
chmod 0640 /etc/gencore/agent.json
# The admin password, before the ownership below: set-password runs as root and creates the
# agent's key-encryption key and its directory, which the agent must own.
if [ "$mode" = install ]; then
  umask 077
  printf '%s\n' "$ADMIN_PASSWORD" > /etc/gencore/admin.password
  gencore-agent set-password -config /etc/gencore/agent.json -password-file /etc/gencore/admin.password admin >/dev/null
  rm -f /etc/gencore/admin.password
  umask 022
fi
# The agent's own user (OS-06 B4, ADR-0165; static-setup.sh creates it) owns its data in either
# mode, so switching AGENT_PRIVSEP needs nothing else. On an upgrade from a release whose agent
# ran as root this takes over what root created; only files not yet the user's are touched.
chgrp gencore-agent /etc/gencore /etc/gencore/agent.json
own() { find "$@" \( ! -user gencore-agent -o ! -group gencore-agent \) -exec chown -h gencore-agent:gencore-agent {} + 2>/dev/null || true; }
own "$STATE"
own /var/lib/gencore/suricata/rules ! -name local.rules
[ -d /var/lib/unbound/rpz ] && find /var/lib/unbound/rpz ! -user gencore-agent -exec chown -h gencore-agent {} + 2>/dev/null
dropin=/etc/systemd/system/gencore-agent.service.d/20-privsep.conf
if [ "$AGENT_PRIVSEP" = on ]; then
  install -D -m 0644 "$here/units/gencore-agent-privsep.conf" "$dropin"
  groups=
  for g in vpp gencore-portal systemd-journal adm tss; do getent group "$g" >/dev/null && groups="$groups $g"; done
  printf 'SupplementaryGroups=%s\n' "${groups# }" >> "$dropin"
else
  rm -f "$dropin"
fi
# Packet capture writer: drains gdpi's capture rings into pcapng files (ADR-0060). Idle until a
# rule has a capture profile.
# Country data (DB-IP Lite, CC BY 4.0) for country address objects and flow enrichment;
# refreshed monthly. Without Internet access the installation continues without it.
systemctl daemon-reload
systemctl enable --now gencore-geoip-update.timer >/dev/null 2>&1
if [ ! -s /var/lib/gencore/geoip/dbip-country-lite.csv.gz ]; then
  if timeout 120 gencore-agent geoip-update >/dev/null 2>&1; then
    log "GeoIP data installed (country objects available)"
  else
    warn "could not download the GeoIP data now (no Internet?); the monthly timer retries"
  fi
fi
systemctl enable gencore-agent >/dev/null 2>&1
# The bundle's package enabled Suricata; the image keeps it off until its first boot (ADR-0063).
[ "$firstboot" = 1 ] && [ "$ids" = 1 ] && systemctl enable gencore-suricata >/dev/null 2>&1
systemctl enable gencore-capd gencore-privd >/dev/null 2>&1
# privd idles until renderers.privsep is on (ADR-0158): a failure is reported, not fatal.
systemctl restart gencore-privd || warn "gencore-privd did not start: journalctl -u gencore-privd"
systemctl restart gencore-agent gencore-capd
for _ in $(seq 60); do curl -sf http://127.0.0.1:9090/healthz >/dev/null && break; sleep 1; done
curl -sf http://127.0.0.1:9090/healthz >/dev/null || die "the agent is not healthy: journalctl -u gencore-agent"
port=${MGMT_LISTEN##*:}

# --- upgrade gate: the new release must become ready (ADR-0052) ----------------------------
if [ "$mode" = upgrade ]; then
  log "waiting for the appliance to become ready (VPP, configuration, data plane, inspection, telemetry)"
  # Ready means ready five checks in a row (10 s): the agent is still starting services when
  # it first answers.
  ready=0 streak=0
  for _ in $(seq 150); do
    if curl -sf http://127.0.0.1:9090/readyz >/dev/null; then streak=$((streak + 1)); else streak=0; fi
    [ "$streak" -ge 5 ] && { ready=1; break; }
    sleep 2
  done
  [ "${GENCORE_UPGRADE_FAIL_GATE:-}" = 1 ] && { warn "GENCORE_UPGRADE_FAIL_GATE=1: failing the gate on purpose (rollback test)"; ready=0; }
  [ "$ready" = 1 ] || die "$new_version did not become ready: $(curl -s http://127.0.0.1:9090/readyz | tr -d '\n' | cut -c1-400)"
  trap - EXIT
  log "upgraded to $new_version; the configuration of $old_version is running unchanged (snapshot: $snap)"
fi

# --- initial configuration (only over the factory configuration) ---------------------------
API="https://127.0.0.1:$port"
if [ "$mode" = install ]; then
tok=$(curl -skf -H 'Content-Type: application/json' -d "$(python3 -c 'import json,sys; print(json.dumps({"username":"admin","password":sys.argv[1]}))' "$ADMIN_PASSWORD")" \
  "$API/api/v1/auth/login" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])') || die "cannot log in to the agent API"
call() { curl -sk -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' "$@"; }
kind=$(call "$API/api/v1/config/status" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("running",{}).get("kind",""), d.get("running",{}).get("n",0))')
if [ "${kind%% *}" != seed ] && [ "${kind%% *}" != reset ]; then
  log "the appliance already has a configuration (version ${kind##* }): not overwritten"
else
  doc=$(python3 - <<EOF
import json
lan, wan, gw = "$LAN_ADDRESS", "$WAN_ADDRESS", "${WAN_GATEWAY:-}"
dmz_pci, dmz = "$DMZ_PCI", "$DMZ_ADDRESS"
ids, ips_mode, et = "$ids" == "1", "$IPS_MODE", "$ET_OPEN" == "yes"
ifaces = [{"name": "lan", "description": "LAN", "addresses": [lan]}]
w = {"name": "wan", "description": "Internet"}
if wan == "dhcp":
    w["dhcp_client"] = True
else:
    w["addresses"] = [wan]
ifaces.append(w)
zones = [{"name": "lan", "interfaces": ["lan"]}, {"name": "wan", "interfaces": ["wan"]}]
if dmz_pci:
    ifaces.append({"name": "dmz", "description": "DMZ", "addresses": [dmz]})
    zones.append({"name": "dmz", "interfaces": ["dmz"]})
inspect = ids and ips_mode != "off"
rule = {"id": "0f0e0d0c-0b0a-4908-8706-050403020101", "name": "LAN to Internet", "enabled": True,
        "from": ["lan"], "to": ["wan"], "action": "allow"}
if inspect:
    rule["ips_profile"] = "default"
security = {"dpi": {}}
if inspect:
    security["ips_profiles"] = [{"name": "default", "mode": ips_mode, **({"drop_on_severity": 1} if ips_mode == "ips" else {})}]
    if et:
        security["feeds"] = [{"name": "et-open", "type": "suricata-rules",
                              "url": "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"}]
print(json.dumps({
  "schema_version": 1,
  "system": {"hostname": "$HOSTNAME_FW", "timezone": "$TIMEZONE", "ntp": {"servers": "$NTP_SERVERS".split()},
             "dns_client": {"servers": "$DNS_SERVERS".split()} if "$DNS_SERVERS" else {},
             "api": {"https_port": int("$port")}, "logging": {},
             "admin_users": [{"name": "admin", "role": "admin", "password_hash": "secret://admin-password"}]},
  "network": {"interfaces": ifaces,
              "static_routes": [{"prefix": "0.0.0.0/0", "next_hop": gw, "description": "default route"}] if gw else [],
              "routing": {}, "dhcp": {}, "dns": {}},
  "policy": {"schema_version": 1, "zones": zones,
             "rules": [rule],
             "nat_rules": [{"id": "0f0e0d0c-0b0a-4908-8706-050403020102", "name": "LAN to Internet (masquerade)", "enabled": True,
                            "type": "snat", "match": {"from_zone": "lan", "to_zone": "wan"}, "translate": {"interface": "wan"}}],
             "defaults": {"inter_zone_action": "deny"}},
  "vpn": {}, "ha": {"mode": "standalone"},
  "security": security,
  "telemetry": {"flows": {}, "central": {},
                "retention": {"flows_days": int("$FLOW_RETENTION_DAYS"), "alerts_days": 90, "captures_days": 7}},
}))
EOF
)
  out=$(call -X PUT --data "$doc" -w '\n%{http_code}' "$API/api/v1/config/candidate")
  [ "${out##*$'\n'}" = 200 ] || die "the initial configuration was refused: ${out%$'\n'*}"
  out=$(call -X POST --data '{"message":"installer: initial network and policy"}' -w '\n%{http_code}' "$API/api/v1/config/commit")
  [ "${out##*$'\n'}" = 200 ] || die "committing the initial configuration failed: ${out%$'\n'*}"
  log "initial configuration committed: lan $LAN_ADDRESS, wan $WAN_ADDRESS, LAN to Internet allowed with NAT"
fi
if [ "$temp_password" = 1 ]; then
  # The temporary password goes: the web UI's first login chooses the admin password.
  call -X POST "$API/api/v1/auth/logout" >/dev/null || true
  gencore-agent set-password -config /etc/gencore/agent.json -clear admin >/dev/null ||
    die "cannot remove the temporary admin password"
  own "$STATE" # set-password ran as root
  log "no admin password in the answers: the web UI asks for one at the first login"
fi
fi

# --- what an upgrade or a rollback needs later (ADR-0052) ----------------------------------
# The settings, without the admin password, for the next upgrade.
umask 077
{
  echo "# Settings of the Gencore installation ($new_version, $(date -u +%Y-%m-%d)); used by install.sh --upgrade."
  for v in HOSTNAME_FW TIMEZONE DNS_SERVERS NTP_SERVERS MGMT_LISTEN MGMT_FILTER CLICKHOUSE CLICKHOUSE_MEMORY_RATIO IPS_MODE ET_OPEN \
    FLOW_RETENTION_DAYS SESSION_RETENTION_DAYS NAT_RETENTION_DAYS FLOW_ACTIVE FLOW_IDLE HUGEPAGES VPP_WORKERS CPU_ISOLATION \
    LAN_PCI WAN_PCI DMZ_PCI LAN_ADDRESS WAN_ADDRESS WAN_GATEWAY DMZ_ADDRESS PORT_DRIVER; do
    printf '%s=%q\n' "$v" "${!v}"
  done
} > "$SETTINGS.tmp" && mv -f "$SETTINGS.tmp" "$SETTINGS"
umask 022
# The installed release's packages and agent, so the next upgrade's snapshot holds them and its
# rollback can reinstall them (hard links: the snapshot keeps them after this directory goes).
# GencoreOS updates whole slots (RAUC, ADR-0062 §5): no release copy, no gencore-rollback.
if [ "$firstboot" = 0 ]; then
rel=/var/lib/gencore/releases/$new_version
if [ ! -d "$rel/debs" ]; then
  install -d "$rel/debs.tmp"
  cp "${debs[@]}" "$rel/debs.tmp/"
  cp "$here/bin/gencore-agent" "$rel/"
  mv "$rel/debs.tmp" "$rel/debs"
fi
for r in /var/lib/gencore/releases/*/; do
  [ "${r%/}" = "$rel" ] || rm -rf "${r:?}"
done
install -m 0755 "$here/gencore-rollback" /usr/local/sbin/gencore-rollback
# The next upgrade is checked against the release keys this bundle carries (ADR-0071).
install -m 0755 "$here/gencore-upgrade" /usr/local/sbin/gencore-upgrade
install -D -m 0644 "$here/release-signers" /usr/share/gencore/release-signers
fi

mgmt_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}' | head -1 || true)
echo
log "done. Web UI: https://${mgmt_ip:-<management-address>}:${port}/  (user admin)"
log "the certificate is self-signed until you install your own (see the guide, section 4.2)"
if [ "$reboot_needed" = 1 ]; then
  # Debian's marker for "a reboot is required" (needrestart, unattended-upgrades, the lab tests).
  echo "*** System restart required (Gencore: kernel command line) ***" > /run/reboot-required
  warn "reboot now to activate the kernel settings (IOMMU, CPU isolation): sudo reboot"
fi
exit 0
