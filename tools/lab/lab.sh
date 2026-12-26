#!/usr/bin/env bash
# Gencore NGFW virtual lab on KVM/libvirt (task INF-03).
#
#   tools/lab/lab.sh up [--with-trex]   define networks, build disks + cloud-init seeds, start VMs, wait for SSH
#   tools/lab/lab.sh provision          install + configure VPP on the appliance (tools/lab/provision/appliance.sh)
#   tools/lab/lab.sh agent              hand VPP to gencore-agent and commit the lab policy via its API (provision/agent.sh);
#                                       IPS_TRANSPORT=memif inspects over memif with DPDK Suricata (IDS-03)
#   tools/lab/lab.sh test               run tools/lab/smoke-test.sh
#   tools/lab/lab.sh chaos <install.conf> [case ...]
#                                       chaos tests of the installed appliance (tests/chaos, QA-05);
#                                       on the lab host, from a copy of tests/chaos in ./chaos
#   tools/lab/lab.sh status             show domains, networks, addresses
#   tools/lab/lab.sh ssh <vm> [cmd]     ssh into client|appliance|server|trex over the mgmt network
#   tools/lab/lab.sh console <vm>       serial console (exit with Ctrl+])
#   tools/lab/lab.sh down [--purge]     destroy + undefine VMs (and networks/disks with --purge)
#
# Requirements on the host: libvirt (virsh), qemu-system-x86_64, qemu-img, genisoimage|mkisofs|xorriso,
# curl, sha512sum, ssh; the invoking user in the libvirt group; 2 MiB hugepages reserved for the
# appliance (and trex): e.g. `sudo sysctl vm.nr_hugepages=6144` for 8 GB appliance + 4 GB trex.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck disable=SC1091
source "$here/lab.env"
[ -f "$here/lab.env.local" ] && source "$here/lab.env.local"
export LIBVIRT_DEFAULT_URI="$LIBVIRT_URI"

VMS=(client appliance server)
[ "${WITH_TREX}" = "1" ] && VMS+=(trex)
# LAB_HA=1: a second appliance, the other node of an HA pair (tools/lab/ha-failover.sh)
[ "${LAB_HA:-0}" = "1" ] && VMS+=(appliance2)

log()  { printf '\e[1;34m[lab]\e[0m %s\n' "$*" >&2; }
die()  { printf '\e[1;31m[lab] ERROR:\e[0m %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing command: $1 ($2)"; }

vm_name() { echo "${LAB_PREFIX}-$1"; }
# Deterministic MACs: MAC_BASE:<vm idx>:<nic idx>
vm_idx()  { case "$1" in client) echo 01;; appliance) echo 02;; server) echo 03;; trex) echo 04;; appliance2) echo 05;; *) die "unknown vm $1";; esac; }
mac()     { echo "${MAC_BASE}:$(vm_idx "$1"):0$2"; }
var()     { local n="$1"; echo "${!n:-}"; }

check_prereqs() {
  need virsh libvirt-clients; need qemu-img qemu-utils; need curl curl; need sha512sum coreutils; need ssh openssh-client
  if   command -v genisoimage >/dev/null; then ISO_TOOL=genisoimage
  elif command -v mkisofs     >/dev/null; then ISO_TOOL=mkisofs
  elif command -v xorriso     >/dev/null; then ISO_TOOL=xorriso
  else die "need genisoimage, mkisofs or xorriso for cloud-init seeds"; fi
  [ -r "$SSH_PUBKEY_FILE" ] || die "SSH public key not found: $SSH_PUBKEY_FILE (set SSH_PUBKEY_FILE)"
  virsh uri >/dev/null 2>&1 || die "cannot talk to libvirt at $LIBVIRT_URI (is the user in the libvirt group?)"
  mkdir -p "$LAB_DIR"/{base,disks,seeds,domains}
}

check_hugepages() {
  local need_mb=$APPLIANCE_MEM_MB free_kb
  [ "$WITH_TREX" = "1" ] && need_mb=$((need_mb + TREX_MEM_MB))
  free_kb=$(awk '/HugePages_Free/ {print $2 * 2048}' /proc/meminfo 2>/dev/null || echo 0)
  if [ "$((free_kb / 1024))" -lt "$need_mb" ]; then
    log "WARNING: only $((free_kb / 1024)) MB of free 2 MiB hugepages, appliance/trex need ${need_mb} MB."
    log "         reserve with: sudo sysctl vm.nr_hugepages=$(( (need_mb + 512) / 2 ))"
  fi
}

ensure_networks() {
  local n f
  for n in mgmt lan wan; do
    f="$here/networks/$n.xml"
    if ! virsh net-info "gencore-$n" >/dev/null 2>&1; then
      log "defining network gencore-$n"; virsh net-define "$f" >/dev/null
    fi
    # Capture first: with pipefail, grep -q closing the pipe early makes virsh fail (SIGPIPE).
    local info; info=$(virsh net-info "gencore-$n")
    grep -q 'Active:.*yes' <<<"$info" || virsh net-start "gencore-$n" >/dev/null
    virsh net-autostart "gencore-$n" >/dev/null 2>&1 || true
  done
}

fetch_base() {
  local img="$LAB_DIR/base/$(basename "$BASE_IMAGE_URL")" sums="$LAB_DIR/base/SHA512SUMS"
  BASE_IMG="$img"
  if [ -f "$img.verified" ]; then return; fi
  log "downloading base image $(basename "$img")"
  curl -fL --retry 3 -C - -o "$img" "$BASE_IMAGE_URL"
  curl -fL --retry 3 -o "$sums" "$BASE_SUMS_URL"
  local expected actual
  expected=$(awk -v f="$(basename "$img")" '$2 == f {print $1}' "$sums")
  [ -n "$expected" ] || die "no checksum for $(basename "$img") in $sums"
  actual=$(sha512sum "$img" | awk '{print $1}')
  [ "$expected" = "$actual" ] || { rm -f "$img"; die "checksum mismatch for base image; download removed"; }
  touch "$img.verified"; log "base image verified (sha512)"
}

make_disk() {
  local vm=$1 disk="$LAB_DIR/disks/$(vm_name "$vm").qcow2"
  if [ "$vm" = appliance ] && [ -n "$APPLIANCE_IMAGE" ]; then
    [ -f "$disk" ] || { log "appliance disk from $APPLIANCE_IMAGE"; qemu-img convert -O qcow2 "$APPLIANCE_IMAGE" "$disk"; qemu-img resize "$disk" "${DISK_GB}G" >/dev/null; }
  else
    [ -f "$disk" ] || qemu-img create -q -f qcow2 -b "$BASE_IMG" -F qcow2 "$disk" "${DISK_GB}G"
  fi
  echo "$disk"
}

# Per-VM cloud-init fragments
data_ifaces() {
  case "$1" in
    client) cat <<EOF
  lan:
    match: { macaddress: "$(mac client 2)" }
    set-name: lan
    addresses: [ "${IP_LAN_client}/24" ]
    routes: [ { to: 10.2.0.0/24, via: ${IP_LAN_appliance} } ]
EOF
    ;;
    server) cat <<EOF
  wan:
    match: { macaddress: "$(mac server 2)" }
    set-name: wan
    addresses: [ "${IP_WAN_server}/24" ]
    routes: [ { to: 10.1.0.0/24, via: ${IP_WAN_appliance} } ]
EOF
    ;;
    *) echo "  # lan/wan NICs are owned by DPDK (vfio-pci) on this VM";;
  esac
}
extra_packages() {
  case "$1" in
    appliance|appliance2) printf '  - linux-headers-cloud-amd64\n  - driverctl\n  - python3\n  - numactl\n';;
    trex)      printf '  - python3\n  - python3-yaml\n  - zlib1g\n  - numactl\n  - driverctl\n';;
    *) :;;
  esac
}
# hugepages_for <vm>: 2 MiB pages to reserve inside the guest: a quarter of its RAM, at most 1024
# (2 GiB). A fixed 1024 starved small appliances (3 GiB) into a reboot loop during provisioning.
hugepages_for() {
  local mb=$APPLIANCE_MEM_MB; [ "$1" = trex ] && mb=$TREX_MEM_MB
  local n=$(( mb / 4 / 2 )); [ "$n" -gt 1024 ] && n=1024
  echo "$n"
}
runcmd() {
  # LAB_PLAIN_APPLIANCE=1: the appliance is left as plain Debian (no IOMMU or hugepage kernel
  # arguments, no reboot), as a customer's machine is before the installer (fresh-install.sh).
  case "$1" in appliance|appliance2) [ -n "${LAB_PLAIN_APPLIANCE:-}" ] && return 0;; esac
  case "$1" in
    appliance|appliance2|trex) local hp; hp=$(hugepages_for "$1"); sed "s/__HUGEPAGES__/$hp/g" <<'EOF'
  - [ sh, -c, "echo 'vm.nr_hugepages = __HUGEPAGES__' > /etc/sysctl.d/80-hugepages.conf && sysctl --system" ]
  - [ sh, -c, "sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT=\"/GRUB_CMDLINE_LINUX_DEFAULT=\"intel_iommu=on iommu=pt default_hugepagesz=2M hugepagesz=2M hugepages=__HUGEPAGES__ /' /etc/default/grub && update-grub" ]
  - [ sh, -c, "echo vfio-pci > /etc/modules-load.d/vfio.conf" ]
power_state:
  mode: reboot
  condition: true
EOF
    ;;
    *) :;;
  esac
}
ip_forward() { case "$1" in appliance|appliance2) echo 1;; *) echo 0;; esac; }

make_seed() {
  local vm=$1 d="$LAB_DIR/seeds/$(vm_name "$vm")" iso="$LAB_DIR/seeds/$(vm_name "$vm").iso"
  local ipvar="IP_MGMT_$vm"
  mkdir -p "$d"
  sed -e "s|__NAME__|$(vm_name "$vm")|g" "$here/cloud-init/meta-data.tmpl" > "$d/meta-data"
  {
    sed -e "s|__MAC_MGMT__|$(mac "$vm" 1)|g" -e "s|__IP_MGMT__|${!ipvar}|g" -e '/__DATA_IFACES__/d' "$here/cloud-init/network-config.tmpl"
    data_ifaces "$vm"
  } > "$d/network-config"
  {
    sed -e "s|__NAME__|$(vm_name "$vm")|g" -e "s|__SSH_PUBKEY__|$(cat "$SSH_PUBKEY_FILE")|g" \
        -e "s|__IP_FORWARD__|$(ip_forward "$vm")|g" -e '/__RUNCMD__/d' -e '/__EXTRA_PACKAGES__/d' \
        "$here/cloud-init/user-data.tmpl" | awk -v extra="$(extra_packages "$vm")" '
          /^write_files:/ && extra != "" { print extra } { print }'
    runcmd "$vm"
  } > "$d/user-data"
  rm -f "$iso"
  case "$ISO_TOOL" in
    xorriso) xorriso -as mkisofs -quiet -o "$iso" -V cidata -J -r "$d" >/dev/null 2>&1;;
    *)       $ISO_TOOL -quiet -output "$iso" -volid cidata -joliet -rock "$d" >/dev/null 2>&1;;
  esac
  echo "$iso"
}

render_domain() {
  local vm=$1 disk=$2 seed=$3 tmpl out="$LAB_DIR/domains/$(vm_name "$vm").xml"
  case "$vm" in
    appliance|appliance2) tmpl="$here/domains/appliance.xml.tmpl"
      sed -e "s|__NAME__|$(vm_name "$vm")|g" -e "s|__MEM_MB__|$APPLIANCE_MEM_MB|g" -e "s|__VCPUS__|$APPLIANCE_VCPUS|g" \
          -e "s|__LASTCPU__|$((APPLIANCE_VCPUS - 1))|g" -e "s|__QUEUES__|$APPLIANCE_QUEUES|g" \
          -e "s|__MAC_MGMT__|$(mac "$vm" 1)|g" -e "s|__MAC_LAN__|$(mac "$vm" 2)|g" -e "s|__MAC_WAN__|$(mac "$vm" 3)|g" \
          -e "s|__EMULATOR__|$EMULATOR|g" -e "s|__DISK__|$disk|g" -e "s|__SEED__|$seed|g" "$tmpl" > "$out"
      # LAB_VMWARE=1: the appliance as the customer's VMware VM is (QA-04): VMXNET3 ports and a
      # virtual IOMMU 39 bits wide (VMware's, narrower than DPDK's IOVA-as-VA needs). The vhost
      # driver options are virtio's. QEMU's VMXNET3 is a conventional PCI device, which a PCIe
      # root port does not take: the ports sit on the root bus, mgmt 00:10.0, lan 00:11.0 and
      # wan 00:12.0 (the install.conf names these).
      if [ -n "${LAB_VMWARE:-}" ]; then
        sed -i -e "s|aw_bits='48'|aw_bits='39'|" -e "s|<model type='virtio'/>|<model type='vmxnet3'/>|" \
            -e "/<driver name='vhost'/d" \
            -e "s|bus='0x01' slot='0x00'|bus='0x00' slot='0x10'|" -e "s|bus='0x02' slot='0x00'|bus='0x00' slot='0x11'|" \
            -e "s|bus='0x03' slot='0x00'|bus='0x00' slot='0x12'|" "$out"
      fi;;
    trex) tmpl="$here/domains/trex.xml.tmpl"
      sed -e "s|__NAME__|$(vm_name "$vm")|g" -e "s|__MEM_MB__|$TREX_MEM_MB|g" -e "s|__VCPUS__|$TREX_VCPUS|g" \
          -e "s|__QUEUES__|$APPLIANCE_QUEUES|g" \
          -e "s|__MAC_MGMT__|$(mac "$vm" 1)|g" -e "s|__MAC_LAN__|$(mac "$vm" 2)|g" -e "s|__MAC_WAN__|$(mac "$vm" 3)|g" \
          -e "s|__EMULATOR__|$EMULATOR|g" -e "s|__DISK__|$disk|g" -e "s|__SEED__|$seed|g" "$tmpl" > "$out";;
    client|server) tmpl="$here/domains/host.xml.tmpl"
      local net; [ "$vm" = client ] && net=gencore-lan || net=gencore-wan
      sed -e "s|__NAME__|$(vm_name "$vm")|g" -e "s|__MEM_MB__|$HOST_MEM_MB|g" -e "s|__VCPUS__|$HOST_VCPUS|g" \
          -e "s|__MAC_MGMT__|$(mac "$vm" 1)|g" -e "s|__MAC_DATA__|$(mac "$vm" 2)|g" -e "s|__DATA_NET__|$net|g" \
          -e "s|__EMULATOR__|$EMULATOR|g" -e "s|__DISK__|$disk|g" -e "s|__SEED__|$seed|g" "$tmpl" > "$out";;
  esac
  echo "$out"
}

wait_ssh() {
  # Separate statements: one `local` expands every word before assigning any.
  local vm=$1 ipvar="IP_MGMT_$1" i
  local ip="${!ipvar}"
  log "waiting for ssh on $vm ($ip)"
  for i in $(seq 1 180); do
    # shellcheck disable=SC2086
    if ssh $SSH_OPTS "gencore@$ip" true 2>/dev/null; then log "$vm is up"; return 0; fi
    sleep 2
  done
  die "timeout waiting for ssh on $vm ($ip); try: $0 console $vm"
}

cmd_up() {
  check_prereqs; check_hugepages; ensure_networks; fetch_base
  local vm disk seed xml
  for vm in "${VMS[@]}"; do
    if virsh dominfo "$(vm_name "$vm")" >/dev/null 2>&1; then
      grep -q running <<<"$(virsh domstate "$(vm_name "$vm")")" || virsh start "$(vm_name "$vm")" >/dev/null
      log "$vm already defined"; continue
    fi
    disk=$(make_disk "$vm"); seed=$(make_seed "$vm"); xml=$(render_domain "$vm" "$disk" "$seed")
    log "defining and starting $vm"; virsh define "$xml" >/dev/null; virsh start "$(vm_name "$vm")" >/dev/null
  done
  for vm in "${VMS[@]}"; do wait_ssh "$vm"; done
  # appliance/trex reboot once after cloud-init (IOMMU kernel args); wait for them to come back
  for vm in "${VMS[@]}"; do
    case "$vm" in appliance|appliance2|trex) sleep 20; wait_ssh "$vm";; esac
  done
  cmd_status
}

cmd_provision() {
  local ip="$IP_MGMT_appliance" debs="$repo/dataplane/out" i
  # cloud-init ends with a reboot (power_state) to apply the IOMMU/hugepage kernel arguments, and
  # that reboot can land after `cloud-init status` reports done. Provisioning during it is killed
  # mid-install, so wait until the appliance runs with those arguments.
  log "waiting for the appliance's post-cloud-init reboot"
  for i in $(seq 1 150); do
    # shellcheck disable=SC2086
    ssh $SSH_OPTS "gencore@$ip" 'grep -q hugepages= /proc/cmdline && cloud-init status 2>/dev/null | grep -q done' 2>/dev/null && break
    sleep 2
  done
  # shellcheck disable=SC2086
  # VPP's own packages only: the gencore-* plugin packages are installed by `agent`.
  local vppdebs; vppdebs=$(ls "$debs"/*.deb 2>/dev/null | grep -v '/gencore-' || true)
  if [ -n "$vppdebs" ]; then
    log "copying $(echo "$vppdebs" | wc -l) VPP packages from dataplane/out/"
    ssh $SSH_OPTS "gencore@$ip" 'rm -rf /tmp/vpp-debs && mkdir -p /tmp/vpp-debs'
    scp $SSH_OPTS -q $vppdebs "gencore@$ip:/tmp/vpp-debs/"
  else
    log "no dataplane/out/*.deb found; provisioning will fall back to the fd.io packagecloud repo"
  fi
  scp $SSH_OPTS -q "$here/provision/appliance.sh" "gencore@$ip:/tmp/appliance.sh"
  ssh $SSH_OPTS "gencore@$ip" "sudo env IP_LAN=$IP_LAN_appliance IP_WAN=$IP_WAN_appliance NAT_POOL_ADDR=$NAT_POOL_ADDR \
      RX_QUEUES=$APPLIANCE_QUEUES bash /tmp/appliance.sh"
}

# Hand the appliance's VPP to gencore-agent and commit the lab policy through its API (AGT-03).
# The binary comes from AGENT_BIN, or is built here when Go is installed.
cmd_agent() {
  local ip="$IP_MGMT_appliance" bin=${AGENT_BIN:-}
  if [ -z "$bin" ]; then
    local go; go=$(command -v go || echo "$HOME/.local/go/bin/go")
    [ -x "$go" ] || die "no Go toolchain: build agent/cmd/gencore-agent for linux/amd64 and set AGENT_BIN"
    bin=$(mktemp -d)/gencore-agent
    log "building gencore-agent"
    (cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go" build -o "$bin" ./agent/cmd/gencore-agent)
  fi
  [ -f "$bin" ] || die "AGENT_BIN $bin not found"
  # shellcheck disable=SC2086
  scp $SSH_OPTS -q "$bin" "gencore@$ip:/tmp/gencore-agent"
  # shellcheck disable=SC2086
  scp $SSH_OPTS -q "$here/provision/agent.sh" "gencore@$ip:/tmp/agent.sh"
  # Optional: the DPI plugin and the IDS engine, when built (dataplane/scripts/build-plugins.sh,
  # engines/suricata/build.sh). The lab IDS uses the demo signatures.
  local pkgs; pkgs=$(ls "$repo"/dataplane/out/gencore-*.deb "$repo"/engines/out/gencore-*.deb 2>/dev/null || true)
  # shellcheck disable=SC2086
  ssh $SSH_OPTS "gencore@$ip" 'rm -rf /tmp/gencore-debs && mkdir -p /tmp/gencore-debs'
  if [ -n "$pkgs" ]; then
    log "copying $(echo "$pkgs" | wc -l) Gencore packages (DPI plugin, IDS engine)"
    # shellcheck disable=SC2086
    scp $SSH_OPTS -q $pkgs "gencore@$ip:/tmp/gencore-debs/"
    # shellcheck disable=SC2086
    scp $SSH_OPTS -q "$repo/tools/demo/demo.rules" "gencore@$ip:/tmp/gencore-lab.rules"
  fi
  # shellcheck disable=SC2086
  ssh $SSH_OPTS "gencore@$ip" "chmod +x /tmp/gencore-agent && sudo env IP_LAN=$IP_LAN_appliance IP_WAN=$IP_WAN_appliance IPS_TRANSPORT=${IPS_TRANSPORT:-tap} bash /tmp/agent.sh"
}

cmd_test() { exec "$here/smoke-test.sh"; }

# The chaos suite (QA-05): tests/chaos in the repo, or ./chaos next to this script on the lab
# host (tar -C tests/chaos -cf - . | ssh <lab host> 'tar -C /root/lab-smoke/chaos -xf -').
cmd_chaos() {
  local s
  for s in "$here/chaos/chaos.sh" "$repo/tests/chaos/chaos.sh"; do
    [ -x "$s" ] && LAB_TOOLS=$here exec "$s" "$@"
  done
  die "no chaos suite next to lab.sh or in tests/chaos"
}

cmd_status() {
  echo "== domains"; virsh list --all | grep -E "${LAB_PREFIX}-|Id" || true
  echo "== networks"; virsh net-list --all | grep -E 'gencore-|Name' || true
  echo "== mgmt addresses"
  local vm ipvar; for vm in client appliance appliance2 server trex; do ipvar="IP_MGMT_$vm"; printf '  %-10s %s\n' "$vm" "${!ipvar}"; done
}

cmd_ssh() {
  local vm=${1:-}; [ -n "$vm" ] || die "usage: $0 ssh <client|appliance|appliance2|server|trex> [command]"; shift || true
  local ipvar="IP_MGMT_$vm"; [ -n "${!ipvar:-}" ] || die "unknown vm $vm"
  # shellcheck disable=SC2086
  exec ssh $SSH_OPTS "gencore@${!ipvar}" "$@"
}

cmd_console() { local vm=${1:-}; [ -n "$vm" ] || die "usage: $0 console <vm>"; exec virsh console "$(vm_name "$vm")"; }

cmd_down() {
  local purge=0; [ "${1:-}" = "--purge" ] && purge=1
  local vm
  for vm in client appliance appliance2 server trex; do
    if virsh dominfo "$(vm_name "$vm")" >/dev/null 2>&1; then
      log "removing $vm"
      virsh destroy "$(vm_name "$vm")" >/dev/null 2>&1 || true
      virsh undefine "$(vm_name "$vm")" >/dev/null
    fi
  done
  if [ "$purge" = 1 ]; then
    for n in mgmt lan wan; do
      virsh net-destroy "gencore-$n" >/dev/null 2>&1 || true
      virsh net-undefine "gencore-$n" >/dev/null 2>&1 || true
    done
    rm -rf "$LAB_DIR/disks" "$LAB_DIR/seeds" "$LAB_DIR/domains"
    log "purged networks, disks and seeds (base image cache kept in $LAB_DIR/base)"
  fi
}

main() {
  local cmd=${1:-help}; shift || true
  case "$cmd" in
    up)        [ "${1:-}" = "--with-trex" ] && { WITH_TREX=1; VMS+=(trex); }; cmd_up;;
    provision) cmd_provision;;
    agent)     cmd_agent;;
    test)      cmd_test;;
    chaos)     cmd_chaos "$@";;
    status)    cmd_status;;
    ssh)       cmd_ssh "$@";;
    console)   cmd_console "$@";;
    down)      cmd_down "$@";;
    *)         sed -n '2,15p' "$0"; exit 1;;
  esac
}
main "$@"
