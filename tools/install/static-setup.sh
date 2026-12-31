#!/usr/bin/env bash
# The appliance's machine-independent setup (ADR-0062): files, drop-ins and unit states that are
# the same on every machine. Run by install.sh on the customer's Debian (software edition) and by
# the GencoreOS image build (OS-01), so both editions are set up by the same steps.
#
#   static-setup.sh <dir with units/, pppoe-hook, pppoe-server-hook and radius-dictionary> [--offline]
#
# --offline: in an image build (no running systemd): units are enabled or disabled, not started
# or stopped. Directories under /var are declared in tmpfiles.d (the image's /var is the data
# partition, empty on first boot) and also created now.
set -euo pipefail
src=${1:?usage: static-setup.sh <dir> [--offline]}
offline=0; [ "${2:-}" = --offline ] && offline=1
disable() { systemctl disable "$@" >/dev/null 2>&1 || true; [ $offline = 1 ] || systemctl stop "$@" >/dev/null 2>&1 || true; }

# --- VPP and the services in its namespace --------------------------------------------------
mkdir -p /etc/systemd/system/vpp.service.d
cat > /etc/systemd/system/vpp.service.d/10-gencore-netns.conf <<'EOF'
[Service]
# The data plane is the last process the OOM killer picks (ADR-0058).
OOMScoreAdjust=-900
ExecStartPre=-/usr/bin/ip netns add dataplane
# Services in the namespace (DNS resolver, DHCP server) bind loopback addresses too.
ExecStartPre=/usr/bin/ip netns exec dataplane ip link set lo up
EOF
# The DHCP server (Kea), the DNS resolver (Unbound) and the routing daemons (FRR) serve the
# data-plane networks, so they run in the data-plane namespace where those addresses are; routes
# FRR installs there reach VPP through linux-cp. The agent writes their configuration and starts
# them only when Network > DHCP, DNS resolver or Routing is configured.
for u in kea-dhcp4-server kea-dhcp6-server unbound frr; do
  mkdir -p /etc/systemd/system/$u.service.d
  cat > /etc/systemd/system/$u.service.d/10-gencore-netns.conf <<'UNIT'
[Unit]
After=vpp.service

[Service]
NetworkNamespacePath=/run/netns/dataplane
UNIT
  # Debian's Kea units have no Restart=: a crashed DHCP server stayed down until the next commit
  # (QA-05 chaos test, 2026-12-24). Unbound's has on-failure, FRR's always (kept).
  case $u in
    kea-*|unbound) printf 'Restart=on-failure\nRestartSec=2\n' >> /etc/systemd/system/$u.service.d/10-gencore-netns.conf;;
  esac
  disable $u
done
# PPPoE WAN client (ADR-0051): pppd dials in the data-plane namespace on the control tap the agent
# creates in VPP (gc-pppoe); its hooks report the session, which the agent registers in VPP. The
# agent writes /etc/ppp/peers/gencore and starts the unit only when Network > PPPoE is configured.
install -d -m 0755 /usr/lib/gencore
install -m 0755 "$src/pppoe-hook" /usr/lib/gencore/pppoe-hook
ln -sf pppoe-hook /usr/lib/gencore/pppoe-up
ln -sf pppoe-hook /usr/lib/gencore/pppoe-down
# The agent's kernel routes in the data-plane namespace (DP-14, ADR-0026 addendum 2026-12-04).
install -d /etc/iproute2/rt_protos.d
echo '247 gencore' > /etc/iproute2/rt_protos.d/gencore.conf
cat > /etc/systemd/system/gencore-pppoe.service <<'UNIT'
[Unit]
Description=Gencore PPPoE WAN client (pppd, ADR-0051)
After=vpp.service
# pppd waits for its control tap after a VPP restart: never give up.
StartLimitIntervalSec=0

[Service]
NetworkNamespacePath=/run/netns/dataplane
ExecStart=/usr/sbin/pppd call gencore nodetach
ExecStopPost=/bin/sh -c 'rm -f /run/gencore/pppoe/*.session'
Restart=always
RestartSec=5
UNIT
disable gencore-pppoe
# PPPoE server (ADR-0092): pppoe-server answers discovery on the server's control tap (gc-pppoes)
# and starts a pppd per subscriber, which asks the agent's RADIUS service on 127.0.0.1 in the
# namespace; the hooks report each session, which the agent registers in VPP. The agent writes
# /etc/gencore/pppoe-server/ and starts the unit only when Network > PPPoE server is configured.
install -m 0755 "$src/pppoe-server-hook" /usr/lib/gencore/pppoe-server-hook
ln -sf pppoe-server-hook /usr/lib/gencore/pppoe-server-up
ln -sf pppoe-server-hook /usr/lib/gencore/pppoe-server-down
install -d -m 0755 /usr/share/gencore/pppoe
install -m 0644 "$src/radius-dictionary" /usr/share/gencore/pppoe/radius-dictionary
cat > /etc/systemd/system/gencore-pppoe-server.service <<'UNIT'
[Unit]
Description=Gencore PPPoE server (pppoe-server, ADR-0092)
After=vpp.service gencore-agent.service
StartLimitIntervalSec=0

[Service]
Type=forking
NetworkNamespacePath=/run/netns/dataplane
EnvironmentFile=/etc/gencore/pppoe-server/args
RuntimeDirectory=gencore/pppoe-server
RuntimeDirectoryPreserve=yes
PIDFile=/run/gencore/pppoe-server.pid
ExecStart=/usr/sbin/pppoe-server $PPPOE_SERVER_ARGS
# Stopping the server ends every subscriber's pppd with it.
KillMode=control-group
ExecStopPost=/bin/sh -c 'rm -f /run/gencore/pppoe-server/*.session'
Restart=always
RestartSec=5
UNIT
disable gencore-pppoe-server
# IPsec (ADR-0077): charon negotiates IKEv2 in the data-plane namespace and the agent copies the
# SAs into VPP. The agent configures charon over VICI and starts the unit when IPsec is
# configured; Debian's swanctl calls would unload the agent's connections, so they are removed.
install -d /etc/strongswan.d
install -m 0644 "$src/strongswan-gencore.conf" /etc/strongswan.d/zz-gencore.conf
mkdir -p /etc/systemd/system/strongswan.service.d
cat > /etc/systemd/system/strongswan.service.d/10-gencore-netns.conf <<'UNIT'
[Unit]
After=vpp.service

[Service]
NetworkNamespacePath=/run/netns/dataplane
ExecStartPost=
ExecReload=
Restart=always
RestartSec=2
UNIT
# The sandbox of ADR-0069 (SEC-08, ADR-0077 threat model), checked with a full IKE exchange in
# a systemd container: exposure 2.0 (Debian's unit: 9.6). Widened by: CAP_NET_ADMIN (XFRM SAs
# and netlink), CAP_NET_BIND_SERVICE (UDP 500), CAP_NET_RAW (socket-default); /run writable
# (the VICI socket and pid file); capset (charon drops its own capabilities) and @chown (it
# sets its socket's owner).
cat > /etc/systemd/system/strongswan.service.d/20-gencore-sandbox.conf <<'UNIT'
[Service]
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/run
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallFilter=capset @chown
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UNIT
disable strongswan
# FRR starts only the daemons /etc/frr/daemons enables: BGP, OSPF and BFD.
sed -i -e 's/^bgpd=no/bgpd=yes/' -e 's/^ospfd=no/ospfd=yes/' -e 's/^bfdd=no/bfdd=yes/' /etc/frr/daemons
# Debian's AppArmor profiles confine kea-dhcp4 and kea-dhcp6; the agent checks a rendered
# configuration (kea-dhcp4 -t, kea-dhcp6 -t) in its staging directory before applying it.
if [ -d /etc/apparmor.d/local ]; then
  for d in kea-dhcp4 kea-dhcp6; do
    printf '# Gencore: let the agent validate rendered configurations (%s -t)\n/tmp/gencore-render-*/** r,\n' $d \
      > /etc/apparmor.d/local/usr.sbin.$d
    [ $offline = 1 ] || apparmor_parser -r /etc/apparmor.d/usr.sbin.$d 2>/dev/null || true
  done
fi

# Read-only SNMP (ADR-0080): snmpd in the host's namespace with the agent's file only; IF-MIB
# comes from the agent over AgentX. net-snmp's own store (v3 users) lives only while the unit
# runs, so users removed from the configuration do not come back. A changed file restarts the
# unit: a reload would run as Debian-snmp, which cannot re-create the AgentX socket.
mkdir -p /etc/systemd/system/snmpd.service.d /etc/gencore/snmp
cat > /etc/systemd/system/snmpd.service.d/10-gencore.conf <<'UNIT'
[Unit]
ConditionPathExists=/etc/gencore/snmp/snmpd.conf

[Service]
Environment=SNMP_PERSISTENT_DIR=/run/gencore-snmp/persist MIBS=
RuntimeDirectory=gencore-snmp
RuntimeDirectoryMode=0755
ExecStartPre=/usr/bin/install -d -o Debian-snmp -g Debian-snmp -m 0700 /run/gencore-snmp/persist
ExecStart=
ExecStart=/usr/sbin/snmpd -LOw -u Debian-snmp -g Debian-snmp -I -smux,mteTrigger,mteTriggerConf,ifTable,ifXTable,interfaces -f -C -c /etc/gencore/snmp/snmpd.conf
ExecReload=
UNIT
disable snmpd

# --- the agent's units ----------------------------------------------------------------------
for u in gencore-agent.service gencore-capd.service gencore-geoip-update.service gencore-geoip-update.timer gencore-dp-filter.service gencore-mgmt-filter.service gencore-portal.service gencore-tlsproxy.service gencore-openvpn.service gencore-zeek.service gencore-privd.service; do
  install -m 0644 "$src/units/$u" /etc/systemd/system/$u
done
# The captive portal (ADR-0112 §4) runs as a dynamic user in this group, which alone may reach
# the agent's portal socket; the agent starts it while network access control is configured.
getent group gencore-portal >/dev/null || groupadd --system gencore-portal
disable gencore-portal
# The agent's privileged helper (OS-06 step B, ADR-0158) and the system user the agent and capd
# run as (B4, ADR-0165): not "gencore", which is the administrators' login on many installations.
# The agent uses privd only with renderers.privsep; privd idles otherwise. install.sh enables it
# with the agent. The user owns the agent's data in either mode (root reaches it too).
getent passwd gencore-agent >/dev/null ||
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin gencore-agent
# The TLS inspection proxy (ADR-0181) runs as a dynamic user in this group, which alone may reach
# the agent's proxy socket; the agent starts it while security.tls_inspection is enabled.
getent group gencore-tlsproxy >/dev/null || groupadd --system gencore-tlsproxy
disable gencore-tlsproxy
# OpenVPN (ADR-0113) runs from the agent's unit, not Debian's openvpn@/openvpn-server@ units,
# which stay disabled; the agent starts it while vpn.openvpn is configured.
disable gencore-openvpn
disable openvpn
# The optional Zeek sensor (IDS-10, ADR-0126): the agent starts it while security.zeek.enabled.
disable gencore-zeek
# capd may write only its captures directory (ADR-0069). The unit names the installer's data_dir;
# an existing configuration with another one gets a drop-in for it (upgrades keep agent.json).
# A fresh installation has no agent.json yet at this point (install.sh writes it later).
dd=
[ -r /etc/gencore/agent.json ] && dd=$(sed -n 's/.*"data_dir": *"\([^"]*\)".*/\1/p' /etc/gencore/agent.json | head -1)
rm -f /etc/systemd/system/gencore-capd.service.d/10-data-dir.conf /etc/systemd/system/gencore-suricata.service.d/10-data-dir.conf
if [ -n "$dd" ] && [ "$dd" != /var/lib/gencore-agent ]; then
  case "$dd" in
    /*[!A-Za-z0-9_./-]*|*..*) echo "static-setup: data_dir $dd not used for capd's sandbox" >&2 ;;
    /*) mkdir -p /etc/systemd/system/gencore-capd.service.d "$dd/captures"
        chmod 0700 "$dd/captures"; chown gencore-agent:gencore-agent "$dd" "$dd/captures"
        printf '[Service]\nReadWritePaths=%s/captures\n' "$dd" > /etc/systemd/system/gencore-capd.service.d/10-data-dir.conf
        # Suricata writes the agent's alert spool (SEC-08 sandbox).
        mkdir -p /etc/systemd/system/gencore-suricata.service.d "$dd/eve-alerts"
        chown gencore-agent:gencore-agent "$dd/eve-alerts"; chmod 0750 "$dd/eve-alerts"
        printf '[Service]\nReadWritePaths=-%s/eve-alerts\n' "$dd" > /etc/systemd/system/gencore-suricata.service.d/10-data-dir.conf ;;
  esac
fi
# The data-plane namespace filter (ADR-0068): loaded at boot once the agent has rendered it.
install -d -m 0755 /etc/gencore/nftables
systemctl enable gencore-dp-filter.service >/dev/null 2>&1 || true
# The host's own services (ADR-0070): loaded early at boot once the agent has rendered it.
systemctl enable gencore-mgmt-filter.service >/dev/null 2>&1 || true

# The agent's user checks rulesets with suricata -T (ADR-0165), which reads Suricata's
# classification and reference lists: public data, installed root-only by the package.
for f in /etc/suricata/classification.config /etc/suricata/reference.config; do
  [ -f "$f" ] && chmod 0644 "$f"
done

# --- management network: no name broadcasting -------------------------------------------------
# systemd-resolved answers LLMNR (port 5355) and mDNS on every link by default: a name-spoofing and
# information-leak vector on the management network, and nothing the appliance needs (SEC-04).
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > /etc/systemd/resolved.conf.d/10-gencore.conf
[ $offline = 1 ] || systemctl try-restart systemd-resolved.service >/dev/null 2>&1 || true

# --- state directories ----------------------------------------------------------------------
cat > /usr/lib/tmpfiles.d/gencore.conf <<'EOF'
# Gencore state directories (ADR-0062: on GencoreOS /var is the data partition, empty on first
# boot; on the software edition the installer creates them too).
d /var/log/vpp 0755 root root -
# The agent's user writes the category zones and the managed ruleset (ADR-0165); Unbound reads
# the zones through its group, Suricata (root) the rules.
d /var/lib/unbound/rpz 0750 gencore-agent unbound -
d /var/lib/gencore/suricata/rules 0755 gencore-agent root -
f /var/lib/gencore/suricata/rules/local.rules 0644 root root -
# Sandboxed writers can write only these, not create them (ADR-0069).
d /var/lib/gencore/geoip 0755 root root -
d /var/lib/gencore-agent 0750 gencore-agent gencore-agent -
d /var/lib/gencore-agent/captures 0700 gencore-agent gencore-agent -
# Suricata's sandbox can write it only if it exists when Suricata starts (ADR-0069).
d /var/lib/gencore-agent/eve-alerts 0750 gencore-agent gencore-agent -
# The captive portal's socket directory, which the agent's user creates its socket in.
d /run/gencore 0755 root root -
d /run/gencore/portal 0750 gencore-agent gencore-portal -
d /run/gencore/tlsproxy 0750 gencore-agent gencore-tlsproxy -
EOF
systemd-tmpfiles --create /usr/lib/tmpfiles.d/gencore.conf
