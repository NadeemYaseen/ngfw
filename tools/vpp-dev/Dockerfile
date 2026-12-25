# Development-only VPP image (tools/vpp-dev/vpp-dev.sh); not the GencoreOS data plane.
# strongSwan (charon-systemd, swanctl, EAP-MSCHAPv2) is for the IPsec live tests (ADR-0077).
# Kea DHCPv6 and dhcpcd (client) are for the DHCPv6 live test (ADR-0078); Kea DHCPv4 is the
# server behind the DHCP relay in its live test (ADR-0133).
# OpenVPN and nftables are for the OpenVPN live test (ADR-0113).
FROM debian:trixie-slim
COPY *.deb /tmp/debs/
# The vpp postinst applies hugepage sysctls, which a container build may not set.
RUN apt-get update && apt-get install -y --no-install-recommends procps iproute2 iputils-ping netcat-openbsd curl iperf3 tcpdump openssl ethtool ppp pppoe wireguard-tools \
    charon-systemd strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins kea-dhcp6-server kea-dhcp4-server dhcpcd-base snmpd snmp openvpn nftables \
 && dpkg-divert --local --rename --add /usr/sbin/sysctl && ln -s /bin/true /usr/sbin/sysctl \
 && apt-get install -y --no-install-recommends /tmp/debs/*.deb \
 && rm /usr/sbin/sysctl && dpkg-divert --local --rename --remove /usr/sbin/sysctl \
 && rm -rf /var/lib/apt/lists/* /tmp/debs
COPY startup.conf /etc/vpp/startup.conf
CMD ["/usr/bin/vpp", "-c", "/etc/vpp/startup.conf"]
