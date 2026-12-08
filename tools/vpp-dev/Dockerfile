# Development-only VPP image (tools/vpp-dev/vpp-dev.sh); not the GencoreOS data plane.
FROM debian:trixie-slim
COPY *.deb /tmp/debs/
# The vpp postinst applies hugepage sysctls, which a container build may not set.
RUN apt-get update && apt-get install -y --no-install-recommends procps iproute2 iputils-ping netcat-openbsd curl iperf3 tcpdump openssl ethtool ppp pppoe wireguard-tools \
 && dpkg-divert --local --rename --add /usr/sbin/sysctl && ln -s /bin/true /usr/sbin/sysctl \
 && apt-get install -y --no-install-recommends /tmp/debs/*.deb \
 && rm /usr/sbin/sysctl && dpkg-divert --local --rename --remove /usr/sbin/sysctl \
 && rm -rf /var/lib/apt/lists/* /tmp/debs
COPY startup.conf /etc/vpp/startup.conf
CMD ["/usr/bin/vpp", "-c", "/etc/vpp/startup.conf"]
