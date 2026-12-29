# IPsec interop peer for the live tests (QA-03, ADR-0178): Libreswan, an IKEv2 implementation
# independent of the appliance's strongSwan, with ESP in the Linux kernel. Test only, not shipped
# (GPL-2.0, its own process and container). The test wires a veth into the container's network
# namespace; nothing else is networked.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libreswan iproute2 iputils-ping ethtool netcat-openbsd procps \
 && rm -rf /var/lib/apt/lists/* \
 && ipsec initnss >/dev/null
CMD ["sleep", "infinity"]
