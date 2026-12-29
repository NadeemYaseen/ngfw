# Routing interop for the live tests (QA-03, ADR-0178). Test only, not shipped.
# - FRR (the appliance's routing suite, as Debian ships it) runs the configuration the agent
#   renders, inside the dev VPP's data-plane namespace, as on the appliance.
# - BIRD 2 is the peer: a BGP, OSPF and BFD implementation independent of FRR.
# Both are GPL-2.0 programs run as separate processes; nothing links against them.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends frr bird2 iproute2 iputils-ping procps util-linux \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
