# gsteer: inline IPS steering to Suricata (ADR-0004, ADR-0035).
add_vpp_plugin(gsteer
  SOURCES gsteer.c node.c gsteer_api.c
  API_FILES gsteer.api
  COMPONENT gencore-vpp-plugin-gsteer
)
