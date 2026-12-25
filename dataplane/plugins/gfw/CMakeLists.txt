# gfw: the Gencore firewall plugin (ADR-0003). Stage 1: logging of denied connections from the
# ACL plugin's drops (ADR-0056). gfw v2 (v2.c): zone-pair sessions on SFDP (ADR-0130).
add_vpp_plugin(gfw
  SOURCES gfw.c node.c export.c gfw_api.c v2.c
  API_FILES gfw.api
  COMPONENT gencore-vpp-plugin-gfw
)
# The ACL plugin's exported matcher (acl/exports.h) is installed by vpp-dev under vpp_plugins/.
target_include_directories(gfw_plugin PRIVATE ${VPP_INCLUDE_DIR}/vpp_plugins)
