# gdpi: nDPI in the VPP graph (ADR-0005). libndpi is linked dynamically (LGPL-3.0, ADR-0031).
pkg_check_modules(NDPI REQUIRED libndpi=5.0.0)

add_vpp_plugin(gdpi
  SOURCES gdpi.c node.c export.c gdpi_api.c policy.c qos.c capture.c clients.c wan.c urlcat.c
          flow6.c custom.c
  API_FILES gdpi.api
  LINK_LIBRARIES ${NDPI_LINK_LIBRARIES}
  COMPONENT gencore-vpp-plugin-gdpi
)
target_include_directories(gdpi_plugin PRIVATE ${NDPI_INCLUDE_DIRS})
# The ACL plugin's exported matcher (acl/exports.h, ADR-0034) is installed by vpp-dev under
# vpp_plugins/.
target_include_directories(gdpi_plugin PRIVATE ${VPP_INCLUDE_DIR}/vpp_plugins)
