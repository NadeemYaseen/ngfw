# gdpi: nDPI in the VPP graph (ADR-0005). libndpi is linked dynamically (LGPL-3.0): nDPI 6.0's
# LGPL core, without the dual-licensed TLS/QUIC/DNS/DHCP dissectors (ADR-0137).
pkg_check_modules(NDPI REQUIRED libndpi=6.0.0)
# Gencore's metadata extractors (ADR-0128) use OpenSSL's libcrypto (Apache-2.0) for the QUIC
# Initial keys, AES-GCM and SHA-256, linked dynamically like VPP's own crypto_openssl plugin.
pkg_check_modules(CRYPTO REQUIRED libcrypto>=3.0)

add_vpp_plugin(gdpi
  SOURCES gdpi.c node.c export.c gdpi_api.c policy.c qos.c capture.c clients.c wan.c urlcat.c
          flow6.c custom.c meta.c appid.c
  API_FILES gdpi.api
  LINK_LIBRARIES ${NDPI_LINK_LIBRARIES} ${CRYPTO_LINK_LIBRARIES}
  COMPONENT gencore-vpp-plugin-gdpi
)
target_include_directories(gdpi_plugin PRIVATE ${NDPI_INCLUDE_DIRS} ${CRYPTO_INCLUDE_DIRS})
# The ACL plugin's exported matcher (acl/exports.h, ADR-0034) is installed by vpp-dev under
# vpp_plugins/.
target_include_directories(gdpi_plugin PRIVATE ${VPP_INCLUDE_DIR}/vpp_plugins)
