# gshape: the Gencore shaper (ADR-0059): shaping below the line rate with priority tins and
# FQ-CoDel, one owner thread per shaped direction.
add_vpp_plugin(gshape
  SOURCES gshape.c node.c gshape_api.c
  API_FILES gshape.api
  COMPONENT gencore-vpp-plugin-gshape
)
