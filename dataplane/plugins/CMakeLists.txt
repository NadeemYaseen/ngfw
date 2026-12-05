# Gencore VPP plugins, built out of tree against the vpp-dev package of the pinned VPP
# (dataplane/scripts/build-plugins.sh). Each plugin is one subdirectory.
cmake_minimum_required(VERSION 3.16)
project(gencore-vpp-plugins C)

set(CMAKE_C_STANDARD 11)
include(GNUInstallDirs)  # CMAKE_INSTALL_DATADIR for the .api.json files
find_package(VPP REQUIRED)
find_package(PkgConfig REQUIRED)

include_directories(${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR})
add_compile_options(-Wall -Werror)

add_subdirectory(gfw)
add_subdirectory(gdpi)
add_subdirectory(gsteer)
add_subdirectory(gshape)
