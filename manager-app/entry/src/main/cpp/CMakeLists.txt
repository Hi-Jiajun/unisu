# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.16)
project(unisu_mgr_napi C)

add_library(unisu_mgr_napi SHARED unisu_mgr_napi.c)
target_include_directories(unisu_mgr_napi PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../include
)
target_compile_definitions(unisu_mgr_napi PRIVATE UNISU_MGR_DIRECT_NAPI=1)
target_link_libraries(unisu_mgr_napi PUBLIC ace_napi.z)
