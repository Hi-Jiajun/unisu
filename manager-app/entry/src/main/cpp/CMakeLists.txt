# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.16)
project(omnisu_mgr_napi C)

add_library(omnisu_mgr_napi SHARED omnisu_mgr_napi.c)
target_include_directories(omnisu_mgr_napi PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../include
)
target_compile_definitions(omnisu_mgr_napi PRIVATE OMNISU_MGR_DIRECT_NAPI=1)
target_link_libraries(omnisu_mgr_napi PUBLIC ace_napi.z)
