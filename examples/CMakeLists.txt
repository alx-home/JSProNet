cmake_minimum_required(VERSION 3.20)

# Self-contained examples. This folder is both a subdirectory of JSProNet (built when
# `JSPRONET_BUILD_EXAMPLES=ON`) and a standalone CMake project:
#
#   cmake -S examples -B build-examples -G Ninja -DCMAKE_BUILD_TYPE=Release
#   cmake --build build-examples
#
# In the standalone case JSProNet and alx-home/json are fetched if they are not already targets of
# the enclosing project. Pin JSProNet's `GIT_TAG` to a commit once you depend on a specific state.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(jspronet_examples LANGUAGES CXX)
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
endif()

include(FetchContent)

if(NOT TARGET alx-home::jspronet)
    set(JSPRONET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(JSPRONET_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(JSPROCPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(JSPROCPP_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(jspronet
        GIT_REPOSITORY https://github.com/alx-home/JSProNet.git
        GIT_TAG master)
    FetchContent_MakeAvailable(jspronet)
endif()

if(NOT TARGET alx-home::json)
    # Pinned to the commit that carries the build_tools/cpp_utils dependency bootstrap; the
    # 1.1.0 tag predates it. JSProCpp already provides both targets, so nothing else is fetched.
    FetchContent_Declare(json
        GIT_REPOSITORY https://github.com/alx-home/json.git
        GIT_TAG 4e489fde296cf03216ced964748d248a8b51c194)
    FetchContent_MakeAvailable(json)
endif()

function(jspronet_add_example target)
    add_executable(${target} ${ARGN})
    set_target_properties(${target} PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF)
    # Warnings-as-errors flags propagate from alx-home::jspronet / alx-home::json. When
    # JSProNet's lint integration is enabled, the examples are checked by clang-tidy and clangd
    # exactly like the library targets.
    if(COMMAND jspronet_enable_clang_tidy)
        jspronet_enable_clang_tidy(${target})
    endif()
endfunction()

jspronet_add_example(jspronet_example_rest_api rest_api.cpp)
target_link_libraries(jspronet_example_rest_api PRIVATE alx-home::jspronet alx-home::json)

jspronet_add_example(jspronet_example_websocket_client websocket_client.cpp)
target_link_libraries(jspronet_example_websocket_client PRIVATE alx-home::jspronet)
