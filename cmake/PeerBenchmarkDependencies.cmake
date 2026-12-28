# Peer comparison benchmark: dependency pins and the `transport_peer_benchmark` target.
#
# Included by the top-level CMakeLists only when JSPRONET_BUILD_PEER_BENCHMARK=ON. Every peer is
# compiled into the one executable (static libraries + header-only code), so the Benchmark
# workflow can restore the executable prebuilt by an earlier run and execute it without fetching
# or compiling any peer again. `scripts/benchmark_peer_cache_key.py` hashes this file, so changing
# a pin is always a new binary and a new comparison baseline.
#
# Peer pins (full commit SHAs, never moving tags).
set(JSPRONET_PEER_PICOHTTPPARSER_COMMIT 54413dc68acd3aca70317d3c0a8c1d45819c9de2) # v1.5
set(JSPRONET_PEER_LIBDEFLATE_COMMIT     d168ceba9e89e6db03f463dfb0b05e1cf5dd2cf3) # v1.27
set(JSPRONET_PEER_DROGON_COMMIT         3aae769cc405cf5abb9d477675c6430924f02c7c) # v1.9.14
set(JSPRONET_PEER_TRANTOR_COMMIT        78e480f5e138acdc05f76c55a2716718cd846364) # Drogon v1.9.14 submodule
set(JSPRONET_PEER_UWEBSOCKETS_COMMIT    045bbc11ef4f3ec933c112579d3e8922302a798b) # v20.81.0
set(JSPRONET_PEER_USOCKETS_COMMIT       86097c490263ab662d62e8e7b541390bdec7d149) # uWebSockets v20.81.0 submodule
set(JSPRONET_PEER_CPP_HTTPLIB_COMMIT    787a34ad7f01f20922a237d5142aae469828be72) # v0.20.0 (header only)
set(JSPRONET_PEER_JSONCPP_COMMIT        5defb4ed1a4293b8e2bf641e16b156fb9de498cc) # 1.9.5

find_package(Threads REQUIRED)

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

# --- jsoncpp (static; Drogon links it PUBLIC) ----------------------------------------------------
# Built here instead of using Ubuntu's shared-only libjsoncpp so the cached executable does not
# depend on libjsoncpp.so, which is absent from a stock ubuntu-24.04 image.
FetchContent_Declare(jsoncpp_peer
    URL https://github.com/open-source-parsers/jsoncpp/archive/${JSPRONET_PEER_JSONCPP_COMMIT}.tar.gz)
FetchContent_GetProperties(jsoncpp_peer)
if(NOT jsoncpp_peer_POPULATED)
    FetchContent_Populate(jsoncpp_peer)
endif()
add_library(jspronet_peer_jsoncpp STATIC
    ${jsoncpp_peer_SOURCE_DIR}/src/lib_json/json_reader.cpp
    ${jsoncpp_peer_SOURCE_DIR}/src/lib_json/json_value.cpp
    ${jsoncpp_peer_SOURCE_DIR}/src/lib_json/json_writer.cpp)
target_include_directories(jspronet_peer_jsoncpp PUBLIC ${jsoncpp_peer_SOURCE_DIR}/include)
# Drogon's CMake links `jsoncpp_static` when USE_STATIC_LIBS_ONLY is ON.
add_library(jsoncpp_static ALIAS jspronet_peer_jsoncpp)

# --- picohttpparser (single C file) --------------------------------------------------------------
FetchContent_Declare(picohttpparser_peer
    URL https://github.com/h2o/picohttpparser/archive/${JSPRONET_PEER_PICOHTTPPARSER_COMMIT}.tar.gz)
FetchContent_GetProperties(picohttpparser_peer)
if(NOT picohttpparser_peer_POPULATED)
    FetchContent_Populate(picohttpparser_peer)
endif()
add_library(jspronet_peer_picohttpparser STATIC ${picohttpparser_peer_SOURCE_DIR}/picohttpparser.c)
target_include_directories(jspronet_peer_picohttpparser PUBLIC ${picohttpparser_peer_SOURCE_DIR})

# --- cpp-httplib (header only) -------------------------------------------------------------------
FetchContent_Declare(cpphttplib_peer
    URL https://github.com/yhirose/cpp-httplib/archive/${JSPRONET_PEER_CPP_HTTPLIB_COMMIT}.tar.gz)
FetchContent_GetProperties(cpphttplib_peer)
if(NOT cpphttplib_peer_POPULATED)
    FetchContent_Populate(cpphttplib_peer)
endif()
add_library(jspronet_peer_httplib INTERFACE)
target_include_directories(jspronet_peer_httplib INTERFACE ${cpphttplib_peer_SOURCE_DIR})
target_compile_definitions(jspronet_peer_httplib INTERFACE CPPHTTPLIB_ZLIB_SUPPORT=1)

# --- libdeflate (static library only) ------------------------------------------------------------
set(LIBDEFLATE_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(LIBDEFLATE_BUILD_STATIC_LIB ON CACHE BOOL "" FORCE)
set(LIBDEFLATE_BUILD_GZIP OFF CACHE BOOL "" FORCE)
set(LIBDEFLATE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LIBDEFLATE_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(libdeflate_peer
    URL https://github.com/ebiggers/libdeflate/archive/${JSPRONET_PEER_LIBDEFLATE_COMMIT}.tar.gz)
FetchContent_MakeAvailable(libdeflate_peer)

# --- Boost.Beast / Asio (header only, from the system libboost-dev 1.83 package) -----------------
find_package(Boost 1.83 QUIET)
if(NOT Boost_FOUND OR NOT EXISTS /usr/include/boost/beast.hpp)
    message(FATAL_ERROR "JSProNet peer benchmark needs Boost.Beast headers; install libboost-dev (Ubuntu 24.04: 1.83)")
endif()

# --- uWebSockets headers (HttpParser, WebSocketProtocol, WebSocketHandshake) ---------------------
# Only headers are used, so the uSockets library is not built; its single header supplies the types
# WebSocketProtocol.h names.
FetchContent_Declare(uwebsockets_peer
    URL https://github.com/uNetworking/uWebSockets/archive/${JSPRONET_PEER_UWEBSOCKETS_COMMIT}.tar.gz)
FetchContent_GetProperties(uwebsockets_peer)
if(NOT uwebsockets_peer_POPULATED)
    FetchContent_Populate(uwebsockets_peer)
endif()
FetchContent_Declare(usockets_peer
    URL https://github.com/uNetworking/uSockets/archive/${JSPRONET_PEER_USOCKETS_COMMIT}.tar.gz)
FetchContent_GetProperties(usockets_peer)
if(NOT usockets_peer_POPULATED)
    FetchContent_Populate(usockets_peer)
endif()
add_library(jspronet_peer_uws INTERFACE)
target_include_directories(jspronet_peer_uws INTERFACE
    ${uwebsockets_peer_SOURCE_DIR}/src
    ${usockets_peer_SOURCE_DIR}/src)
target_compile_definitions(jspronet_peer_uws INTERFACE WIN32_EXPORT=1)

# --- Drogon + trantor (static; internal headers are used for parser/response/websocket rows) -----
# Drogon's CMake runs `add_subdirectory(trantor)` from its own tree when USE_SUBMODULE=ON. Place
# the pinned trantor checkout where Drogon's CMake expects it instead of mutating fetched sources.
FetchContent_Declare(drogon_peer
    URL https://github.com/drogonframework/drogon/archive/${JSPRONET_PEER_DROGON_COMMIT}.tar.gz)
FetchContent_GetProperties(drogon_peer)
if(NOT drogon_peer_POPULATED)
    FetchContent_Populate(drogon_peer)
endif()
FetchContent_Declare(trantor_peer
    URL https://github.com/an-tao/trantor/archive/${JSPRONET_PEER_TRANTOR_COMMIT}.tar.gz)
FetchContent_GetProperties(trantor_peer)
if(NOT trantor_peer_POPULATED)
    FetchContent_Populate(trantor_peer)
endif()
file(REMOVE_RECURSE ${drogon_peer_SOURCE_DIR}/trantor)
file(COPY ${trantor_peer_SOURCE_DIR}/ DESTINATION ${drogon_peer_SOURCE_DIR}/trantor)

# Drogon's option() defaults are forced before add_subdirectory so the cache carries them.
set(BUILD_CTL OFF CACHE BOOL "" FORCE)
set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_ORM OFF CACHE BOOL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(BUILD_YAML_CONFIG OFF CACHE BOOL "" FORCE)
set(BUILD_BROTLI ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(USE_SUBMODULE ON CACHE BOOL "" FORCE)
set(USE_STATIC_LIBS_ONLY ON CACHE BOOL "" FORCE)
set(DROGON_USE_BOOST_UUID OFF CACHE BOOL "" FORCE)
set(TRANTOR_USE_TLS none CACHE STRING "" FORCE)
set(TRANTOR_USE_SPDLOG OFF CACHE BOOL "" FORCE)

# System packages that are compiled into the executable are pinned to their static archives so
# the cached binary has no peer .so runtime dependencies beyond the base ubuntu-24.04 image.
find_library(JSPRONET_PEER_BROTLIENC_LIBRARY NAMES libbrotlienc.a PATHS /usr/lib/x86_64-linux-gnu NO_DEFAULT_PATH)
find_library(JSPRONET_PEER_BROTLIDEC_LIBRARY NAMES libbrotlidec.a PATHS /usr/lib/x86_64-linux-gnu NO_DEFAULT_PATH)
find_library(JSPRONET_PEER_BROTLICOMMON_LIBRARY NAMES libbrotlicommon.a PATHS /usr/lib/x86_64-linux-gnu NO_DEFAULT_PATH)
find_path(JSPRONET_PEER_BROTLI_INCLUDE_DIR brotli/decode.h PATHS /usr/include NO_DEFAULT_PATH)
find_library(JSPRONET_PEER_ZLIB_STATIC NAMES libz.a PATHS /usr/lib/x86_64-linux-gnu NO_DEFAULT_PATH)
find_library(JSPRONET_PEER_UUID_STATIC NAMES libuuid.a PATHS /usr/lib/x86_64-linux-gnu NO_DEFAULT_PATH)
find_library(JSPRONET_PEER_CRYPTO_STATIC NAMES libcrypto.a PATHS /usr/lib/x86_64-linux-gnu NO_DEFAULT_PATH)
foreach(_peer_lib
    JSPRONET_PEER_BROTLIENC_LIBRARY JSPRONET_PEER_BROTLIDEC_LIBRARY JSPRONET_PEER_BROTLICOMMON_LIBRARY
    JSPRONET_PEER_BROTLI_INCLUDE_DIR JSPRONET_PEER_ZLIB_STATIC JSPRONET_PEER_UUID_STATIC JSPRONET_PEER_CRYPTO_STATIC)
    if(NOT ${_peer_lib})
        message(FATAL_ERROR "JSProNet peer benchmark needs ${_peer_lib}; install libbrotli-dev zlib1g-dev uuid-dev libssl-dev")
    endif()
endforeach()

# Drogon's FindBrotli asks for `brotlienc`, `brotlidec`, `brotlicommon` with find_library(), which
# prefers the shared objects. Force the static archives through its cache variables.
set(Brotli_FOUND TRUE CACHE BOOL "" FORCE)
set(BROTLI_INCLUDE_DIR ${JSPRONET_PEER_BROTLI_INCLUDE_DIR} CACHE PATH "" FORCE)
set(BROTLIENC_LIBRARY ${JSPRONET_PEER_BROTLIENC_LIBRARY} CACHE FILEPATH "" FORCE)
set(BROTLIDEC_LIBRARY ${JSPRONET_PEER_BROTLIDEC_LIBRARY} CACHE FILEPATH "" FORCE)
set(BROTLICOMMON_LIBRARY ${JSPRONET_PEER_BROTLICOMMON_LIBRARY} CACHE FILEPATH "" FORCE)
# Drogon's FindUUID asks for `uuid`; keep the archive and include dir.
set(UUID_FOUND TRUE CACHE BOOL "" FORCE)
set(UUID_INCLUDE_DIR /usr/include/uuid CACHE PATH "" FORCE)
set(UUID_INCLUDE_DIRS /usr/include/uuid CACHE PATH "" FORCE)
set(UUID_LIBRARY ${JSPRONET_PEER_UUID_STATIC} CACHE FILEPATH "" FORCE)
set(UUID_LIBRARIES ${JSPRONET_PEER_UUID_STATIC} CACHE FILEPATH "" FORCE)
# Drogon's find_package(jsoncpp CONFIG) must not resolve to Ubuntu's shared-only config; the
# jsoncpp_static alias created above is used because USE_STATIC_LIBS_ONLY is ON. A CMake package
# file that simply sets the config-found flag and points at our static target keeps Drogon's
# `jsoncpp found by config` branch on the static library.
set(_peer_jsoncpp_config "${CMAKE_CURRENT_BINARY_DIR}/peer-jsoncpp-config/jsoncppConfig.cmake")
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/peer-jsoncpp-config")
file(WRITE "${_peer_jsoncpp_config}"
"set(jsoncpp_FOUND TRUE)\nset(jsoncpp_static jspronet_peer_jsoncpp)\n")
set(jsoncpp_DIR "${CMAKE_CURRENT_BINARY_DIR}/peer-jsoncpp-config" CACHE PATH "" FORCE)
# Same for ZLIB: Drogon's `find_package(ZLIB REQUIRED)` picks the shared one unless told otherwise.
set(ZLIB_LIBRARY ${JSPRONET_PEER_ZLIB_STATIC} CACHE FILEPATH "" FORCE)
set(ZLIB_INCLUDE_DIR /usr/include CACHE PATH "" FORCE)
set(ZLIB_FOUND TRUE CACHE BOOL "" FORCE)
if(NOT TARGET ZLIB::ZLIB)
    add_library(ZLIB::ZLIB UNKNOWN IMPORTED)
    set_target_properties(ZLIB::ZLIB PROPERTIES IMPORTED_LOCATION ${JSPRONET_PEER_ZLIB_STATIC})
endif()

# Drogon installs an export set that names its PUBLIC jsoncpp dependency; our vendored static
# target is not part of that set, so skip install rules (the benchmark never installs Drogon).
set(CMAKE_SKIP_INSTALL_RULES ON)
add_subdirectory(${drogon_peer_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}/drogon_peer EXCLUDE_FROM_ALL)
set(CMAKE_SKIP_INSTALL_RULES OFF)

add_executable(transport_peer_benchmark tests/PeerBenchmark.cpp)
# Deliberately not passed through jspronet_enable_clang_tidy/jspronet_enable_clangd: third-party
# headers would be diagnosed.
target_compile_features(transport_peer_benchmark PRIVATE cxx_std_23)
# Drogon's directory add_definitions(USE_BROTLI USE_BOOST_UUID=0 USE_OSSP_UUID=0) do not propagate to
# this target; repeat them so included Drogon internal headers see the same class layouts as the
# compiled library.
target_compile_definitions(transport_peer_benchmark PRIVATE
    USE_BROTLI
    USE_BOOST_UUID=0
    USE_OSSP_UUID=0
    WIN32_EXPORT=1)
target_include_directories(transport_peer_benchmark PRIVATE
    ${drogon_peer_SOURCE_DIR}/lib/src
    ${drogon_peer_BINARY_DIR}
    ${drogon_peer_BINARY_DIR}/exports
    ${CMAKE_CURRENT_BINARY_DIR}/drogon_peer
    ${trantor_peer_SOURCE_DIR}
    ${CMAKE_CURRENT_BINARY_DIR}/drogon_peer/trantor/exports
    ${Boost_INCLUDE_DIRS})
target_link_libraries(transport_peer_benchmark PRIVATE
    JSProNet
    jspronet_peer_picohttpparser
    jspronet_peer_httplib
    libdeflate_static
    jspronet_peer_uws
    drogon
    trantor
    jspronet_peer_jsoncpp
    ${JSPRONET_PEER_BROTLIENC_LIBRARY}
    ${JSPRONET_PEER_BROTLIDEC_LIBRARY}
    ${JSPRONET_PEER_BROTLICOMMON_LIBRARY}
    ${JSPRONET_PEER_ZLIB_STATIC}
    ${JSPRONET_PEER_CRYPTO_STATIC}
    ${JSPRONET_PEER_UUID_STATIC}
    Threads::Threads
    dl
    pthread)

if(JSPRONET_COMPRESSION STREQUAL "none")
    message(FATAL_ERROR "The peer benchmark compares compression rows; configure with JSPRONET_COMPRESSION=zlib and JSPRONET_BROTLI=ON")
endif()
if(NOT JSPRONET_BROTLI)
    message(FATAL_ERROR "The peer benchmark compares brotli rows; configure with JSPRONET_BROTLI=ON")
endif()
