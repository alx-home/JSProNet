cmake_minimum_required(VERSION 3.20)
project(JSProNet VERSION 2.0.0 LANGUAGES C CXX)

# --- clang-tidy integration -------------------------------------------------------------------
#
# `JSPRONET_CLANG_TIDY` runs clang-tidy on every JSProNet translation unit as part of the normal
# compilation through the `CXX_CLANG_TIDY` target property, using the repository's `.clang-tidy`.
# The dependencies fetched below are not linted: the property is only applied to JSProNet targets.
#
# clang-tidy findings are build errors: `.clang-tidy` sets `WarningsAsErrors: "*"` and no override is
# passed, so a single diagnostic fails the compilation of the file that produced it.
# `JSPRONET_CLANG_TIDY_STRICT=OFF` exists only as an escape hatch for local experiments.
option(JSPRONET_CLANG_TIDY "Run clang-tidy on JSProNet targets as part of compilation" ON)
option(JSPRONET_CLANG_TIDY_STRICT "Treat clang-tidy diagnostics as build errors" ON)
# `JSPRONET_GCC_ANALYZER` compiles the selected sources with GCC's `-fanalyzer` and the normal
# `-Werror`; every analyzer diagnostic that is not a known GCC 14 false positive fails the build.
# Those false positives come from libstdc++ 14 internals and the fetched JSProCpp promise headers:
#   - `-Wanalyzer-use-of-uninitialized-value` fires with an `<unknown>` value inside libstdc++'s
#     `std::string` move/SSO/allocator code and inside JSProCpp's `Resolver<T>::Create()`;
#   - `-Wanalyzer-malloc-leak` fires inside libstdc++'s `std::unordered_map` bucket allocation.
# Some are caused by the analyzer merging states across libstdc++ inlining; those translation units
# disable state merging (`-fno-analyzer-state-merge`) instead of muting a checker. The remaining
# affected units mute only the individual checker.
option(JSPRONET_GCC_ANALYZER "Run GCC's static analyzer (-fanalyzer) on the selected JSProNet sources" OFF)
set(
    JSPRONET_GCC_ANALYZER_SOURCES
    src/http/HttpRequestParser.cpp
    src/http/HttpRequestReader.cpp
    src/http/HttpResponseParser.cpp
    src/http/HttpRequestSerializer.cpp
    src/http/HttpResponse.cpp
    src/http/Cookie.cpp
    src/http/Query.cpp
    src/http/Router.cpp
    src/http/StaticFiles.cpp
    src/http/Compression.cpp
    src/websocket/WebSocketHandshake.cpp
    src/websocket/WebSocketProtocol.cpp
    src/server/Security.cpp
    src/server/SecurityAuth.cpp
    src/server/SecurityHosts.cpp
    src/server/SecurityLog.cpp
    src/server/SecurityRequest.cpp
    src/server/SecuritySession.cpp
    src/server/SecurityText.cpp
    src/client/Url.cpp
    CACHE STRING "Semicolon-separated JSProNet sources analyzed by JSPRONET_GCC_ANALYZER")
# The helpers below are functions, so they can be called from subdirectories (examples/) or from a
# parent project that adds JSProNet. Variables cached here are therefore visible everywhere.
set(JSPRONET_CLANG_TIDY_COMMAND "" CACHE INTERNAL "clang-tidy command line applied by jspronet_enable_clang_tidy")
if(JSPRONET_CLANG_TIDY)
    # Versioned names come first: a distribution's older unversioned clang-tidy (for example 18
    # on Ubuntu 24.04) does not understand every option in `.clang-tidy`, while an installed
    # clang-tidy-22 must win over it.
    find_program(JSPRONET_CLANG_TIDY_EXECUTABLE NAMES clang-tidy-22 clang-tidy)
    if(NOT JSPRONET_CLANG_TIDY_EXECUTABLE)
        message(WARNING "JSPRONET_CLANG_TIDY=ON but clang-tidy was not found; disabling clang-tidy")
        set(JSPRONET_CLANG_TIDY OFF)
    else()
        # `.clang-tidy` relies on options that older releases silently ignore (for example
        # `bugprone-chained-comparison.IgnoreMacros` and `AllowedIdentifiers`), which turns into
        # false positives on Catch2 macros. Only the validated LLVM major version or newer is
        # accepted; an older executable is treated as unavailable instead of misreporting.
        execute_process(
            COMMAND "${JSPRONET_CLANG_TIDY_EXECUTABLE}" --version
            OUTPUT_VARIABLE _jspronet_clang_tidy_version
            ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
        string(REGEX MATCH "LLVM version ([0-9]+)" _jspronet_clang_tidy_match
            "${_jspronet_clang_tidy_version}")
        set(_jspronet_clang_tidy_major "${CMAKE_MATCH_1}")
        if(NOT _jspronet_clang_tidy_match OR NOT _jspronet_clang_tidy_major MATCHES "^[0-9]+$"
           OR _jspronet_clang_tidy_major LESS 22)
            message(WARNING
                "JSPRONET_CLANG_TIDY=ON but ${JSPRONET_CLANG_TIDY_EXECUTABLE} is not LLVM 22 or newer; "
                "disabling clang-tidy")
            set(JSPRONET_CLANG_TIDY OFF)
        endif()
    endif()
    if(JSPRONET_CLANG_TIDY)
        set(_jspronet_clang_tidy
            "${JSPRONET_CLANG_TIDY_EXECUTABLE}"
            "--config-file=${CMAKE_CURRENT_SOURCE_DIR}/.clang-tidy"
            "--header-filter=^${CMAKE_CURRENT_SOURCE_DIR}[\\\\/](include|src)[\\\\/]")
        if(MSVC)
            # CMake runs clang-tidy in clang-cl mode for MSVC compile commands; spell out the
            # exception model so headers using try/catch (JSProCpp promises) parse correctly.
            list(APPEND _jspronet_clang_tidy "--extra-arg-before=/EHsc")
            # Only main-file diagnostics are enforced (headers are checked through the files that
            # include them); the default header filter already limits reporting to the main file.
        else()
            # Clang does not know every GCC-only warning flag (for example -Wno-changes-meaning in
            # GCC 14); keep those driver warnings from failing an otherwise clean translation unit.
            list(APPEND _jspronet_clang_tidy "--extra-arg=-Wno-error=unknown-warning-option")
        endif()
        if(NOT JSPRONET_CLANG_TIDY_STRICT)
            # clang-tidy otherwise exits non-zero on the first finding, because .clang-tidy sets
            # WarningsAsErrors; keep the build green while still reporting every finding.
            list(APPEND _jspronet_clang_tidy "--warnings-as-errors=-*")
        endif()
        set(JSPRONET_CLANG_TIDY_COMMAND "${_jspronet_clang_tidy}" CACHE INTERNAL "clang-tidy command line applied by jspronet_enable_clang_tidy")
        message(STATUS "JSProNet: clang-tidy enabled (${JSPRONET_CLANG_TIDY_EXECUTABLE}, strict=${JSPRONET_CLANG_TIDY_STRICT})")
    endif()
endif()
# --- clangd integration -----------------------------------------------------------------------
#
# `JSPRONET_CLANGD` runs `clangd --check` on every JSProNet translation unit as part of the build,
# through a custom target each JSProNet target depends on. clangd is the language server the editor
# uses, so this enforces its diagnostics consistently, including warnings the host compiler does
# not emit in the current configuration (for example a constant only used by another platform's
# branch). Any diagnostic fails the build, exactly like clang-tidy.
#
# clangd reads `compile_commands.json`, so the compilation database is exported when checks are on.
# Only LLVM 22 or newer is accepted for the same reason as clang-tidy: older releases ignore
# options in `.clang-tidy` and report false positives on Catch2 macros.
option(JSPRONET_CLANGD "Check JSProNet targets with clangd as part of the build" ON)
# Empty when clangd checks are unavailable; read by jspronet_enable_clangd() from any directory.
set(JSPRONET_CLANGD_COMMAND "" CACHE INTERNAL "clangd executable used by jspronet_enable_clangd")
set(JSPRONET_CLANGD_HEADER_DEPENDS "" CACHE INTERNAL "JSProNet headers a clangd stamp depends on")
if(JSPRONET_CLANGD)
    find_program(JSPRONET_CLANGD_EXECUTABLE NAMES clangd-22 clangd)
    if(NOT JSPRONET_CLANGD_EXECUTABLE)
        message(WARNING "JSPRONET_CLANGD=ON but clangd was not found; disabling clangd checks")
        set(JSPRONET_CLANGD OFF)
    else()
        execute_process(
            COMMAND "${JSPRONET_CLANGD_EXECUTABLE}" --version
            OUTPUT_VARIABLE _jspronet_clangd_version
            ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
        string(REGEX MATCH "clangd version ([0-9]+)" _jspronet_clangd_match
            "${_jspronet_clangd_version}")
        set(_jspronet_clangd_major "${CMAKE_MATCH_1}")
        if(NOT _jspronet_clangd_match OR NOT _jspronet_clangd_major MATCHES "^[0-9]+$"
           OR _jspronet_clangd_major LESS 22)
            message(WARNING
                "JSPRONET_CLANGD=ON but ${JSPRONET_CLANGD_EXECUTABLE} is not LLVM 22 or newer; "
                "disabling clangd checks")
            set(JSPRONET_CLANGD OFF)
        elseif(NOT CMAKE_GENERATOR MATCHES "Ninja|Makefiles")
            message(WARNING
                "JSPRONET_CLANGD=ON needs a Ninja or Makefiles generator for compile_commands.json; "
                "disabling clangd checks")
            set(JSPRONET_CLANGD OFF)
        endif()
    endif()
    if(JSPRONET_CLANGD)
        set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
        file(GLOB_RECURSE _jspronet_clangd_header_depends CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/include/*.h"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/*.h"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/*.hpp")
        # Cached so that jspronet_enable_clangd() can use them from any directory.
        set(JSPRONET_CLANGD_COMMAND "${JSPRONET_CLANGD_EXECUTABLE}" CACHE INTERNAL
            "clangd executable used by jspronet_enable_clangd")
        set(JSPRONET_CLANGD_HEADER_DEPENDS "${_jspronet_clangd_header_depends}" CACHE INTERNAL
            "JSProNet headers a clangd stamp depends on")
        message(STATUS "JSProNet: clangd checks enabled (${JSPRONET_CLANGD_EXECUTABLE})")
    endif()
endif()
function(jspronet_enable_clangd target)
    if(NOT JSPRONET_CLANGD_COMMAND)
        return()
    endif()
    get_target_property(_sources ${target} SOURCES)
    if(NOT _sources)
        return()
    endif()
    set(_stamps "")
    foreach(_source IN LISTS _sources)
        if(IS_ABSOLUTE "${_source}")
            set(_abs_source "${_source}")
        else()
            set(_abs_source "${CMAKE_CURRENT_SOURCE_DIR}/${_source}")
        endif()
        file(RELATIVE_PATH _relative "${CMAKE_CURRENT_SOURCE_DIR}" "${_abs_source}")
        set(_stamp "${CMAKE_BINARY_DIR}/jspronet-clangd/${target}/${_relative}.stamp")
        list(APPEND _stamps "${_stamp}")
        add_custom_command(
            OUTPUT "${_stamp}"
            COMMAND "${CMAKE_COMMAND}"
                    "-DJSPRONET_CLANGD=${JSPRONET_CLANGD_COMMAND}"
                    "-DJSPRONET_SOURCE=${_abs_source}"
                    "-DJSPRONET_CDB_DIR=${CMAKE_BINARY_DIR}"
                    "-DJSPRONET_STAMP=${_stamp}"
                    -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/cmake/ClangdCheck.cmake"
            DEPENDS "${_abs_source}" "${CMAKE_BINARY_DIR}/compile_commands.json"
                    ${JSPRONET_CLANGD_HEADER_DEPENDS}
            COMMENT "clangd ${_relative}"
            VERBATIM)
    endforeach()
    add_custom_target(jspronet_clangd_${target} DEPENDS ${_stamps})
    add_dependencies(${target} jspronet_clangd_${target})
endfunction()
function(jspronet_enable_clang_tidy target)
    if(JSPRONET_CLANG_TIDY_COMMAND)
        set_target_properties(${target} PROPERTIES CXX_CLANG_TIDY "${JSPRONET_CLANG_TIDY_COMMAND}")
    endif()
    jspronet_enable_clangd(${target})
endfunction()


include(FetchContent)
if(NOT TARGET alx-home::jsprocpp)
    # Pinned to a commit so the sanitizer jobs see the same library as a release build. It has to
    # be recent enough to carry both the Handle/trampoline fix for the `-fsanitize=vptr` downcast
    # (Handle.inl) and the cpp_utils Pool pin that constructs its dispatcher's done_/dispatch_cv_
    # before starting the thread (otherwise ThreadSanitizer reports a race in every pool).
    FetchContent_Declare(jsprocpp
        GIT_REPOSITORY https://github.com/alx-home/JSProCpp.git
        GIT_TAG 79ec78714317ace9df8bb76cc962a7f3c0273112)
    FetchContent_MakeAvailable(jsprocpp)
endif()

FetchContent_Declare(llhttp
    GIT_REPOSITORY https://github.com/nodejs/llhttp.git
    GIT_TAG release/v9.3.0 GIT_SHALLOW TRUE SOURCE_SUBDIR unused)
FetchContent_Declare(wslay
    GIT_REPOSITORY https://github.com/tatsuhiro-t/wslay.git
    GIT_TAG release-1.1.1 GIT_SHALLOW TRUE SOURCE_SUBDIR unused)
FetchContent_MakeAvailable(llhttp wslay)

# Content coding for responses. `none` keeps the dependency list at zero, which is what makes a
# minimal build possible; otherwise a deflate implementation is linked and `Compression.h` reports
# what it can produce.
set(JSPRONET_COMPRESSION "none" CACHE STRING "Response compression: none, zlib or zlib-ng")
set_property(CACHE JSPRONET_COMPRESSION PROPERTY STRINGS none zlib zlib-ng)
option(JSPRONET_BROTLI "Enable Brotli ('br') content coding" OFF)

# A cache from before the option existed can hold an empty value; treat it as the default rather
# than failing the configure with a message about a variable the user never set.
if(JSPRONET_COMPRESSION STREQUAL "")
    set(JSPRONET_COMPRESSION "none" CACHE STRING "Response compression: none, zlib or zlib-ng" FORCE)
endif()

# --- response compression ---------------------------------------------------------------------
#
# Both codings are off unless asked for, so the default build still links nothing extra. Each one
# sets a compile definition that `Compression.h` reports through `CompressionSupport`, which is what
# lets the negotiation collapse to identity instead of failing at run time.
#
# A zlib provider is often already part of the build: a parent project that fetches zlib itself, or a
# dependency that ran `find_package(ZLIB)`. zlib-ng's compatibility mode creates a target named
# `zlib`, so fetching it into such a build fails the configure with a duplicate target - which is a
# worse outcome than using the deflate implementation that is already there.
#
# A static target is preferred whenever the provider defines one. `madler/zlib` defines both `zlib`
# (shared) and `zlibstatic`, and linking the shared one from a static library makes every consumer -
# including the test executables, which CTest runs during the build to discover cases - require the
# DLL at run time. That fails where the DLL is not on the path, with a code that says nothing about
# the cause.
set(JSPRONET_ZLIB_PROVIDED OFF)
if(TARGET ZLIB::ZLIB)
    # From `find_package`, so the runtime is the package manager's problem, not this library's.
    set(JSPRONET_ZLIB_TARGET ZLIB::ZLIB)
    set(JSPRONET_ZLIB_PROVIDED ON)
elseif(TARGET zlibstatic)
    set(JSPRONET_ZLIB_TARGET zlibstatic)
    set(JSPRONET_ZLIB_PROVIDED ON)
elseif(TARGET zlibngstatic)
    set(JSPRONET_ZLIB_TARGET zlibngstatic)
    set(JSPRONET_ZLIB_PROVIDED ON)
elseif(TARGET zlib)
    set(JSPRONET_ZLIB_TARGET zlib)
    set(JSPRONET_ZLIB_PROVIDED ON)
endif()

# A shared provider means the consumer has a runtime dependency this library cannot deploy. Say so
# once at configure time: the failure it otherwise produces is the test executable not starting with
# a code that names no cause.
if(JSPRONET_ZLIB_PROVIDED)
    get_target_property(JSPRONET_ZLIB_TYPE ${JSPRONET_ZLIB_TARGET} TYPE)
    if(JSPRONET_ZLIB_TYPE STREQUAL "SHARED_LIBRARY")
        message(STATUS
            "JSProNet: ${JSPRONET_ZLIB_TARGET} is a shared zlib and was linked anyway; "
            "its DLL/SO must be on the library path wherever the binary runs")
    endif()
endif()

set(JSPRONET_COMPRESSION_ENABLED OFF)
if(JSPRONET_COMPRESSION STREQUAL "zlib-ng")
    if(JSPRONET_ZLIB_PROVIDED)
        message(STATUS "JSProNet: zlib is already provided by this build; using it instead of zlib-ng")
    else()
        # zlib-ng is API- and ABI-compatible with zlib but noticeably faster at the same level, which
        # is why nginx and others ship it. `ZLIB_COMPAT` keeps the classic header and symbol names.
        FetchContent_Declare(zlib_ng
            GIT_REPOSITORY https://github.com/zlib-ng/zlib-ng.git
            GIT_TAG 2.2.4 GIT_SHALLOW TRUE)
        # `set(... CACHE BOOL ...)` without `FORCE`: the value applies when nothing else has set it,
        # and an existing choice in the parent build is left alone instead of being rewritten. A
        # plain variable would be cleaner but relies on CMP0077, which zlib-ng's own
        # `cmake_minimum_required` range does not guarantee on older CMake.
        set(ZLIB_COMPAT ON CACHE BOOL "Compile with zlib compatible API")
        set(ZLIB_ENABLE_TESTS OFF CACHE BOOL "Build test binaries")
        set(WITH_GTEST OFF CACHE BOOL "Build gtest_zlib")
        set(ZLIB_BUILD_EXAMPLES OFF CACHE BOOL "Enable Zlib Examples")
        # Not an `option()`: `add_library` reads it directly, so a directory-scoped variable always
        # wins and the rest of the build keeps its own choice.
        set(BUILD_SHARED_LIBS OFF)
        FetchContent_MakeAvailable(zlib_ng)
        set(JSPRONET_ZLIB_TARGET zlib)
        if(NOT TARGET zlib)
            # zlib-ng only creates `zlib` in compatibility mode; without it the target is `zlib-ng`
            # and the header is `zlib-ng.h`, neither of which this library compiles against.
            message(FATAL_ERROR
                "zlib-ng was configured without ZLIB_COMPAT, so it provides no `zlib` target. "
                "Set JSPRONET_COMPRESSION=zlib, or clear the stale ZLIB_COMPAT cache entry.")
        endif()
    endif()
    set(JSPRONET_COMPRESSION_ENABLED ON)
elseif(JSPRONET_COMPRESSION STREQUAL "zlib")
    if(NOT JSPRONET_ZLIB_PROVIDED)
        # Prefer a system zlib; fall back to fetching the reference implementation. `find_package`
        # first keeps a distro-packaged zlib from being duplicated.
        find_package(ZLIB QUIET)
        if(ZLIB_FOUND)
            set(JSPRONET_ZLIB_TARGET ZLIB::ZLIB)
        else()
            FetchContent_Declare(zlib_ref
                GIT_REPOSITORY https://github.com/madler/zlib.git
                GIT_TAG v1.3.1 GIT_SHALLOW TRUE)
            set(ZLIB_BUILD_EXAMPLES OFF CACHE BOOL "Enable Zlib Examples")
            set(BUILD_SHARED_LIBS OFF)
            FetchContent_MakeAvailable(zlib_ref)
            # madler/zlib defines plain targets; `ZLIB::ZLIB` only exists once `find_package` has
            # created it, so linking the imported name here would fail at link time.
            if(TARGET zlibstatic)
                set(JSPRONET_ZLIB_TARGET zlibstatic)
            else()
                set(JSPRONET_ZLIB_TARGET zlib)
            endif()
        endif()
    endif()
    set(JSPRONET_COMPRESSION_ENABLED ON)
elseif(NOT JSPRONET_COMPRESSION STREQUAL "none")
    message(FATAL_ERROR
        "JSPRONET_COMPRESSION must be none, zlib or zlib-ng (got '${JSPRONET_COMPRESSION}')")
endif()

if(JSPRONET_BROTLI)
    FetchContent_Declare(brotli
        GIT_REPOSITORY https://github.com/google/brotli.git
        GIT_TAG v1.2.0 GIT_SHALLOW TRUE)
    # Same reasoning as the zlib-ng block: fill in a default, never overwrite the caller's choice.
    set(BROTLI_DISABLE_TESTS ON CACHE BOOL "Build Brotli tests")
    set(BUILD_SHARED_LIBS OFF)
    FetchContent_MakeAvailable(brotli)
    set(JSPRONET_COMPRESSION_ENABLED ON)
endif()

# --- WebSocket compression (permessage-deflate, RFC 7692) ------------------------------------
#
# Compression of WebSocket messages uses raw DEFLATE, which zlib already provides. A build that
# enables response compression already has a zlib target; a minimal build that still wants
# permessage-deflate finds a system zlib or fetches the reference implementation.
option(JSPRONET_WS_DEFLATE "Enable WebSocket permessage-deflate (RFC 7692) when zlib is available" ON)
set(JSPRONET_WS_DEFLATE_ENABLED OFF)
if(JSPRONET_WS_DEFLATE)
    if(JSPRONET_COMPRESSION STREQUAL "zlib" OR JSPRONET_COMPRESSION STREQUAL "zlib-ng")
        # Response compression already selected a deflate provider (system zlib, fetched zlib or
        # zlib-ng); reuse its target rather than creating a second zlib target.
        set(JSPRONET_WS_DEFLATE_ENABLED ON)
    elseif(NOT JSPRONET_ZLIB_PROVIDED)
        find_package(ZLIB QUIET)
        if(ZLIB_FOUND)
            set(JSPRONET_ZLIB_TARGET ZLIB::ZLIB)
            set(JSPRONET_ZLIB_PROVIDED ON)
        else()
            FetchContent_Declare(zlib_ref
                GIT_REPOSITORY https://github.com/madler/zlib.git
                GIT_TAG v1.3.1 GIT_SHALLOW TRUE)
            set(ZLIB_BUILD_EXAMPLES OFF CACHE BOOL "Enable Zlib Examples")
            set(BUILD_SHARED_LIBS OFF)
            FetchContent_MakeAvailable(zlib_ref)
            if(TARGET zlibstatic)
                set(JSPRONET_ZLIB_TARGET zlibstatic)
            else()
                set(JSPRONET_ZLIB_TARGET zlib)
            endif()
            set(JSPRONET_ZLIB_PROVIDED ON)
        endif()
    endif()
    if(JSPRONET_ZLIB_PROVIDED)
        set(JSPRONET_WS_DEFLATE_ENABLED ON)
    endif()
endif()

# --- HTTP/2 -----------------------------------------------------------------------------------
#
# nghttp2 owns the protocol: HPACK, stream state, flow control, CONTINUATION handling and the
# settings handshake. This library owns the socket and the handler seam. Writing that state machine
# by hand is how a server acquires a request-smuggling bug, which is why it is a dependency rather
# than code.
if(JSPRONET_HTTP2)
    # Built as a plain static library from its sources, like llhttp and wslay, rather than through
    # its own CMake project: that project sets `BUILD_SHARED_LIBS` globally, which silently turns the
    # other dependencies into DLLs and breaks their import libraries.
    FetchContent_Declare(nghttp2
        GIT_REPOSITORY https://github.com/nghttp2/nghttp2.git
        GIT_TAG v1.64.0 GIT_SHALLOW TRUE
        SOURCE_SUBDIR unused)
    FetchContent_MakeAvailable(nghttp2)

    # `nghttp2ver.h` is generated by its build system from a template; only the version macros
    # matter, so it is written here instead of pulling the whole configure step in.
    set(NGHTTP2_GENERATED "${CMAKE_CURRENT_BINARY_DIR}/nghttp2-generated/nghttp2")
    file(MAKE_DIRECTORY "${NGHTTP2_GENERATED}")
    if(NOT EXISTS "${NGHTTP2_GENERATED}/nghttp2ver.h")
        file(WRITE "${NGHTTP2_GENERATED}/nghttp2ver.h"
"#ifndef NGHTTP2VER_H
#define NGHTTP2VER_H
#define NGHTTP2_VERSION \"1.64.0\"
#define NGHTTP2_VERSION_NUM 0x014000
#endif
")
    endif()

    add_library(nghttp2 STATIC
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_alpn.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_buf.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_callbacks.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_debug.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_extpri.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_frame.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_hd.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_hd_huffman.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_hd_huffman_data.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_helper.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_http.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_map.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_mem.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_option.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_outbound_item.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_pq.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_priority_spec.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_queue.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_ratelim.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_rcbuf.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_session.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_stream.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_submit.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_time.c"
        "${nghttp2_SOURCE_DIR}/lib/nghttp2_version.c"
        "${nghttp2_SOURCE_DIR}/lib/sfparse.c")
    target_include_directories(nghttp2 SYSTEM PUBLIC
        "${nghttp2_SOURCE_DIR}/lib/includes"
        "${CMAKE_CURRENT_BINARY_DIR}/nghttp2-generated")
    # Without this the header declares every symbol `dllimport` and linking a static library fails
    # with `__imp_` unresolved externals. It is PUBLIC because consumers include the same header.
    target_compile_definitions(nghttp2 PUBLIC NGHTTP2_STATICLIB)
    # nghttp2 tests these with `#ifdef`, so only *defining* them matters: `=0` would still enable the
    # `#include <arpa/inet.h>` and fail on Windows. Its configure step normally decides this; building
    # from sources means deciding here, and the answer is the platform's.
    if(WIN32)
        target_compile_definitions(nghttp2 PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
        # `ssize_t` normally comes from its configure step; forced in so its headers parse.
        if(MSVC)
            target_compile_options(nghttp2 PRIVATE
                "/FI${CMAKE_CURRENT_SOURCE_DIR}/src/http/Nghttp2Win32Compat.h")
        endif()
    else()
        # Byte-order helpers come from the platform headers on POSIX. Without these it falls back to
        # its own stubs, which are guarded out, and `htons` is then an implicit declaration.
        target_compile_definitions(nghttp2 PRIVATE HAVE_ARPA_INET_H=1 HAVE_NETINET_IN_H=1)
    endif()
endif()


add_library(llhttp STATIC
    "${llhttp_SOURCE_DIR}/src/api.c"
    "${llhttp_SOURCE_DIR}/src/http.c"
    "${llhttp_SOURCE_DIR}/src/llhttp.c")
target_include_directories(llhttp SYSTEM PUBLIC "${llhttp_SOURCE_DIR}/include")

add_library(wslay STATIC
    "${wslay_SOURCE_DIR}/lib/wslay_event.c"
    "${wslay_SOURCE_DIR}/lib/wslay_frame.c"
    "${wslay_SOURCE_DIR}/lib/wslay_net.c"
    "${wslay_SOURCE_DIR}/lib/wslay_queue.c"
    "${wslay_SOURCE_DIR}/lib/wslay_stack.c")
target_include_directories(wslay SYSTEM PUBLIC "${wslay_SOURCE_DIR}/lib/includes")
target_compile_definitions(wslay PUBLIC WSLAY_VERSION="1.1.1")
if(CMAKE_C_BYTE_ORDER STREQUAL "BIG_ENDIAN")
    target_compile_definitions(wslay PRIVATE WORDS_BIGENDIAN)
endif()
if(WIN32)
    target_compile_definitions(wslay PRIVATE HAVE_WINSOCK2_H)
    target_link_libraries(wslay PRIVATE ws2_32)
else()
    target_compile_definitions(wslay PRIVATE HAVE_ARPA_INET_H HAVE_NETINET_IN_H)
endif()
if(MSVC)
    target_compile_options(wslay PRIVATE "/FI${CMAKE_CURRENT_SOURCE_DIR}/src/websocket/WslayCompat.h")
endif()

win32_library(TARGET_NAME JSProNet
    STATIC
    FILES
src/core/Acceptor.cpp
src/core/AsyncSocket.cpp
src/core/IoBackendEpoll.cpp
src/core/IoBackendPoll.cpp
src/core/IocpProactor.cpp
src/core/Observability.cpp
src/core/SocketPlatform.cpp
src/core/SocketReadiness.cpp
src/core/Transport.cpp
src/core/TransportIocp.cpp
src/server/Server.cpp
src/server/ServerRequest.cpp
src/server/ServerSupport.cpp
src/server/Security.cpp
src/server/SecurityAuth.cpp
src/server/SecurityHosts.cpp
src/server/SecurityLog.cpp
src/server/SecurityRequest.cpp
src/server/SecuritySession.cpp
src/server/SecurityText.cpp
src/server/Tls.cpp
src/server/OpenSslTls.cpp
src/client/OpenSslClientTls.cpp
src/tls/OpenSslTransport.cpp
src/server/SchannelTls.cpp
src/client/SchannelClientTls.cpp
src/tls/SchannelTransport.cpp
src/http/Compression.cpp
src/http/Cookie.cpp
src/http/Http2.cpp
src/http/HttpRequestParser.cpp
src/http/HttpRequestReader.cpp
src/http/HttpRequestSerializer.cpp
src/http/HttpResponse.cpp
src/http/HttpResponseParser.cpp
src/http/Query.cpp
src/http/RequestStream.cpp
src/http/Router.cpp
src/http/StaticFiles.cpp
src/server/Session.cpp
src/websocket/WebSocketHandshake.cpp
src/websocket/WebSocketProtocol.cpp
src/websocket/WebSocketStream.cpp
src/client/ClientTls.cpp
src/client/Http2Client.cpp
src/client/HttpClient.cpp
src/client/TcpConnector.cpp
src/client/Url.cpp
src/client/WebSocketClient.cpp
)
jspronet_enable_clang_tidy(JSProNet)
if(JSPRONET_GCC_ANALYZER)
    # GCC 14 -fanalyzer false positives from libstdc++ 14 and the fetched JSProCpp headers. Each
    # list names only the translation units whose warnings were traced to those headers; keeping
    # the workarounds here (rather than globally) leaves every checker active elsewhere.
    #   - no-state-merge: the diagnostic disappears when GCC merges states across libstdc++
    #     inlining; disabling merging on that unit avoids muting any checker;
    #   - uninitialized: libstdc++ `basic_string` move/SSO/allocator or JSProCpp `Resolver.inl`
    #     warnings with an `<unknown>` value, not tied to a project uninitialized variable;
    #   - malloc-leak: libstdc++ `_Hashtable_alloc::_M_allocate_buckets` bucket allocation.
    set(_jspronet_analyzer_no_state_merge_sources
        src/http/HttpRequestParser.cpp
        src/http/HttpResponseParser.cpp
        src/server/SecurityLog.cpp
        src/server/SecurityRequest.cpp
        src/websocket/WebSocketHandshake.cpp)
    set(_jspronet_analyzer_uninitialized_fp_sources
        src/http/HttpRequestReader.cpp
        src/http/Router.cpp
        src/client/Url.cpp)
    set(_jspronet_analyzer_malloc_leak_fp_sources
        src/server/SecurityAuth.cpp
        src/server/SecurityRequest.cpp
        src/server/SecuritySession.cpp)

    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        message(FATAL_ERROR "JSPRONET_GCC_ANALYZER requires the GNU C++ compiler")
    endif()
    if(NOT JSPRONET_GCC_ANALYZER_SOURCES)
        message(FATAL_ERROR "JSPRONET_GCC_ANALYZER=ON but JSPRONET_GCC_ANALYZER_SOURCES is empty")
    endif()
    set(_jspronet_analyzed_sources "${JSPRONET_GCC_ANALYZER_SOURCES}")
    foreach(source IN LISTS _jspronet_analyzed_sources)
        if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${source}")
            message(FATAL_ERROR "JSPRONET_GCC_ANALYZER_SOURCES lists a missing source: ${source}")
        endif()
        # Per-source rather than target-wide: -fanalyzer on the largest coroutine translation
        # units takes minutes and can exhaust memory, while the protocol and security parsers
        # complete in seconds. The target's -Werror stays active: any surviving analyzer
        # diagnostic fails the build.
        set_property(SOURCE "${source}" APPEND PROPERTY COMPILE_OPTIONS "-fanalyzer")
        if(source IN_LIST _jspronet_analyzer_no_state_merge_sources)
            set_property(SOURCE "${source}" APPEND PROPERTY COMPILE_OPTIONS
                "-fno-analyzer-state-merge")
        endif()
        if(source IN_LIST _jspronet_analyzer_uninitialized_fp_sources)
            set_property(SOURCE "${source}" APPEND PROPERTY COMPILE_OPTIONS
                "-Wno-analyzer-use-of-uninitialized-value")
        endif()
        if(source IN_LIST _jspronet_analyzer_malloc_leak_fp_sources)
            set_property(SOURCE "${source}" APPEND PROPERTY COMPILE_OPTIONS
                "-Wno-analyzer-malloc-leak")
        endif()
    endforeach()
    list(LENGTH _jspronet_analyzed_sources _jspronet_analyzed_count)
    message(STATUS "JSProNet: GCC static analyzer enabled for ${_jspronet_analyzed_count} sources")
endif()
if(WIN32)
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_IOCP=1 JSPRONET_HAS_EPOLL=0)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_IOCP=0 JSPRONET_HAS_EPOLL=1)
else()
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_IOCP=0 JSPRONET_HAS_EPOLL=0)
endif()
add_library(alx-home::jspronet ALIAS JSProNet)
target_compile_features(JSProNet PUBLIC cxx_std_23)
target_include_directories(JSProNet PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(JSProNet PUBLIC alx-home::jsprocpp PRIVATE llhttp wslay)

if(JSPRONET_COMPRESSION_ENABLED)
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_COMPRESSION=1)
else()
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_COMPRESSION=0)
endif()

if(JSPRONET_COMPRESSION STREQUAL "zlib-ng" OR JSPRONET_COMPRESSION STREQUAL "zlib")
    target_link_libraries(JSProNet PRIVATE ${JSPRONET_ZLIB_TARGET})
    target_compile_definitions(JSProNet PRIVATE JSPRONET_HAS_ZLIB=1)
else()
    target_compile_definitions(JSProNet PRIVATE JSPRONET_HAS_ZLIB=0)
endif()

if(JSPRONET_BROTLI)
    target_link_libraries(JSProNet PRIVATE brotlienc brotlidec brotlicommon)
    target_compile_definitions(JSProNet PRIVATE JSPRONET_HAS_BROTLI=1)
else()
    target_compile_definitions(JSProNet PRIVATE JSPRONET_HAS_BROTLI=0)
endif()

if(JSPRONET_WS_DEFLATE_ENABLED)
    target_link_libraries(JSProNet PRIVATE ${JSPRONET_ZLIB_TARGET})
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_WS_DEFLATE=1)
    message(STATUS "JSProNet: WebSocket permessage-deflate enabled")
else()
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_WS_DEFLATE=0)
endif()

if(JSPRONET_HTTP2)
    target_link_libraries(JSProNet PRIVATE nghttp2)
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_HTTP2=1)
else()
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_HTTP2=0)
endif()
option(JSPRONET_TLS "Build the OpenSSL TLS backend when OpenSSL (Crypto and SSL) is available" ON)
option(JSPRONET_SCHANNEL "Build the native Windows Schannel TLS backend on Windows" ON)
set(JSPRONET_TLS_ENABLED OFF)
if(WIN32)
    target_compile_definitions(JSProNet PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(JSProNet PRIVATE ws2_32 bcrypt iphlpapi)
    if(JSPRONET_TLS)
        find_package(OpenSSL QUIET COMPONENTS Crypto SSL)
        if(OpenSSL_FOUND AND TARGET OpenSSL::SSL)
            set(JSPRONET_TLS_ENABLED ON)
        endif()
    endif()
    if(JSPRONET_TLS_ENABLED)
        target_link_libraries(JSProNet PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    if(JSPRONET_SCHANNEL)
        target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_SCHANNEL=1)
        target_link_libraries(JSProNet PRIVATE secur32 crypt32)
        message(STATUS "JSProNet: Windows Schannel TLS backend enabled")
    else()
        target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_SCHANNEL=0)
    endif()
else()
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_SCHANNEL=0)
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_link_libraries(JSProNet PRIVATE OpenSSL::Crypto)
    if(JSPRONET_TLS)
        find_package(OpenSSL QUIET COMPONENTS SSL)
        if(TARGET OpenSSL::SSL)
            set(JSPRONET_TLS_ENABLED ON)
            target_link_libraries(JSProNet PRIVATE OpenSSL::SSL)
        endif()
    endif()
endif()
if(JSPRONET_TLS_ENABLED)
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_TLS=1)
    message(STATUS "JSProNet: OpenSSL TLS backend enabled")
else()
    target_compile_definitions(JSProNet PUBLIC JSPRONET_HAS_TLS=0)
endif()

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    include(CTest)
    option(JSPRONET_BUILD_TESTS "Build transport tests" ${BUILD_TESTING})
endif()
option(JSPRONET_BUILD_FUZZERS "Build libFuzzer targets" OFF)
option(JSPRONET_OSSFUZZ "Build fuzz targets for OSS-Fuzz using LIB_FUZZING_ENGINE" OFF)
option(JSPRONET_BUILD_EXAMPLES "Build the self-contained examples under examples/" OFF)

# HTTP/2, over TLS (ALPN h2) and cleartext (h2c). Multiplexing is a protocol engine, not something
# worth re-implementing, so nghttp2 does HPACK, stream state and flow control; this library
# supplies the I/O and the handler seam.
option(JSPRONET_HTTP2 "Enable HTTP/2 (TLS ALPN h2 and cleartext h2c) through nghttp2" OFF)

# Peer comparison benchmark: builds `transport_peer_benchmark`, which measures JSProNet next to
# Boost.Beast, Drogon, uWebSockets, picohttpparser, cpp-httplib and compression libraries on the
# same inputs. Linux/GCC only, requires JSPRONET_COMPRESSION=zlib and JSPRONET_BROTLI=ON, and is
# opt-in so normal builds never fetch the peers.
option(JSPRONET_BUILD_PEER_BENCHMARK "Build the peer comparison benchmark (Linux/GCC; needs JSPRONET_COMPRESSION=zlib and JSPRONET_BROTLI=ON)" OFF)
if(JSPRONET_BUILD_PEER_BENCHMARK)
    include(cmake/PeerBenchmarkDependencies.cmake)
endif()
if(JSPRONET_BUILD_TESTS)
    if(NOT TARGET Catch2::Catch2WithMain)
        FetchContent_Declare(Catch2
            GIT_REPOSITORY https://github.com/catchorg/Catch2.git
            GIT_TAG v3.5.2 GIT_SHALLOW TRUE)
        FetchContent_MakeAvailable(Catch2)
        list(APPEND CMAKE_MODULE_PATH "${catch2_SOURCE_DIR}/extras")
    endif()
    if(TARGET Catch2)
        # Catch2 only requests C++14 for its own library, while the tests inherit C++23 from
        # JSProNet through `PUBLIC cxx_std_23`. Catch2 auto-detects C++17 features (such as the
        # `std::string_view` StringMaker) per translation unit from the language level, so on MSVC
        # the tests used to see the specialization declaration while the library was compiled
        # without its definition -> LNK2019. Keep the library and every consumer on the same
        # minimum standard so the detected feature set cannot diverge.
        target_compile_features(Catch2 PUBLIC cxx_std_17)
    endif()
    include(Catch)
    function(transport_test target source)
        add_executable(${target} tests/${source}.cpp)
        target_link_libraries(${target} PRIVATE JSProNet Catch2::Catch2WithMain)
        # clang-tidy defines __clang_analyzer__, which makes Catch2 switch TEST_CASE to an
        # experimental static-analysis macro whose DummyUse registration is flagged as throwing.
        # Keep the normal noexcept AutoReg macro instead.
        target_compile_definitions(${target} PRIVATE CATCH_CONFIG_NO_EXPERIMENTAL_STATIC_ANALYSIS_SUPPORT)
        jspronet_enable_clang_tidy(${target})
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 22)
            target_compile_definitions(${target} PRIVATE CATCH_CONFIG_NO_COUNTER)
        endif()
        catch_discover_tests(${target} TEST_PREFIX "${target}::")
    endfunction()
    transport_test(socket_readiness_test SocketReadinessTest)
    transport_test(http_request_parser_test HttpRequestParserTest)
    transport_test(http_request_reader_test HttpRequestReaderTest)
    transport_test(http_response_test HttpResponseTest)
    transport_test(types_test TypesTest)
    transport_test(security_test SecurityTest)
    transport_test(security_coverage_test SecurityCoverageTest)
    transport_test(robustness_test RobustnessTest)
    transport_test(websocket_protocol_test WebSocketProtocolTest)
    transport_test(transport_integration_test TransportIntegrationTest)
    transport_test(compression_test CompressionTest)
    transport_test(static_files_test StaticFilesTest)
    transport_test(features_test FeaturesTest)
    transport_test(tls_security_test TlsSecurityTest)
    if(JSPRONET_TLS_ENABLED AND TARGET OpenSSL::SSL AND TARGET OpenSSL::Crypto)
        # The OpenSSL TLS integration tests drive a raw OpenSSL client to exercise version
        # policy, certificate reload, mTLS and ALPN. JSProNet links OpenSSL privately, so the
        # test target carries the include directories and libraries itself.
        target_link_libraries(tls_security_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    transport_test(gap_test CoveragePathsTest)
    transport_test(deep_coverage_test CoverageDeepTest)
    if(JSPRONET_TLS_ENABLED AND TARGET OpenSSL::SSL AND TARGET OpenSSL::Crypto)
        # These OpenSSL TLS tests include OpenSSL headers directly, and JSProNet links OpenSSL
        # privately, so the test targets have to carry the include directories themselves.
        target_link_libraries(features_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        target_link_libraries(deep_coverage_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
    transport_test(client_unit_test ClientUnitTest)
    transport_test(transport_behavior_test TransportBehaviorTest)
    transport_test(http_client_test HttpClientTest)
    transport_test(websocket_client_test WebSocketClientTest)
    if(JSPRONET_HTTP2)
        # The HTTP/2 test drives a real nghttp2 *client* session, so it needs the headers that
        # `JSProNet` links privately. Without nghttp2 there is no target at all rather than an empty
        # suite that CTest would report as passing.
        transport_test(http2_test Http2Test)
        target_link_libraries(http2_test PRIVATE nghttp2)
        transport_test(http2_client_test Http2ClientTest)
    endif()
    if(WIN32)
        # Completion ports only exist on Windows, and so does this suite.
        transport_test(iocp_transport_test IocpTransportTest)
    endif()
    # Benchmarks are opt-in: built with the tests, never registered with CTest, so CI keeps its
    # runtime and the numbers are only produced when someone asks for them.
    add_executable(transport_benchmark tests/BenchmarkTest.cpp)
    jspronet_enable_clang_tidy(transport_benchmark)
    target_link_libraries(transport_benchmark PRIVATE JSProNet Catch2::Catch2WithMain)
    target_compile_definitions(transport_benchmark PRIVATE CATCH_CONFIG_NO_EXPERIMENTAL_STATIC_ANALYSIS_SUPPORT)

    # Load/soak harness. Also opt-in and never registered with CTest: it runs for seconds to
    # minutes by design, and asserts on resident memory and descriptor counts rather than on return
    # values, which is not something a unit-test runner should gate on.
    add_executable(transport_load tests/LoadTest.cpp)
    jspronet_enable_clang_tidy(transport_load)
    target_link_libraries(transport_load PRIVATE JSProNet)
    if(JSPRONET_HTTP2)
        # The `--h2` mode drives a real nghttp2 client session, like `http2_test`; the library
        # links nghttp2 privately, so the harness needs its own link to reach the headers.
        target_link_libraries(transport_load PRIVATE nghttp2)
    endif()
    
    if(WIN32)
        # Psapi for memory counters, DbgHelp for the crash backtrace.
        target_link_libraries(transport_load PRIVATE Psapi Dbghelp)
    endif()

    # Fault injection wraps libc symbols, which needs GNU ld's `--wrap`: the suite only does real
    # work on Linux. The target is still created everywhere so the source has a compile command in
    # the compilation database - a file with no entry is analysed with guessed flags, and the whole
    # of it then greys out because `wslay/wslay.h` cannot be found.
    transport_test(socket_fault_test SocketFaultTest)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_libraries(socket_fault_test PRIVATE wslay)
        target_link_options(socket_fault_test PRIVATE
            -Wl,--wrap=socket -Wl,--wrap=bind -Wl,--wrap=setsockopt
            -Wl,--wrap=listen -Wl,--wrap=getsockname -Wl,--wrap=connect
            -Wl,--wrap=accept -Wl,--wrap=accept4 -Wl,--wrap=fcntl -Wl,--wrap=send -Wl,--wrap=recv -Wl,--wrap=poll
            -Wl,--wrap=wslay_event_context_server_init -Wl,--wrap=wslay_event_recv
            -Wl,--wrap=wslay_event_send -Wl,--wrap=wslay_event_queue_msg)
    endif()

    transport_test(coverage_fault_test CoverageFaultTest)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(coverage_fault_test PRIVATE
            -Wl,--wrap=RAND_bytes -Wl,--wrap=EVP_Digest -Wl,--wrap=send -Wl,--wrap=setsockopt
            -Wl,--wrap=epoll_create1 -Wl,--wrap=epoll_ctl -Wl,--wrap=epoll_wait
            -Wl,--wrap=wslay_event_queue_msg_ex -Wl,--wrap=pthread_setname_np
            -Wl,--wrap=getaddrinfo -Wl,--wrap=freeaddrinfo -Wl,--wrap=gethostname
            -Wl,--wrap=getifaddrs -Wl,--wrap=freeifaddrs -Wl,--wrap=inet_ntop)
        if(JSPRONET_TLS_ENABLED AND TARGET OpenSSL::SSL)
            target_link_options(coverage_fault_test PRIVATE
                -Wl,--wrap=SSL_CTX_new -Wl,--wrap=SSL_CTX_ctrl
                -Wl,--wrap=SSL_CTX_set_default_verify_paths -Wl,--wrap=SSL_CTX_check_private_key
                -Wl,--wrap=SSL_new -Wl,--wrap=jspronet_openssl_socket_bio)
        endif()
        if(JSPRONET_COMPRESSION STREQUAL "zlib" OR JSPRONET_COMPRESSION STREQUAL "zlib-ng")
            target_compile_definitions(coverage_fault_test PRIVATE COVERAGE_FAULT_ZLIB=1)
            target_link_options(coverage_fault_test PRIVATE
                -Wl,--wrap=deflateInit2_ -Wl,--wrap=inflateInit2_ -Wl,--wrap=deflate -Wl,--wrap=inflate)
        endif()
        if(JSPRONET_BROTLI)
            target_compile_definitions(coverage_fault_test PRIVATE COVERAGE_FAULT_BROTLI=1)
            target_link_options(coverage_fault_test PRIVATE
                -Wl,--wrap=BrotliEncoderMaxCompressedSize -Wl,--wrap=BrotliEncoderCompress
                -Wl,--wrap=BrotliDecoderCreateInstance)
        endif()
    endif()
endif()

# Target server for the external security-stress suite (scripts/security-stress.sh): h2spec,
# h2load, slowhttptest, websocat, nikto and raw probes point at it. These are standalone harnesses
# rather than Catch2 tests, so they are created even when `JSPRONET_BUILD_TESTS=OFF`: the hardened
# scanner job configures with tests disabled and still builds `security_server_secure`.
add_executable(security_server tests/SecurityServer.cpp)
jspronet_enable_clang_tidy(security_server)
target_link_libraries(security_server PRIVATE JSProNet)
# Same external suite, but the target goes through `transport::Secure` so the hardened policy
# layer (reverse-proxy profile) is what the probes exercise.
add_executable(security_server_secure tests/SecurityServerSecure.cpp)
jspronet_enable_clang_tidy(security_server_secure)
target_link_libraries(security_server_secure PRIVATE JSProNet)

# Opt-in examples (REST API + JSON, WebSocket client). They are a separate CMake project so they
# can also be configured on their own; see examples/README.md.
if(JSPRONET_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

# Fuzzers are opt-in and never built by default: they need Clang's libFuzzer runtime, which is
# absent from a normal MSVC or GCC toolchain. Rather than keying the gate on a compiler name, the
# option is honoured only if a minimal target actually links - on Windows with an MSVC target the
# runtime resolves against the Visual Studio sanitizer libraries and fails to link, and a configure
# that silently produced broken targets would be worse than one that says why it skipped them.
if(JSPRONET_BUILD_FUZZERS)
    # A seed corpus turns the first second of fuzzing into something useful instead of noise.
    # Each entry is a well-formed message so mutations start from a valid parse.
    set(corpus "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus")
    file(GLOB corpus_entries "${corpus}/*")
    if(NOT corpus_entries)
        message(STATUS "JSProNet: fuzzers enabled without a seed corpus (${corpus} is empty)")
    endif()

    if(JSPRONET_OSSFUZZ)
        # OSS-Fuzz supplies the compiler, coverage/sanitizer flags and the fuzzing engine through
        # its environment. Hard-coding any of them here would break the builds for other engines
        # (AFL, Honggfuzz, Centipede) and for the coverage job.
        if("$ENV{LIB_FUZZING_ENGINE}" STREQUAL "")
            message(FATAL_ERROR
                "JSPRONET_OSSFUZZ=ON requires LIB_FUZZING_ENGINE to be set in the environment")
        endif()
        separate_arguments(_jspronet_fuzz_engine UNIX_COMMAND "$ENV{LIB_FUZZING_ENGINE}")
        foreach(harness FuzzHttpRequestParser FuzzWebSocketHandshake FuzzWebSocketProtocol FuzzSecurityParsers)
            add_executable(${harness} fuzz/${harness}.cpp)
            target_link_libraries(${harness} PRIVATE JSProNet)
            jspronet_enable_clang_tidy(${harness})
            target_link_options(${harness} PRIVATE ${_jspronet_fuzz_engine})
        endforeach()
    else()
        include(CheckCXXSourceCompiles)
        set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer")
        # No `main` here on purpose: libFuzzer supplies one, so a probe that defines its own fails to
        # link with a duplicate symbol and would report the runtime as missing on every toolchain.
        check_cxx_source_compiles("
            #include <cstddef>
            #include <cstdint>
            extern \"C\" int LLVMFuzzerTestOneInput(std::uint8_t const*, std::size_t) { return 0; }
        " JSPRONET_HAS_LIBFUZZER)
        unset(CMAKE_REQUIRED_FLAGS)

        if(JSPRONET_HAS_LIBFUZZER)
            # One executable per harness. They are not registered with CTest: a fuzzer runs for as long
            # as it is told to, which does not fit a test runner, and the CI job drives them directly.
            foreach(harness FuzzHttpRequestParser FuzzWebSocketHandshake FuzzWebSocketProtocol FuzzSecurityParsers)
                add_executable(${harness} fuzz/${harness}.cpp)
                target_link_libraries(${harness} PRIVATE JSProNet)
                jspronet_enable_clang_tidy(${harness})
                target_compile_options(${harness} PRIVATE -fsanitize=fuzzer,address,undefined -g)
                target_link_options(${harness} PRIVATE -fsanitize=fuzzer,address,undefined)
            endforeach()
        else()
            message(STATUS
                "JSProNet: JSPRONET_BUILD_FUZZERS=ON but -fsanitize=fuzzer does not link with this "
                "toolchain; fuzz targets skipped. Use Clang on Linux or macOS.")
        endif()
    endif()
endif()
