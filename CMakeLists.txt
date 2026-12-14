cmake_minimum_required(VERSION 3.20)
project(JSProNet VERSION 2.0.0 LANGUAGES C CXX)

include(FetchContent)
if(NOT TARGET alx-home::jsprocpp)
    # Pinned to a commit so the sanitizer jobs see the same library as a release build. It has to
    # be recent enough to carry both the Handle/trampoline fix for the `-fsanitize=vptr` downcast
    # (Handle.inl) and the cpp_utils Pool pin that constructs its dispatcher's done_/dispatch_cv_
    # before starting the thread (otherwise ThreadSanitizer reports a race in every pool).
    FetchContent_Declare(jsprocpp
        GIT_REPOSITORY https://github.com/alx-home/JSProCpp.git
        GIT_TAG 86e029e38b5e0b8878d0242d7c31e61a5d4a32ca)
    FetchContent_MakeAvailable(jsprocpp)
endif()

FetchContent_Declare(llhttp
    GIT_REPOSITORY https://github.com/nodejs/llhttp.git
    GIT_TAG release/v9.3.0 GIT_SHALLOW TRUE SOURCE_SUBDIR unused)
FetchContent_Declare(wslay
    GIT_REPOSITORY https://github.com/tatsuhiro-t/wslay.git
    GIT_TAG release-1.1.1 GIT_SHALLOW TRUE SOURCE_SUBDIR unused)
FetchContent_MakeAvailable(llhttp wslay)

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
    target_compile_options(wslay PRIVATE "/FI${CMAKE_CURRENT_SOURCE_DIR}/src/WslayCompat.h")
endif()

win32_library(TARGET_NAME JSProNet
    STATIC
    FILES
        src/Acceptor.cpp
src/AsyncSocket.cpp
        src/SocketPlatform.cpp
        src/SocketReadiness.cpp
        src/IoBackendEpoll.cpp
src/IoBackendPoll.cpp
src/IocpProactor.cpp
src/Observability.cpp
src/Tls.cpp
src/Transport.cpp
src/TransportIocp.cpp
        src/HttpRequestParser.cpp
        src/HttpRequestReader.cpp
        src/HttpResponse.cpp
src/Server.cpp
        src/WebSocketHandshake.cpp
        src/WebSocketProtocol.cpp
        src/WebSocketStream.cpp
)
add_library(alx-home::jspronet ALIAS JSProNet)
target_compile_features(JSProNet PUBLIC cxx_std_23)
target_include_directories(JSProNet PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(JSProNet PUBLIC alx-home::jsprocpp PRIVATE llhttp wslay)
if(WIN32)
    target_compile_definitions(JSProNet PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(JSProNet PRIVATE ws2_32 bcrypt)
else()
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_link_libraries(JSProNet PRIVATE OpenSSL::Crypto)
endif()

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    include(CTest)
    option(JSPRONET_BUILD_TESTS "Build transport tests" ${BUILD_TESTING})
endif()
option(JSPRONET_BUILD_FUZZERS "Build libFuzzer targets" OFF)
if(JSPRONET_BUILD_TESTS)
    if(NOT TARGET Catch2::Catch2WithMain)
        FetchContent_Declare(Catch2
            GIT_REPOSITORY https://github.com/catchorg/Catch2.git
            GIT_TAG v3.5.2 GIT_SHALLOW TRUE)
        FetchContent_MakeAvailable(Catch2)
        list(APPEND CMAKE_MODULE_PATH "${catch2_SOURCE_DIR}/extras")
    endif()
    include(Catch)
    function(transport_test target source)
        add_executable(${target} tests/${source}.cpp)
        target_link_libraries(${target} PRIVATE JSProNet Catch2::Catch2WithMain)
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
    transport_test(robustness_test RobustnessTest)
    transport_test(websocket_protocol_test WebSocketProtocolTest)
    transport_test(transport_integration_test TransportIntegrationTest)
    if(WIN32)
        # Completion ports only exist on Windows, and so does this suite.
        transport_test(iocp_transport_test IocpTransportTest)
    endif()
    # Benchmarks are opt-in: built with the tests, never registered with CTest, so CI keeps its
    # runtime and the numbers are only produced when someone asks for them.
    add_executable(transport_benchmark tests/BenchmarkTest.cpp)
    target_link_libraries(transport_benchmark PRIVATE JSProNet Catch2::Catch2WithMain)

    # Load/soak harness. Also opt-in and never registered with CTest: it runs for seconds to
    # minutes by design, and asserts on resident memory and descriptor counts rather than on return
    # values, which is not something a unit-test runner should gate on.
    add_executable(transport_load tests/LoadTest.cpp)
    target_link_libraries(transport_load PRIVATE JSProNet)
    if(WIN32)
        # Psapi for memory counters, DbgHelp for the crash backtrace.
        target_link_libraries(transport_load PRIVATE Psapi Dbghelp)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        transport_test(socket_fault_test SocketFaultTest)
        target_link_libraries(socket_fault_test PRIVATE wslay)
        target_link_options(socket_fault_test PRIVATE
            -Wl,--wrap=socket -Wl,--wrap=bind -Wl,--wrap=setsockopt
            -Wl,--wrap=listen -Wl,--wrap=getsockname -Wl,--wrap=connect
            -Wl,--wrap=accept -Wl,--wrap=send -Wl,--wrap=recv -Wl,--wrap=poll
            -Wl,--wrap=wslay_event_context_server_init -Wl,--wrap=wslay_event_recv
            -Wl,--wrap=wslay_event_send -Wl,--wrap=wslay_event_queue_msg)
    endif()
endif()

# Fuzzers are opt-in and never built by default: they need Clang's libFuzzer runtime, which is
# absent from a normal MSVC or GCC toolchain. Rather than keying the gate on a compiler name, the
# option is honoured only if a minimal target actually links - on Windows with an MSVC target the
# runtime resolves against the Visual Studio sanitizer libraries and fails to link, and a configure
# that silently produced broken targets would be worse than one that says why it skipped them.
if(JSPRONET_BUILD_FUZZERS)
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
        foreach(harness FuzzHttpRequestParser FuzzWebSocketHandshake FuzzWebSocketProtocol)
            add_executable(${harness} fuzz/${harness}.cpp)
            target_link_libraries(${harness} PRIVATE JSProNet)
            target_compile_options(${harness} PRIVATE -fsanitize=fuzzer,address,undefined -g)
            target_link_options(${harness} PRIVATE -fsanitize=fuzzer,address,undefined)
        endforeach()

        # A seed corpus turns the first second of fuzzing into something useful instead of noise.
        # Each entry is a well-formed message so mutations start from a valid parse.
        set(corpus "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus")
        file(GLOB corpus_entries "${corpus}/*")
        if(NOT corpus_entries)
            message(STATUS "JSProNet: fuzzers enabled without a seed corpus (${corpus} is empty)")
        endif()
    else()
        message(STATUS
            "JSProNet: JSPRONET_BUILD_FUZZERS=ON but -fsanitize=fuzzer does not link with this "
            "toolchain; fuzz targets skipped. Use Clang on Linux or macOS.")
    endif()
endif()
