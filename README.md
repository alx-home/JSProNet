<p align="center">
    <a style="text-decoration: none; display: inline-block;" href="https://github.com/alx-home/JSProNet/actions/workflows/build.yml">
        <img alt="Build" src="https://github.com/alx-home/JSProNet/actions/workflows/build.yml/badge.svg">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://github.com/alx-home/JSProNet/actions/workflows/stress.yml">
        <img alt="Build" src="https://github.com/alx-home/JSProNet/actions/workflows/stress.yml/badge.svg">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://github.com/alx-home/JSProNet/actions/workflows/security.yml">
        <img alt="Build" src="https://github.com/alx-home/JSProNet/actions/workflows/security.yml/badge.svg">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://sonarqube.alex-home.fr/dashboard?id=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d">
        <img alt="Quality Gate Status" src="https://sonarqube.alex-home.fr/api/project_badges/measure?project=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d&metric=alert_status">
    </a>
</p>
<p align="center">
    <a style="text-decoration: none; display: inline-block;" href="https://codecov.io/gh/alx-home/JSProNet">
        <img alt="codecov" src="https://codecov.io/gh/alx-home/JSProNet/graph/badge.svg">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://sonarqube.alex-home.fr/dashboard?id=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d">
        <img alt="Coverage" src="https://sonarqube.alex-home.fr/api/project_badges/measure?project=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d&metric=coverage">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://sonarqube.alex-home.fr/dashboard?id=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d">
        <img alt="Duplicated Lines (%)" src="https://sonarqube.alex-home.fr/api/project_badges/measure?project=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d&metric=duplicated_lines_density">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://sonarqube.alex-home.fr/dashboard?id=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d">
        <img alt="Security Hotspots" src="https://sonarqube.alex-home.fr/api/project_badges/measure?project=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d&metric=security_hotspots">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://sonarqube.alex-home.fr/dashboard?id=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d">
        <img alt="Security Issues" src="https://sonarqube.alex-home.fr/api/project_badges/measure?project=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d&metric=software_quality_security_issues">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://sonarqube.alex-home.fr/dashboard?id=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d">
        <img alt="Reliability Rating" src="https://sonarqube.alex-home.fr/api/project_badges/measure?project=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d&metric=software_quality_reliability_rating">
    </a>
</p>

<p align="center">
	<img src=".github/logo.svg" alt="alx-home JSProNet logo" width="560">
</p>

<h1 align="center">alx-home JSProNet</h1>

<p align="center">
<strong>Cross‑platform HTTP and WebSocket server library for modern c++23 — powered by JSProCpp promises, coroutine‑native, and Boost‑free.</strong>
</p>

<p align="center">
Wait on sockets through a readiness poller, read requests with <code>co_await</code>, answer with <code>HttpResponse</code>, and upgrade to a <code>WebSocketStream</code> — built on llhttp and wslay instead of Boost.
</p>

```cpp
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketStream.h>

int main() {
   transport::ServerConfig config{};
   config.port_          = 8080;
   config.allowed_hosts_ = {"localhost", "127.0.0.1"};  // also admits same-origin WebSocket

   auto server = transport::Server::Create(config);

   // Plain HTTP: every path gets a text answer.
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, "hello " + std::string{request.Target()});
   });

   // WebSocket on the same port: echo every message back.
   server->OnUpgrade([](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
      return Promise<void>{[raw = request.Raw(), limits = request.ConfiguredLimits(), socket]() -> Promise<void> {
         auto stream = co_await transport::WebSocketStream::Accept(socket, raw, limits);
         while (auto message = co_await stream->Read()) {
            co_await stream->WriteText(*message);
         }
      }};
   });

   server->Run().WaitDone();  // one call to serve
}
```

---

## Why this library exists

Boost.Asio and Boost.Beast can do almost anything, but they are large, and combining their executors and strands with your own threads makes multithreaded code and clean shutdown hard to get right.
JavaScript servers, on the other hand, read like a story: await a request, write a response, await the next message.

This library brings that experience to C++ on top of [JSProCpp](https://github.com/alx-home/JSProCpp) promises:

- **Promise‑native I/O** (every accept wait, read, write and upgrade is a `Promise` you can `co_await` or chain)
- **One call to serve** (`Server` owns the listener, the worker pool, keep-alive, deadlines, connection caps and graceful drain)
- **A dedicated poller** (`SocketReadiness` waits on sockets with `poll`/`WSAPoll` or Linux `epoll`; your `Pool` runs the continuations, and `ServerConfig::pollers_` can shard connections over several pollers)
- **Small dependencies** ([llhttp](https://github.com/nodejs/llhttp) for HTTP/1.1, [wslay](https://github.com/tatsuhiro-t/wslay) for WebSocket frames, BCrypt on Windows or OpenSSL libcrypto on Linux for SHA‑1 — no Boost; OpenSSL `libssl` and Brotli are only linked when the optional TLS backend or coder is enabled and found, zlib for response or WebSocket compression, nghttp2 for HTTP/2, and Windows uses the built-in Schannel provider)
- **Bounded by default** (runtime-configurable header, body and message size limits, per-phase deadlines, 2 MiB of WebSocket output backpressure)
- **Typed surface** (`Status`, `Method` and `Header` enums instead of status lines and string comparisons; `ErrorCode` errors you can switch on)
- **Customizable by design** (an `ITransport` seam: TLS, a test double, or an in-memory pipe is a class you write, not a build flag)
- **Deterministic shutdown** (`Drain()` stops accepting, asks peers to close, waits, then force-closes; `Stop()` rejects pending work so every coroutine unwinds)
- **Socket‑free building blocks** (the parser, handshake and framing work on plain bytes, so they are easy to test)

If you can write a JSProCpp coroutine, you can write a JSProNet server.

### Fast, and measured

The promise layer costs little because it does little: a wait that can be satisfied immediately is one `recv` and one coroutine resume, a wait that blocks is one poll wake and one cross-thread dispatch. Its allocation footprint is small too: JSProNet pins a JSProCpp revision whose resolver and resolve/reject handles share one control block, resolved values are stored inline, and `CVPromise`/`StatePromise` allocate wait cycles only when a waiter asks for one. The Release benchmark suite measures parsing, serialization, WebSocket framing, loopback round trips, readiness batching, gathered sends and the promise layer, reporting wall time, process CPU time and calibrated cycles per operation. The numbers are **not hand-maintained**: the [Benchmark workflow](.github/workflows/benchmark.yml) runs on every push to `master`, measures JSProNet next to widely used peer libraries (Boost.Beast, Drogon, uWebSockets, picohttpparser, cpp-httplib, libdeflate, zlib, Brotli) in the same process on the same runner, publishes the comparison in [Performance](#performance) through a pull request only when the hardware-normalised peer ratios move beyond tolerance, and opens a `performance-regression` issue when JSProNet loses ground against a peer. See [Performance](#performance) for the generated results and [Benchmark automation](#benchmark-automation) for how they are produced.


## At a glance

| Capability | What you get |
| --- | --- |
| **One-call server** | **`Server`**: listener, worker pool, keep-alive, limits, deadlines, connection caps and `Drain()` in one object |
| Request body streaming | `Server::OnRequest(StreamingRequestHandler)` + `RequestStream`: read fixed-length or chunked uploads chunk by chunk instead of buffering them whole |
| Routing and query strings | `Router`: method + `/users/:id` / wildcard patterns, path parameters, `405` with `Allow`; `ParseQuery`/`QueryValue` and `Request::Query` percent-decode parameters |
| Cookies and sessions | `Cookie`/`ParseCookies`/`FindCookie`, `HttpResponse::AddCookie`; `SessionStore` with random 256-bit IDs, expiry, `HttpOnly`/`SameSite` cookies and in-memory data; `SecurityPolicy` sessions use the pluggable `ISessionStore` (default `InMemorySessionStore`) for shared/multi-instance deployments |
| Built-in TLS backends | `OpenSslTlsEngine` / `OpenSslClientTlsEngine` built when `JSPRONET_TLS` finds OpenSSL; on Windows `SchannelTlsEngine` / `SchannelClientTlsEngine` built with the native Windows Schannel backend (`JSPRONET_SCHANNEL`); client engines send SNI, offer ALPN and verify the chain and hostname; server engines support configurable TLS version policy, ALPN and certificate hot reload (`ReloadTls`), with cipher policy and mutual TLS on OpenSSL only; readiness poller only (no completion-port decoration); `NullTlsEngine` stays the default |
| Security hardening | **`transport::Secure` + `SecurityPolicy`**: `LOCAL` / `REVERSE_PROXY` / `DIRECT` profiles, shared-secret / bearer / query-token / session authentication, constant-time comparisons, origin checks, per-client rate limiting, optional auto-ban (off by default), hardened headers/CSP/HSTS, request IDs, JSON access logs and bootstrap session cookies - see [Security policy and internet exposure](#security-policy-and-internet-exposure) |
| Rotating access logs | `RotatingLogSink`: size-based rotation and retention for the JSON access log (`log_file_`, `log_max_bytes_`, `log_max_files_`); write failures degrade to `Healthy() == false` without throwing |
| PROXY protocol | `ServerConfig::proxy_protocol_` reads a HAProxy PROXY protocol v1 header from the load balancer and uses its client address for policy, rate limiting and logs |
| Concurrency budget | `ServerConfig::max_in_flight_requests_` bounds simultaneous handler executions across HTTP/1.1, HTTP/2, streaming and upgrades; excess requests receive `503 Service Unavailable` with `Retry-After` |
| HTTP/2 over TLS | With `JSPRONET_HTTP2=ON`: ALPN negotiation (`h2` / `http/1.1`) on the OpenSSL and Schannel server engines when `alpn_protocols_` advertises `"h2"`; `Secure` keeps cleartext `h2c` disabled and serves HTTP/2 only when ALPN selects `h2` |
| JSON | Not bundled: parse and serialize bodies with [alx-home/json](https://github.com/alx-home/json), a C++20 typed JSON library with reflection |
| Promise-based sockets | `AsyncSocket::Read`, `Write`, `Stop`, with one read and one write in flight |
| Promise runtime | JSProCpp promises with a single control block for a resolver and its handles, inline value storage, an allocation-free condition variable, lazy `CVPromise`/`StatePromise` wait cycles and contended-only mutex waiters |
| Shared readiness poller | `SocketReadiness::Wait(socket, Event::READ[, deadline])`, `Cancel`, `Stop`, and `Retain()` for a lease that outlives the facade |
| Accept loop | `Acceptor`: backlog draining, `EMFILE` back-off, connection ceiling with 503 shedding |
| HTTP/1.1 requests | `HttpRequestReader::Read` → `HttpRequest` (typed method, target, version, headers, upgrade flag, leftover bytes) |
| HTTP responses | `HttpResponse::Text`/`Json`/`Empty`/`Redirect` with a byte-accurate `Content-Length` |
| WebSocket server streams | `WebSocketStream::Accept`, `Read`, `WriteText`, `WriteBinary`, `Stop`, `Stopped`, with optional `permessage-deflate` |
| Socket-free protocol pieces | `HttpRequestParser`, `WebSocketHandshake::Accept`, `WebSocketProtocol` |
| Pluggable transport | `ITransport` / `PlainTransport`, injected per connection through `ITlsEngine` |
| Observability | `Metrics` counters, `Metrics::Sink`, `LogSink`, injectable `Clock` (see [Observability](#observability) for which counters are maintained) |
| Content coding | `CompressionPolicy`: gzip (zlib or zlib-ng) and optional brotli, RFC 9110 negotiation, `Vary` |
| Static files | `StaticFiles`: MIME by extension, embedded or mapped resources, mount prefix, SPA fallback, `Cache-Control` |
| HTTP/2 | `JSPRONET_HTTP2`: HTTP/2 through nghttp2 over TLS (ALPN `h2`) and cleartext `h2c` on the same port as HTTP/1.1, multiplexed streams |
| HTTP/1.1 client | **`HttpClient`**: GET/POST, keep-alive pool, redirects, gzip/brotli decoding, pluggable client TLS |
| HTTP/2 client | **`HttpClient`** / **`Http2ClientConnection`**: multiplexed streams, negotiated via ALPN `h2` or cleartext prior knowledge |
| WebSocket client | **`WebSocketClient`** / `WebSocketStream::Connect`: `ws://`/`wss://` upgrade, masked client frames, text and binary, optional `permessage-deflate` |
| HTTP conformance | `HEAD` returns `GET` headers with no body on both protocols; `Expect: 100-continue`; generated `Date` on non-1xx responses; request smuggling rejected |
| I/O backends | `IIoBackend`: portable `poll`/`WSAPoll`, `epoll` on Linux (the default there), and a Windows I/O completion-port transport (`ServerConfig::proactor_threads_`) |
| TLS seam | `ServerConfig::tls_` (`ITlsEngine`) and `HttpClientConfig::tls_` (`IClientTlsEngine`): null engines by default (no connection is secured); optional OpenSSL/Schannel backends when built, or your own engine |
| Runtime limits | `Limits`, `Timeouts`, `ConnectionPolicy` - all configurable, no rebuild |
| Benchmarks | `transport_benchmark`: wall-clock **and** CPU time per operation, calibrated cycles, per-core throughput; README results refreshed on every push by the [Benchmark workflow](.github/workflows/benchmark.yml) |
| Platforms | Windows (Winsock 2, `WSAPoll`/IOCP, BCrypt/Schannel) and Linux (`poll`/`epoll`, OpenSSL libcrypto); the server listens on IPv4 or IPv6 literals, the client dials IPv4 and IPv6 |

## Contents

- [Thread safety](#thread-safety)
- [Requirements](#requirements)
- [Install instructions](#install-instructions)
- [Quick start](#quick-start)
- [`Server`: the one-call facade](#server-the-one-call-facade)
- [Routing, streaming, cookies, sessions and TLS](#routing-streaming-cookies-sessions-and-tls)
- [Security policy and internet exposure](#security-policy-and-internet-exposure)
- [Client (HTTP/1.1, WebSocket and HTTP/2)](#client-http11-websocket-and-http2)
- [Basic usage](#basic-usage)
- [Quick Card](#quick-card)
- [Socket readiness and the completion pool](#socket-readiness-and-the-completion-pool)
- [Listening and accepting](#listening-and-accepting)
- [`AsyncSocket`](#asyncsocket)
- [Reading HTTP requests](#reading-http-requests)
- [Writing HTTP responses](#writing-http-responses)
- [WebSocket streams](#websocket-streams)
- [Socket-free building blocks](#socket-free-building-blocks)
- [Transport and TLS](#transport-and-tls)
- [Limits](#limits)
- [Lifetime and shutdown](#lifetime-and-shutdown)
- [Error reference](#error-reference)
- [Scope and non-goals](#scope-and-non-goals)
- [Compression](#compression)
- [Static files](#static-files)
- [HTTP/2](#http2)
- [Performance](#performance)
- [Testing and coverage](#testing-and-coverage)
- [Build](#build)
- [License](#license)


## Thread safety

Every asynchronous call returns a JSProCpp `Promise`, and completions run on the `Pool` given to `SocketReadiness`.

| Type | Thread safety |
| --- | --- |
| `SocketReadiness` | `Wait`, `Cancel` and `Stop` from any thread. Waits complete on a pool worker. |
| `AsyncSocket` | `Read`, `Write`, `WriteMany` and `Stop` from any thread. One `Read` and one `Write` may be in flight at the same time; a second concurrent call of the same direction fails with `std::logic_error` (`A socket operation is already in progress`) when the operation starts. |
| `HttpRequestReader` | Keeps no state between calls. While it runs, it is the socket's reader. |
| `WebSocketStream` | `WriteText`, `Stop` and `Stopped` from any thread. `Read` is not guarded: keep a single reader. |
| `HttpRequestParser`, `WebSocketProtocol` | Not synchronized: one instance per connection, with calls serialized by its owner (`WebSocketStream` does this for you). |
| `HttpResponse`, `WebSocketHandshake`, `SocketPlatform` static functions | Plain values and functions without shared state. |

> ⚠️ Note: a coroutine resumes on whichever pool worker completes its wait, so it may continue on a different thread after every `co_await`. Avoid `thread_local` state in handlers.

> ⚠️ Note: avoid blocking pool workers, for example with `WaitDone()` inside a handler. Each blocked worker is one thread fewer to run completions, and blocking all of them stalls the server.


## Requirements

- `C++23` compiler: GCC 14+ or Clang 20 on Linux, MSVC or clang-cl on Windows (the CI toolchains). GCC 13 and Clang 18 cannot build it. Clang-cl must also be compatible with the installed MSVC STL; CI uses LLVM 22.1.7.
- `CMake 3.20+`.
- Windows or Linux. Other POSIX systems are untested.
- On Linux, OpenSSL's crypto library and headers (`libssl-dev` on Debian and Ubuntu) for the handshake's SHA-1. Windows uses the built-in BCrypt API; the Windows Schannel TLS backend uses only the system `secur32` and `crypt32` libraries.
- `Git` access if CMake needs to fetch **JSProCpp**, **llhttp**, **wslay** or, for the tests, **Catch2**.

## Install instructions

Choose one of the following installation methods.

#### Option 1: CMake (`FetchContent`)

Add `JSProNet` directly to your CMake project:

- If `alx-home::jsprocpp` is not available, `JSProNet` fetches JSProCpp at a pinned commit, which in turn fetches `build_tools` and `cpp_utils` when they are missing.
- llhttp (`release/v9.3.0`) and wslay (`release-1.1.1`) are always fetched and built as static libraries.

```cmake
include(FetchContent)

FetchContent_Declare(
	jspronet
	GIT_REPOSITORY https://github.com/alx-home/JSProNet.git
	GIT_TAG master
)

FetchContent_MakeAvailable(jspronet)

target_link_libraries(your_target PRIVATE alx-home::jspronet)
```

Pin `GIT_TAG` to a commit hash or a tag for reproducible builds.

#### Option 2: Git submodule

```powershell
git submodule add https://github.com/alx-home/JSProNet.git submodules/JSProNet
```

```cmake
add_subdirectory(submodules/JSProNet)

target_link_libraries(your_target PRIVATE alx-home::jspronet)
```

> ⚠️ Note: `JSProNet` declares its target with `win32_library` from alx-home [build_tools](https://github.com/alx-home/build_tools). When `JSProNet` fetches JSProCpp, that helper comes with it. If your project provides `alx-home::jsprocpp` without build_tools (for example through `find_package`), make `win32_library` available before adding `JSProNet`.

### Usage examples

- [Basic usage](#basic-usage) below is a complete HTTP and WebSocket echo server.
- The [loopback integration test](tests/TransportIntegrationTest.cpp) drives an HTTP upgrade and WebSocket frames over real TCP sockets.
- The self-contained [examples/](examples/README.md) folder builds a JSON REST API (typed `alx-home/json` structs, CRUD, a `/ws` echo endpoint) and a native WebSocket client, plus reverse-proxy templates. Turn it on with `-DJSPRONET_BUILD_EXAMPLES=ON` (`jspronet_example_rest_api`, `jspronet_example_websocket_client`), or configure `examples/` as a standalone CMake project that fetches JSProNet and alx-home/json.

### Useful cache variables

- `JSPRONET_BUILD_TESTS` builds the Catch2 tests. It exists only when `JSProNet` is the top-level project, where it defaults to `BUILD_TESTING` (`ON` unless you turn it off). As a subproject, the tests are not built unless you set it to `ON`.
- `JSPRONET_BUILD_EXAMPLES` (default `OFF`) builds the targets under [examples/](examples/README.md) (`jspronet_example_rest_api` and `jspronet_example_websocket_client`). The examples follow the same clang-tidy/clangd settings as the library when those checks are enabled.
- `JSPRONET_CLANG_TIDY` (default `ON`) runs `clang-tidy` on every JSProNet translation unit as part of the normal compilation, through CMake's `CXX_CLANG_TIDY` target property and the repository's `.clang-tidy`; fetched dependencies are not linted. Only LLVM 22 or newer is accepted (older binaries are treated as unavailable and disable the check). If no `clang-tidy` executable is found, configure prints a warning and skips it. `JSPRONET_CLANG_TIDY_EXECUTABLE` overrides the auto-detected binary (searched as `clang-tidy-22`, then `clang-tidy`). `JSPRONET_CLANG_TIDY_STRICT=ON` makes findings fail the build; it defaults to `ON`. The GitHub test workflows install `clang-tidy` and compile with the option enabled.
- `JSPRONET_CLANGD` (default `ON`) runs `clangd --check` on every JSProNet translation unit as a build dependency, so editor diagnostics fail the build the same way `clang-tidy` findings do. It needs LLVM 22 or newer and a Ninja or Makefiles generator (for `compile_commands.json`); `JSPRONET_CLANGD_EXECUTABLE` overrides the auto-detected binary.
- `JSPRONET_COMPRESSION` (`none`/`zlib`/`zlib-ng`), `JSPRONET_BROTLI`, `JSPRONET_WS_DEFLATE` (default `ON`) and `JSPRONET_HTTP2` control content coding, WebSocket `permessage-deflate` and HTTP/2 (over TLS through ALPN `h2` and cleartext `h2c`); see [Compression](#compression) and [HTTP/2](#http2).
- `JSPRONET_TLS` (default `ON`, OpenSSL when found) and `JSPRONET_SCHANNEL` (default `ON` on Windows) enable the built-in TLS backends; see [Built-in TLS](#built-in-tls-openssl-and-schannel).
- `JSPROCPP_FETCH_BUILD_TOOLS`, `JSPROCPP_BUILD_TOOLS_GIT_REPOSITORY`, `JSPROCPP_BUILD_TOOLS_GIT_TAG`, `JSPROCPP_FETCH_CPP_UTILS`, `JSPROCPP_CPP_UTILS_GIT_REPOSITORY` and `JSPROCPP_CPP_UTILS_GIT_TAG` apply when `JSProNet` fetches JSProCpp (see the [JSProCpp README](https://github.com/alx-home/JSProCpp#useful-cache-variables)).
- CMake's `FETCHCONTENT_SOURCE_DIR_<NAME>` variables point a dependency at a local checkout for offline or mirrored builds: `JSPROCPP`, `LLHTTP`, `WSLAY`, `NGHTTP2` and `CATCH2`, plus JSProCpp's `ALX_HOME_BUILD_TOOLS` and `ALX_HOME_CPP_UTILS`. For the standalone [examples/](examples/README.md) build, add `JSPRONET` and `JSON` (alx-home/json's own dependency names are `BUILD_TOOLS` and `CPP_UTILS`). A local llhttp checkout needs the release layout (a `release/*` branch, which contains the generated C sources).

## Quick start

Build and test from this folder. On Windows, run the commands from a Visual Studio Developer PowerShell so that Ninja finds the compiler. On Linux, if the default compiler is older than the ones in [Requirements](#requirements), add `-DCMAKE_CXX_COMPILER=g++-14` (or `clang++-20`) to the first command.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

Minimal request handler:

```cpp
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/http/HttpResponse.h>

#include <memory>

// Answer one HTTP request on an accepted connection.
Promise<void> Hello(std::shared_ptr<transport::AsyncSocket> socket) {
	auto const request = co_await transport::HttpRequestReader::Read(socket);

	auto response = transport::HttpResponse::Text(
	  transport::Status::OK, "Hello, " + request.target_ + "\n"
	);
	co_await socket->Write(response.Serialize());
}
```

A request for `/world` gets `HTTP/1.1 200 OK` with `Content-Length: 14` and the body `Hello, /world`.

For anything beyond a single connection, use [`Server`](#server-the-one-call-facade) instead: it owns the listener, the thread pool, limits, deadlines, connection caps and shutdown.

## `Server`: the one-call facade

`Server` is the documented entry point. It creates the poller and the worker pool, binds the listener, accepts until told to stop, applies the configured limits and deadlines, keeps connections alive where the peer allows it, sheds load past the connection ceiling, and drains gracefully. A whole server is two lambdas:

```cpp
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketStream.h>

auto config         = transport::ServerConfig{};
config.port_        = 8080;
config.threads_     = 4;

auto server = transport::Server::Create(config);

// Plain HTTP.
server->OnRequest([](transport::Server::Request const& request) {
	if (request.Target() == "/health") {
		return transport::HttpResponse::Text(transport::Status::OK, "ok");
	}

	return transport::HttpResponse::Json(transport::Status::NOT_FOUND, R"({"error":"no route"})");
});

// Refuse an upload we do not want before it is transmitted.
server->OnExpect([](transport::HttpRequest const& headers) {
	auto const length = headers.Get(transport::Header::CONTENT_LENGTH);
	return !length || std::stoull(std::string{*length}) <= 1'000'000;
});

// WebSocket upgrade: the handler owns the connection - it performs the handshake itself, then
// serves until the session ends.
server->OnUpgrade([](transport::Server::Request const& request,
                     std::shared_ptr<transport::AsyncSocket> socket) {
	return Promise<void>{[raw = request.Raw(), limits = request.ConfiguredLimits(), socket]() -> Promise<void> {
		// Carry the listener's limits into the stream: Accept defaults to Limits::Default().
		auto stream = co_await transport::WebSocketStream::Accept(socket, raw, limits);
		while (auto message = co_await stream->Read()) {
			co_await stream->WriteText(*message);
		}
	}};
});

auto const running = server->Run();     // accept loop, self-retaining
running.WaitDone();                     // or co_await it from a coroutine
```

`ServerConfig` fields:

| Field | Default | Effect |
| --- | --- | --- |
| `port_` | `8080` | Listen port; `0` picks an ephemeral one, readable through `server->Port()` |
| `threads_` | `4` | Handler threads. Rounded up to the nearest supported size (1, 2, 4, 8, 16); accepting runs on its own thread regardless |
| `proactor_threads_` | `0` | Windows only: replace the poller with an I/O completion port using this many threads. `0` keeps the reactor |
| `listen_address_` | `"127.0.0.1"` | IPv4 or IPv6 literal the listener binds to; `0.0.0.0` opens every IPv4 interface, `::` is dual-stack where the OS supports it |
| `pollers_` | `1` | Number of poller threads, each with its own `SocketReadiness`; connections are assigned round-robin |
| `limits_` | `Limits::Default()` | Header, body, trailer, WebSocket and read-buffer sizes; available to upgrade handlers as `request.ConfiguredLimits()`, which they must pass to `WebSocketStream::Accept` to apply the WebSocket limits |
| `timeouts_` | `Timeouts::Default()` | Request-header, body, write-stall, idle and total deadlines |
| `policy_` | `ConnectionPolicy::Default()` | Connection ceiling, per-peer cap, accept back-off/initial back-off, 503 shedding, pending-refusal cap and its `keep_alive_` flag |
| `keep_alive_` | `true` | Reuse an HTTP/1.1 connection when the peer allows it |
| `tls_` | `MakeNullTlsEngine()` | TLS engine for accepted connections; the null engine returns `PlainTransport`. `Server` dereferences this pointer, so assign a real engine rather than clearing it |
| `metrics_` | `make_shared<Metrics>()` | Counters shared with every poller and session |
| `clock_` | `MakeSystemClock()` | Time source for every deadline and readiness wait |
| `log_` | null | Optional `LogSink` for library diagnostics; see [Observability](#observability) |
| `access_log_` | null | Per-exchange callback with status, bytes, keep-alive and peer |
| `request_guard_`, `response_filter_` | null | Admission and response hooks installed by `transport::Secure` |
| `compression_` | `CompressionPolicy::Default()` | Response content coding |
| `http2_` | `true` | With `JSPRONET_HTTP2=ON`: accept cleartext `h2c` prior knowledge alongside HTTP/1.1; `Secure` sets it to `false` |
| `proxy_protocol_` | `false` | Require a HAProxy PROXY protocol v1 header on every admitted connection |
| `max_in_flight_requests_` | `0` | Maximum concurrent handler executions; `0` is unlimited, excess work gets `503` with `Retry-After: 1` |
| `allowed_hosts_`, `allowed_origins_`, `require_same_origin_` | empty / empty / `true` | `Host` allow-list and WebSocket `Origin` enforcement |

`Request` exposes the parsed request rather than the raw struct, with case-insensitive header lookup:

```cpp
request.Method();                 // transport::Method::GET
request.Target();                 // "/health?x=1"
request.Header("user-agent");     // std::optional<std::string_view>
request.Header(transport::Header::CONTENT_LENGTH);
request.Raw();                    // the underlying HttpRequest, headers included
```

### Shutdown

`Drain(deadline)` is the one call that matters. It stops accepting, marks live responses `Connection: close`, waits for in-flight exchanges up to the deadline, then force-closes whatever is left and returns how many connections that was:

```cpp
server->Drain(std::chrono::seconds{5});   // graceful
server->Stop();                          // immediate, closes everything
```

The destructor calls `Stop()`, so a leaked `Server` still releases its sockets and threads. In-flight sessions keep the shared server state alive, so a handler cannot touch freed memory even if the `Server` handle is released first - that is why `State` is reference counted.

### What `Server` does not hide

The layers stay public and usable on their own: [`SocketReadiness`](#socket-readiness-and-the-completion-pool), [`Acceptor`](#listening-and-accepting), [`AsyncSocket`](#asyncsocket), [`HttpRequestReader`](#reading-http-requests) and [`WebSocketStream`](#websocket-streams). Use them when you need a custom accept strategy or you are embedding the library in an existing event loop. `Server` is a policy layer over them, not a replacement.

## Basic usage

A complete server: plain HTTP requests get a text response, WebSocket upgrades become an echo session, and pressing Enter shuts everything down cleanly.

```cpp
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <exception>
#include <iostream>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

// One connection: a plain request gets a response, an upgrade becomes a WebSocket echo.
Promise<void> Serve(std::shared_ptr<transport::AsyncSocket> socket) {
	auto request = co_await transport::HttpRequestReader::Read(socket);

	if (!request.upgrade_) {
		auto response = transport::HttpResponse::Text(transport::Status::OK, "Hello from JSProNet\n");
		response.SetHeader("Connection", "close");
		co_await socket->Write(response.Serialize());
		co_return;
	}

	auto stream = co_await transport::WebSocketStream::Accept(socket, std::move(request));
	while (auto message = co_await stream->Read()) {
		co_await stream->WriteText("echo: " + *message);
	}
}

// Tracks sessions so that shutdown can stop their sockets and wait for them to finish.
class Sessions {
public:
	void Start(std::shared_ptr<transport::AsyncSocket> socket) {
		auto session = MakePromise(Serve, socket)
				.Catch([](std::exception const& e) {
					std::cerr << "session ended: " << e.what() << std::endl;
				});

		std::scoped_lock lock{mutex_};
		std::erase_if(sessions_, [](auto const& entry) { return entry.promise.Done(); });
		sessions_.push_back(Session{socket, std::move(session)});
	}

	void StopAll() {
		std::scoped_lock lock{mutex_};
		for (auto const& entry : sessions_) {
			if (auto socket = entry.socket.lock()) {
				socket->Stop();
			}
		}
	}

	void WaitAll() {
		std::vector<Promise<void>> sessions;
		{
			std::scoped_lock lock{mutex_};
			sessions.reserve(sessions_.size());
			for (auto& entry : sessions_) {
				sessions.push_back(std::move(entry.promise));
			}
			sessions_.clear();
		}

		for (auto const& session : sessions) {
			session.WaitDone();
		}
	}

private:
	struct Session {
		std::weak_ptr<transport::AsyncSocket> socket;
		Promise<void>                         promise;
	};

	std::mutex           mutex_;
	std::vector<Session> sessions_;
};

// Waits on the poller for pending connections, then starts one session per accepted socket.
Promise<void> AcceptLoop(
	transport::SocketReadiness& readiness,
	transport::NativeSocket     listener,
	Sessions&                   sessions
) {
	for (;;) {
		co_await readiness.Wait(listener, transport::SocketReadiness::Event::READ);

		for (;;) {
			transport::SocketPlatform::Socket native{transport::SocketPlatform::Accept(listener)};
			if (!transport::SocketPlatform::Valid(native.Get())) {
				break;  // nothing left to accept: wait again
			}

			auto socket = transport::AsyncSocket::Adopt(readiness, native.Get());
			(void)native.Release();  // AsyncSocket owns it after Adopt succeeds
			sessions.Start(std::move(socket));
		}
	}
}

// Shut down while the listener, sessions, readiness service and pool still exist.
struct ServerShutdown {
	transport::SocketReadiness& readiness;
	Sessions&                   sessions;
	Promise<void>&             accept;

	~ServerShutdown() {
		readiness.Stop();
		accept.WaitDone();
		sessions.StopAll();
		sessions.WaitAll();
	}
};

int main() {
	Pool<true, 4>              pool{"jspronet"};  // runs every promise continuation
	transport::SocketReadiness readiness{pool};   // poller thread; also starts Winsock on Windows
	Sessions                   sessions{};

	transport::SocketPlatform::Socket listener{transport::SocketPlatform::Listen(8080)};
	Promise<void> accept{[&] { return AcceptLoop(readiness, listener.Get(), sessions); }};
	ServerShutdown shutdown{readiness, sessions, accept};

	std::cout << "Serving http:// and ws:// on port 8080, press Enter to stop" << std::endl;
	std::cin.get();

}  // shutdown runs first, then the listener closes; readiness and pool outlive the sockets
```

Try it with curl:

```text
$ curl -i http://127.0.0.1:8080/
HTTP/1.1 200 OK
Date: <IMF-fixdate>
Content-Type: text/plain; charset=utf-8
Connection: close
Content-Length: 20

Hello from JSProNet
```

and with a WebSocket client, for example in a browser console or Node.js 22+ (both provide `WebSocket` globally):

```js
const ws = new WebSocket("ws://127.0.0.1:8080/");
ws.onopen = () => ws.send("hi");
ws.onmessage = (event) => {
	console.log(event.data); // echo: hi
	ws.close();
};
```

Notes:

- The pool runs every continuation. `SocketReadiness` owns the poller thread and, on Windows, starts Winsock, so create it before calling `Listen`.
- `Serve` and `AcceptLoop` are JSProCpp coroutines. Start one with `MakePromise(Serve, socket)`, which returns a `Promise<void>` you can store, wait on with `WaitDone()`, or `co_await` from another coroutine. Never `co_await` the `Promise<void>` returned by a direct call such as `Serve(socket)`: JSProCpp does not support it, and Debug builds stop on the assertion `self.resolver_`. Specify the `Promise` result type explicitly for Clang.
- `SocketPlatform::Socket` owns the listener and accepted handles. `Adopt` takes ownership only on success, after which `Release()` transfers the accepted handle to it.
- `ServerShutdown` runs automatically on scope exit, including exception unwinding. It stops the poller and waits for the accept loop before stopping and waiting for sessions, so no session can be added after shutdown starts draining them. See [Lifetime and shutdown](#lifetime-and-shutdown).

## Quick Card

```cpp
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/websocket/WebSocketHandshake.h>
#include <jspronet/websocket/WebSocketProtocol.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <memory>
#include <string>
#include <string_view>
#include <utility>

using namespace transport;

// -----------------------------------------------------------------------------
// Setup, in this order (Basic usage shows a complete program)
// - Pool<true, 4> pool{"net"};                     runs every promise continuation
// - SocketReadiness readiness{pool};               one poller thread; starts Winsock on Windows
// - SocketPlatform::Socket listener{SocketPlatform::Listen(8080)};  RAII listener
// -----------------------------------------------------------------------------

Promise<void> QuickCard(SocketReadiness& readiness, NativeSocket listener) {
	// -------------------------------------------------------------------------
	// Accept: wait until the listener is readable, then accept
	// - Accept returns SocketPlatform::INVALID when no connection is waiting
	// - Adopt sets the socket nonblocking and owns it only if it succeeds
	// -------------------------------------------------------------------------
	co_await readiness.Wait(listener, SocketReadiness::Event::READ);
	SocketPlatform::Socket native{SocketPlatform::Accept(listener)};
	if (!SocketPlatform::Valid(native.Get())) {
		co_return;
	}

	auto socket = AsyncSocket::Adopt(readiness, native.Get());
	(void)native.Release();

	// -------------------------------------------------------------------------
	// Raw bytes: one Read and one Write may be in flight at a time
	// - co_await socket->Read()          up to 16 KiB, or "" at EOF
	// - co_await socket->Write("bytes")  resolves once every byte is sent
	// -------------------------------------------------------------------------

	// -------------------------------------------------------------------------
	// HTTP: read one request, answer with a serialized response
	// - request.upgrade_ is true for Upgrade and CONNECT requests
	// - request.remaining_ keeps the bytes received after the request
	// -------------------------------------------------------------------------
	auto request = co_await HttpRequestReader::Read(socket);
	if (!request.upgrade_) {
		HttpResponse const response = HttpResponse::Text(transport::Status::NOT_FOUND, "no route for " + request.target_);
		co_await socket->Write(response.Serialize());
		co_return;
	}

	// -------------------------------------------------------------------------
	// WebSocket: validate the upgrade, then exchange whole messages
	// - Read resolves with std::nullopt once the peer closes
	// - WriteText resolves after the frame is written to the socket
	// -------------------------------------------------------------------------
	auto stream = co_await WebSocketStream::Accept(socket, std::move(request));
	co_await stream->WriteText("welcome");
	while (auto message = co_await stream->Read()) {
		co_await stream->WriteText(*message);
	}
}

// -----------------------------------------------------------------------------
// Shutdown: use a scope-bound guard as in Basic usage
// Every Stop() is idempotent and rejects the pending promises:
// - readiness.Stop()  pending waits reject, later waits reject immediately
// - stream.Stop()     queued writes and a pending Read reject; no close frame
// - socket.Stop()     pending and later Read and Write calls reject
// - the listener's Socket owner closes it when it goes out of scope
// -----------------------------------------------------------------------------
// -----------------------------------------------------------------------------
// Socket-free pieces: bytes in, bytes out
// - HttpRequestParser   incremental HTTP/1.1 request parser (llhttp)
// - WebSocketHandshake  validates an upgrade and builds the 101 response
// - WebSocketProtocol   decodes client frames and encodes server frames (wslay)
// -----------------------------------------------------------------------------
std::string Offline(std::string_view received) {
	HttpRequestParser parser;
	auto const used = parser.Feed(received);  // bytes that belong to the request
	auto reply = WebSocketHandshake::Accept(parser.Request());

	WebSocketProtocol protocol;
	for (auto const& message : protocol.Feed(received.substr(used))) {
		protocol.QueueText("echo: " + message);
	}
	return reply + protocol.TakeOutput();  // the 101 response, then the echo frames
}
```

## Socket readiness and the completion pool

One `SocketReadiness` owns one poller thread that can watch many sockets at once. On Linux the default backend is `epoll`; the portable `poll` backend is used elsewhere (`WSAPoll` on Windows), and each backend can also be selected explicitly (see [I/O backends](#io-backends)). Waits are registered from any thread and their completions are dispatched to the `Pool<true, N>` or completion dispatcher passed to the constructor.

```cpp
#include <jspronet/core/SocketReadiness.h>

#include <exception>
#include <iostream>

// Readiness waits are ordinary JSProCpp promises: chain them, or co_await them in a coroutine.
Promise<void> LogWhenReadable(transport::SocketReadiness& readiness, transport::NativeSocket socket) {
	return readiness.Wait(socket, transport::SocketReadiness::Event::READ)
		.Then([] { std::cout << "readable" << std::endl; })
		.Catch([](std::exception_ptr const&) { std::cout << "cancelled" << std::endl; });
}
```

- `Wait(socket, Event::READ)` or `Event::WRITE` resolves when the socket is ready, and also on an error or hang-up so that the next read or write reports it. A handle that the poller finds closed or invalid rejects with `Invalid polled socket`.
- The three-argument overload `Wait(socket, event, deadline)` takes an absolute `std::chrono::steady_clock::time_point` measured by the poller's `Clock`; a wait still pending at the deadline rejects with `TransportError{ErrorCode::TIMEOUT, "Socket readiness wait timed out"}`. Expiry is checked before readiness in each poll cycle. The `Server` and transports use deadlines to bound reads, writes, connects and TLS handshakes.
- Readiness is a hint: the next read or write can still report that it would block. `AsyncSocket` then waits again.
- `Cancel(socket)` rejects the socket's pending waits with `Socket readiness wait cancelled` and waits until the poller has retired the snapshot that watched the socket, so it can then be closed safely. `AsyncSocket::Stop` calls it for you.
- `Stop()` rejects pending waits with `Socket readiness wait cancelled` and joins the poller thread; later waits reject at once with `Socket readiness poller is stopped`. It is idempotent, and the destructor calls it. If the poller fails fatally, pending and later waits receive the failure instead and `Stop()` reports it through the diagnostic sink.
- `Retain()` returns a `SocketReadiness::Retained` lease that keeps the poller state alive after the `SocketReadiness` facade is destroyed. `PlainTransport` and the built-in TLS engines take such a lease. Destroying the facade still stops the poller: work that was already running can finish unwinding, but a new wait on the retained service rejects with `Socket readiness poller is stopped` rather than touching a destroyed facade. A default-constructed or empty `Retained` rejects with `Socket readiness poller is not available`. See [Lifetime and shutdown](#lifetime-and-shutdown).
- Keep the pool running until the readiness service is stopped and its pending continuations have finished. If the pool stops first, completions fail: the service reports `Socket readiness completion failed: ...` through its diagnostic sink and rejects the affected waits with the dispatcher's error. Thread naming errors are reported as warnings too.

## Listening and accepting

- **`Acceptor` is the safe way to accept.** A hand-written `Accept`-until-`INVALID` loop is unsafe in production: when the process runs out of descriptors every `accept` fails while the listener stays readable, and the loop spins at 100 % CPU. `Acceptor` turns that into a bounded back-off, counts connections, and sheds work past a ceiling.
- `SocketPlatform::Listen(port)` creates a nonblocking IPv4 TCP listener on all IPv4 interfaces (`0.0.0.0`) with a `SOMAXCONN` backlog. `Listen(port, address)` binds to an IPv4 dotted quad or an IPv6 literal: `127.0.0.1` and `::1` are loopback, `0.0.0.0` is every IPv4 interface, and `::` is the IPv6 wildcard, configured dual-stack (`IPV6_V6ONLY=0`) so it also accepts IPv4-mapped clients where the OS supports it; a specific IPv6 address is IPv6-only. An invalid literal throws `std::invalid_argument("Invalid listen address '...'")`. On POSIX the listener sets `SO_REUSEADDR`, so a restarted server can bind while old connections linger in `TIME_WAIT`; Windows does not need that, and its `SO_REUSEADDR` would let other sockets take the port. `ServerConfig::listen_address_` defaults to `127.0.0.1`.
- `Accept(listener)` returns the next connection, or `SocketPlatform::INVALID` when none is waiting. It retries interrupted calls and skips connections that were aborted or reset before being accepted. Prefer `Acceptor` unless you are writing your own loop.
- Wrap native handles in `SocketPlatform::Socket`: its destructor closes the handle, `Get()` borrows it, and `Release()` transfers ownership. It is movable but not copyable.

```cpp
#include <jspronet/core/Acceptor.h>

transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
policy.max_connections_ = 5'000;
policy.accept_backoff_  = std::chrono::milliseconds{500};

auto acceptor = transport::Acceptor{readiness, listener, policy};

for (;;) {
	// Waits for the listener, drains the whole backlog, and classifies the result.
	auto result = co_await acceptor.WaitNext();

	switch (result.outcome_) {
		case transport::AcceptOutcome::STOPPED:
			co_return;

		case transport::AcceptOutcome::EMPTY:
			continue;

		case transport::AcceptOutcome::EXHAUSTED:
			// Out of descriptors: sleep instead of spinning at 100 % CPU.
			std::this_thread::sleep_for(acceptor.Backoff());
			continue;

		case transport::AcceptOutcome::CONNECTED:
			if (result.over_limit_) {
				// Over the ceiling: answer 503 and close, keeping the kernel backlog drained.
				co_await Reject503(result.socket_);
			} else {
				Serve(result.socket_);
			}
			break;
	}
}
```

- An admitted connection (`!over_limit_`) comes with `result.slot_`, a `std::shared_ptr<ConnectionSlot>` one-shot accounting token. Keep it with the session; when the session ends, release the slot by calling `result.slot_->Release()` or simply letting the token go out of scope. All copies share one release state, so calling `Release()` twice is harmless, and `Release()` returns the new live count (or `std::nullopt` if already released). If you use `Acceptor` directly and discard the token at once, `Connections()` falls back and the ceiling never sheds; if you keep it forever without releasing, `Connections()` drifts upward and eventually everything is shed. The `Server` facade carries the token through the session and releases it on exit.
- `over_limit_` means "admitted past the ceiling, answer 503 and close". No slot token is supplied (`slot_` is null) because the slot was already given back, so such a connection does not count in `Connections()`. If an error prevents keeping `Server`'s admission, the connection may instead be closed without a response depending on `policy_.shed_with_503_`. A refused connection may be over either `max_connections_` or `max_per_peer_`.
- `Backoff()` starts at `ConnectionPolicy::accept_backoff_initial_` (default 5 ms) and doubles on each exhaustion up to `accept_backoff_` (default 1 s). It resets after a successful accept or an empty queue, so a transient spike recovers immediately while persistent descriptor exhaustion costs no CPU. The loop above is a sketch: real callers should also stop on cancellation or a shutdown flag (and `WaitNext()` itself resolves with `STOPPED` after `Acceptor::Stop()`).

- Port `0` binds an ephemeral port. `SocketPlatform::Listen` does not report it; ask the operating system, or read `Server::Port()` when using the facade:

```cpp
#include <jspronet/core/SocketPlatform.h>

#include <cstdint>
#include <stdexcept>

#ifndef _WIN32
#	include <arpa/inet.h>
#	include <sys/socket.h>
#endif

// Returns the port the operating system picked for SocketPlatform::Listen(0).
std::uint16_t BoundPort(transport::NativeSocket listener) {
	sockaddr_in address{};
#ifdef _WIN32
	int length = sizeof(address);
#else
	socklen_t length = sizeof(address);
#endif
	if (getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
		throw std::runtime_error("getsockname failed");
	}
	return ntohs(address.sin_port);
}
```

## `AsyncSocket`

`AsyncSocket::Adopt(readiness, native)` sets an accepted socket nonblocking and returns a `std::shared_ptr<AsyncSocket>` that owns it. It throws `std::invalid_argument` for an invalid handle and `std::system_error` if the socket cannot be made nonblocking; ownership moves only on success.

- `Read()` resolves with the bytes available, up to 16 KiB per call, or with an empty string at EOF.
- `Write(bytes)` resolves once every byte is sent. On Linux, sends use `MSG_NOSIGNAL`, so a closed peer is an error rather than a `SIGPIPE`.
- One `Read` and one `Write` may be in flight at the same time. Starting a second concurrent call of the same direction fails with `std::logic_error` (`A socket operation is already in progress`); the error is thrown when the operation task runs, so `co_await` and promise continuations observe it as an exception.
- `Stop()` cancels pending waits and makes later calls fail with `Socket is stopped` (a `TransportError` with `ErrorCode::STOPPED` from the transport, or the plain `std::runtime_error` from the socket's operation guard). The handle is closed when the last `std::shared_ptr` is released.

```cpp
#include <jspronet/core/AsyncSocket.h>

#include <memory>
#include <string>
#include <utility>

// Echo raw bytes until the peer closes its side of the connection.
Promise<void> EchoBytes(std::shared_ptr<transport::AsyncSocket> socket) {
	for (;;) {
		auto bytes = co_await socket->Read();
		if (bytes.empty()) {
			co_return;  // EOF
		}
		co_await socket->Write(std::move(bytes));
	}
}
```

## Reading HTTP requests

`HttpRequestReader::Read(socket)` reads until one request is complete and resolves with an `HttpRequest`:

| Field | Contents |
| --- | --- |
| `method_` | Method, for example `"GET"` |
| `target_` | Request target exactly as sent, for example `"/search?q=a%20b"` (no decoding) |
| `major_`, `minor_` | HTTP version: `1` and `1`, or `1` and `0` |
| `upgrade_` | `true` for a request with `Upgrade` and `Connection: Upgrade`, and for `CONNECT`. It does not prove a WebSocket request: `WebSocketStream::Accept` validates the handshake |
| `headers_` | `std::vector<std::pair<std::string, std::string>>` in arrival order, names in their original case, duplicates kept. Leading whitespace is removed from values; trailing whitespace is kept |
| `remaining_` | Bytes received after the request: pipelined requests or the first WebSocket frames |

- `Read` rejects with `EOF before HTTP request was complete` when the peer closes early, and with the parser's error for a malformed or oversized request (see [Error reference](#error-reference)).
- Request bodies are retained, bounded by `Limits::body_bytes_`, and exposed as `HttpRequest::body_`. Chunked bodies arrive de-chunked. A body past the limit rejects with `ErrorCode::TOO_LARGE` rather than truncating.
- Each `Read` parses from the socket again and never sees an earlier request's `remaining_`. On keep-alive connections, either close when `remaining_` is not empty or parse it with `HttpRequestParser` first.

```cpp
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/http/HttpResponse.h>

#include <memory>
#include <optional>
#include <string>
#include <string_view>

// `HttpRequest::Get` does the case-insensitive lookup: no hand-rolled comparison needed.
// Pass a `Header` enumerator for a well-known name, or a string for anything else.
std::optional<std::string_view> UserAgent(transport::HttpRequest const& request) {
	return request.Get(transport::Header::USER_AGENT);
}

// A tiny router: GET /whoami answers with the caller's User-Agent.
transport::HttpResponse Route(transport::HttpRequest const& request) {
	if (request.method_ == transport::Method::GET && request.target_ == "/whoami") {
		return transport::HttpResponse::Text(
		  transport::Status::OK, std::string{UserAgent(request).value_or("unknown")}
		);
	}
	return transport::HttpResponse::Text(
	  transport::Status::NOT_FOUND, "no route for " + request.target_
	);
}

Promise<void> ServeRoutes(std::shared_ptr<transport::AsyncSocket> socket) {
	auto const request = co_await transport::HttpRequestReader::Read(socket);
	co_await socket->Write(Route(request).Serialize());
}
```

### `Expect: 100-continue`

A peer that sends `Expect: 100-continue` waits for an interim `100 Continue` before transmitting its body, so a server can reject an upload without receiving it. `HttpRequestReader::Read` handles this in the only correct place: once the header block has arrived and before the body is read.

```cpp
auto read = transport::HttpRequestReader::Read(
  socket,
  // Optional: decide for yourself, using the headers that already arrived. `body_` is still empty
  // here; `Content-Length` is what the peer is asking permission to send.
  [](transport::HttpRequest const& headers) {
	  auto const length = headers.Get(transport::Header::CONTENT_LENGTH);
	  return !length || std::stoull(std::string{*length}) <= 1'000'000;
  }
);
```

- With no callback the interim response is sent automatically, which matches what every HTTP/1.1 server does by default.
- Returning `false` sends `417 Expectation Failed` before any body byte is read, and the read rejects with `ErrorCode::INVALID_HTTP`.
- `HttpRequestParser::HeaderBlockComplete()` and `Headers()` expose the same window if you drive the parser yourself: the metadata is valid while `body_` and `remaining_` are still empty.
## Writing HTTP responses

`HttpResponse` carries a `Status` enum (default `Status::OK`), `status_text_`, `status_code_`, `headers_`, `body_` and `include_content_length_` (default `true`). The named builders fill the common cases consistently:

| Builder | Sets |
| --- | --- |
| `Text(status, body)` | `Content-Type: text/plain; charset=utf-8` and the body |
| `Json(status, body)` | `Content-Type: application/json` and the body; it does not validate or produce JSON |
| `With(status, body, content_type)` | The body and, when non-empty, `Content-Type` |
| `Empty(status)` | No body; disables `Content-Length` only for a bodyless status such as `204` or `304` |
| `Redirect(status, location)` | A 3xx status (anything else becomes `Found`) and `Location` |

`status_text_` overrides the reason phrase; `status_code_` sets a custom numeric code, using the named phrase when the code is known and `Unknown` otherwise. `SetHeader` replaces an existing header case-insensitively, while `AddHeader` and `AddCookie` append.

```cpp
#include <jspronet/http/HttpResponse.h>

#include <string>

std::string CreatedResponse() {
	transport::HttpResponse created =
	  transport::HttpResponse::Json(transport::Status::CREATED, R"({"id":42})");
	created.SetHeader("Location", "/items/42");
	return created.Serialize();
}

// A bodyless response: Empty disables Content-Length for 204.
std::string NoContent() {
	return transport::HttpResponse::Empty(transport::Status::NO_CONTENT).Serialize();
}
```

`CreatedResponse()` returns these bytes, each line ending with `\r\n`; the `Date` value is the current time formatted as an IMF-fixdate (RFC 9110), for example `Sun, 06 Nov 1994 08:49:37 GMT`:

```text
HTTP/1.1 201 Created
Date: <IMF-fixdate>
Content-Type: application/json
Location: /items/42
Content-Length: 9

{"id":42}
```

and `NoContent()` returns `HTTP/1.1 204 No Content\r\nDate: <IMF-fixdate>\r\n\r\n`: a bodyless status still receives the generated `Date`, but no `Content-Type` or `Content-Length`.

- The serializer writes the status line, a generated `Date` header, the caller's headers in order, then `Content-Length` with the body size in bytes (`"héllo"` counts 6), a blank line and the body.
- The generated `Date` is added to every non-1xx response unless the caller already supplied a `Date` header (matched case-insensitively). It is cached per second. No `Server` or `Connection` header is generated; set those in the response or let `Server` manage `Connection`.
- If you add your own `Content-Length`, set `include_content_length_ = false`; otherwise the header is sent twice. Disabling the flag also suppresses the automatic header for a response with a body.
- `Serialize()` throws `std::invalid_argument`: `Invalid HTTP reason phrase` for a CR or LF in the phrase, and `Invalid HTTP response header` for an empty name, a `:` in a name, or a CR or LF in a name or value.

## WebSocket streams

`WebSocketStream::Accept(socket, std::move(request))` validates the upgrade, writes the `101 Switching Protocols` response and resolves with a `std::shared_ptr<WebSocketStream>`. The optional third argument is a `Limits` value defaulting to `Limits::Default()`; `Server` upgrade handlers should pass `request.ConfiguredLimits()` so the stream enforces the listener's WebSocket limits. Frames that arrived with the upgrade (`request.remaining_`) are kept for the first `Read`. An invalid handshake rejects before anything is written, so you can still answer with an HTTP error. `Connect` is the client-side counterpart.

- `Read()` resolves with the next complete message (text or binary, fragments reassembled, empty messages included), or with `std::nullopt` once the peer closes normally or the protocol has stopped accepting input. Pings are answered, and a close frame is echoed, before `Read` resolves. Keep a single reader. A truncated stream also resolves `std::nullopt` through EOF; failures such as a corrupt compressed message reject `Read` instead.
- `WriteText(text)` sends one text frame and resolves once it is written. `WriteBinary(bytes)` does the same with a binary frame and applies no UTF-8 validation. Calls from one thread are sent in call order; concurrent calls from several threads each send a whole frame, in no particular order.
- `LastMessageWasBinary()` reports the frame type of the message the last `Read` returned. A relay that forwards payloads in both directions needs it: re-sending binary bytes as a text frame is rejected by the peer (or silently corrupts it), and a payload of type `std::string` cannot say which it was. `Stopped()` reports whether local shutdown has begun.
- Both writes return a `Promise`; protocol-state and size failures are delivered as a **rejected promise**, not a synchronous throw. A payload larger than `Limits::ws_message_bytes_` rejects with `WebSocket message exceeds limit` before framing. Queued plus in-flight output (including frame overhead) is limited to `Limits::ws_output_bytes_` (2 MiB by default): a write that would exceed it rejects with `WebSocket output queue limit exceeded` and the stream stays open, so you can drop messages for a slow client or `Stop()` it.
- `Stop()` marks the stream stopped, rejects queued writes with `WebSocket is stopped`, cancels pending I/O by stopping the socket and does not send a close frame. An in-flight write or pending `Read` rejects through the stopped socket (`Socket is stopped` on the plain transport). Later writes reject with `WebSocket is stopped`, and later reads see the stopped socket unless the stream already reached its normal end. A failed write stops the stream the same way. The connection closes when the last owner releases the socket.
- Peer or protocol errors in wslay are answered with a close frame before the stream ends: 1002 for a protocol violation such as an unmasked client frame, 1007 for invalid UTF-8 text, and 1009 for an incoming message over `ws_message_bytes_` (16 MiB by default). Once the protocol has sent or received a close, `WantsInput()` is false and `Read` resolves with `std::nullopt`; writing after that still goes through wslay and rejects with `WebSocket queue failed: <code>` (or `WebSocket is stopped` after local `Stop()`). Decompression failures and a message whose inflated size exceeds the limit are reported by rejecting `Read` (for example `Invalid compressed WebSocket message` or `WebSocket decompressed message is too large`).
- `WriteText` does not validate UTF-8: pass valid UTF-8, because clients reject invalid text frames.
- **`permessage-deflate` (RFC 7692)** is negotiated automatically when the build has zlib and `JSPRONET_WS_DEFLATE` is enabled (the default). `WebSocketStream::Accept` / `Connect` handle the extension header for you; the client offers `permessage-deflate` by default and `WebSocketProtocol::EnableDeflate` is called with the negotiated parameters. The server accepts an offered compression with both `client_no_context_takeover` and `server_no_context_takeover`, so each message is self-contained, and honours `server_max_window_bits`. Other extension offers are ignored. Text and binary messages are compressed/decompressed; the inflated size is checked against `ws_message_bytes_`, so a small compressed bomb cannot exceed it. A build without zlib leaves the extension unnegotiated. With `WebSocketStream::Connect` or `WebSocketProtocol` directly, pass `permessage_deflate = false` (or omit `EnableDeflate`) for peers that mishandle it; for the socket-free API use `WebSocketHandshake::AcceptWithExtensions` and apply its `deflate_` result with `EnableDeflate` before feeding or queueing any message.
- The handshake itself ignores `Origin` and `Sec-WebSocket-Protocol`: there is no server-side subprotocol negotiation, though a client can send `Origin` or `Sec-WebSocket-Protocol` through its extra headers. `Server` enforces `Origin` before an `OnUpgrade` handler runs: `ServerConfig::require_same_origin_` defaults to `true`, `allowed_origins_` lists exact allowed origins (or `"*"`), and an empty list accepts origins whose host is in `allowed_hosts_`. With neither list set, upgrades are refused. If you call `WebSocketStream::Accept` directly, check `Origin` yourself.

```cpp
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

// Relays every message to every connected member.
class Chat {
public:
	void Join(std::shared_ptr<transport::WebSocketStream> const& stream) {
		std::scoped_lock lock{mutex_};
		members_.push_back(stream);
	}

	void Broadcast(std::string const& text) {
		std::vector<std::shared_ptr<transport::WebSocketStream>> members;
		{
			std::scoped_lock lock{mutex_};
			std::erase_if(members_, [](auto const& weak) { return weak.expired(); });
			for (auto const& weak : members_) {
				if (auto member = weak.lock()) {
					members.push_back(std::move(member));
				}
			}
		}

		for (auto const& member : members) {
			// Failures, including a closed peer or a full output queue, arrive as a rejection:
			// stop that member so its queued frames are released and other members are unaffected.
				member->WriteText(text)
				.Catch([member](std::exception_ptr const&) { member->Stop(); })
					.Detach();
		}
	}

private:
	std::mutex                                             mutex_;
	std::vector<std::weak_ptr<transport::WebSocketStream>> members_;
};

// Every connection joins the same chat, which must outlive the sessions.
Promise<void> ServeChat(Chat& chat, std::shared_ptr<transport::AsyncSocket> socket) {
	auto request = co_await transport::HttpRequestReader::Read(socket);
	auto stream  = co_await transport::WebSocketStream::Accept(socket, std::move(request));
	chat.Join(stream);
	while (auto message = co_await stream->Read()) {
		chat.Broadcast(*message);
	}
}
```

## Socket-free building blocks

`HttpRequestParser`, `WebSocketHandshake` and `WebSocketProtocol` turn bytes into values and values into bytes. The socket classes are built from them, and you can use them directly with another transport or in unit tests:

```cpp
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/websocket/WebSocketHandshake.h>
#include <jspronet/websocket/WebSocketProtocol.h>

#include <iostream>
#include <string_view>

int main() {
	using namespace std::string_view_literals;

	// An upgrade request immediately followed by a masked text frame carrying "Hello".
	auto const received =
		"GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
		"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58"sv;

	transport::HttpRequestParser parser;
	auto const consumed = parser.Feed(received);
	auto const& request = parser.Request();
	std::cout << "parsed " << consumed << " of " << received.size() << " bytes: ";
	std::cout << request.method_ << ' ' << request.target_ << (request.upgrade_ ? " (upgrade)" : "") << '\n';

	std::cout << transport::WebSocketHandshake::Accept(request);

	transport::WebSocketProtocol protocol;
	for (auto const& message : protocol.Feed(received.substr(consumed))) {
		std::cout << "received: " << message << '\n';
		protocol.QueueText(message + " back");
	}
	std::cout << "reply frame: " << protocol.TakeOutput().size() << " bytes\n";
}
```

Output:

```text
parsed 152 of 163 bytes: GET /chat (upgrade)
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=

received: Hello
reply frame: 12 bytes
```

The request is 152 bytes and the masked frame is the remaining 11; the echoed `Hello back` text frame is 2 header bytes plus 10 payload bytes.

- `HttpRequestParser::Feed` returns how many bytes belong to the request; the rest is for the next request or protocol. Feed bytes as they arrive until `Complete()` is true. `Request()` throws `std::logic_error` before that, and so does feeding a complete parser.
- Pass a `std::string` or a `std::string_view`: a string literal converts to a span that includes its terminating NUL byte.
- `WebSocketHandshake::Accept(request)` returns the `101` response or throws `std::runtime_error` (more precisely a `TransportError` for an invalid request, whose `what()` is the message). It needs an HTTP/1.1 `GET` with one non-empty `Host`, `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Version: 13` and a valid `Sec-WebSocket-Key` (Base64 of 16 bytes), no duplicates of the single-valued headers. Header names and tokens are case-insensitive. `AcceptWithExtensions(request)` additionally negotiates `permessage-deflate` when compiled in and returns `{response_, deflate_}`; `BuildClientRequest` generates a key and request, and `ValidateClientResponse` checks a server's `101`.
- `WebSocketProtocol::Feed` returns complete messages, `QueueText`/`QueueBinary` frame a message, and `TakeOutput` returns the bytes to send, including automatic pongs and close replies. `MessageTypes()` is parallel to the last `Feed` result and marks each binary message. `WantsInput()` becomes `false` after a close or protocol error; further `Feed` throws `WebSocket is not accepting input`. For compressed connections, call `EnableDeflate` with the parameters negotiated by `WebSocketHandshake::AcceptWithExtensions` or `NegotiateClientExtensions` before exchanging messages.

## Transport and TLS

Everything above the socket - the HTTP reader, WebSocket framing, keep-alive and the `Server` facade - talks to an **`ITransport`**, not to a raw descriptor. That is the extension point: implement the byte-stream interface and the whole stack runs over your transport.

```cpp
#include <jspronet/core/Transport.h>

class ITransport {
public:
	virtual Promise<std::size_t> Read(std::span<char> buffer) = 0;
	virtual Promise<std::string> ReadString() = 0;   // sized by Limits::read_buffer_bytes_
	virtual Promise<void>        Write(std::span<char const> data) = 0;
	// Optional: defaults to awaiting Write() per part; PlainTransport gathers them into one send.
	virtual Promise<void>        WriteMany(std::span<std::span<char const> const> parts);
	// Optional: bound following reads by an overall budget; zero clears it. Default does nothing.
	virtual void                 SetReadDeadline(Duration budget) noexcept;
	virtual void                 Stop() noexcept = 0;
	virtual bool                 Stopped() const noexcept = 0;
	// Optional: ALPN protocol selected by TLS ("h2", "http/1.1"); empty for plain transports.
	virtual std::string_view     NegotiatedProtocol() const noexcept;
};
```

`WriteMany` is the reason a transport can be more than a byte-at-a-time pipe: give it the parts as you already have them and the default implementation keeps existing transports correct, while `PlainTransport` skips the concatenation and the extra syscalls with a gathered send. `AsyncSocket::WriteMany(std::vector<std::string>)` is the same thing one level up, and it is what `WebSocketStream` uses to retire a run of queued frames with a single send.

The transports shipped with the library are `PlainTransport` (readiness-driven plain TCP, the default), `IocpTransport` on Windows when completion ports are enabled (a separate implementation selected by the server, not a `PlainTransport` replacement you name), the OpenSSL and Schannel transports behind the built-in TLS engines, and `NullTlsEngine`'s pass-through. `PlainTransport` owns the descriptor, turns nonblocking `recv`/`send` plus readiness waits into those promises, and applies the configured deadlines. Adopt a connection with it, or wrap your own transport:

```cpp
// Default path: plain TCP, adopted from an accepted handle.
auto transport = transport::PlainTransport::Adopt(readiness, handle);

// Injection point: any ITransport, including a TLS decorator or a test double.
auto socket = transport::AsyncSocket::Wrap(my_transport, handle);
```

`PlainTransport::Adopt(readiness, handle, limits, timeouts)` applies explicit `Limits`/`Timeouts`; there is also an overload taking a `SocketReadiness::Retained` lease. The transport retains the poller state itself, so a destroyed `SocketReadiness` facade stops the poller rather than invalidating the transport object. `AsyncSocket::Wrap` does not take ownership of a readiness lease from an arbitrary decorator: your `ITransport` must keep what it needs alive. The plain transport reads at most `read_buffer_bytes_` per call (`ReadString` uses its own reused buffer); sends wait for writability, and a stalled send rejects with `WRITE_STALLED`.

### The TLS engine seam

`ITlsEngine` is the injection point, and it is one method plus two flags:

```cpp
#include <jspronet/server/Tls.h>

class ITlsEngine {
public:
	virtual Promise<std::shared_ptr<ITransport>> Wrap(
	  SocketReadiness& readiness,   // poller to wait on
	  NativeSocket     socket,      // accepted handle, ownership transfers
	  Limits           limits,      // sizes for the connection
	  Timeouts         timeouts     // deadlines, including the handshake budget
	) = 0;

	// Optional: decorate a transport the server already built (needed for completion ports).
	// The default rejects with ErrorCode::TLS saying the engine cannot wrap a transport it did
	// not build.
	virtual Promise<std::shared_ptr<ITransport>> Wrap(
	  std::shared_ptr<ITransport> inner, Limits limits, Timeouts timeouts);

	virtual bool Secured() const noexcept = 0;   // false for the null engine
	virtual bool Reload() noexcept(false);       // optional; default returns false
};
```

Assign an engine to a server and every accepted connection goes through it:

```cpp
auto config  = transport::ServerConfig{};
config.tls_  = std::make_shared<MyTlsEngine>(certificates);
auto server  = transport::Server::Create(config);
```

- **Absent**: `NullTlsEngine` is the default and hands back a `PlainTransport`. It also passes an already-built transport through unchanged (which is what makes completion ports usable without TLS). `Secured()` reports `false` so a server can tell which mode it runs in, and `MakeNullTlsEngine()` shares one inert instance.
- **Yours**: implement `Wrap` around OpenSSL, Schannel, mbedTLS or wolfSSL. The HTTP reader, the WebSocket stream and `Server` never learn the difference, because they depend on `ITransport` and nothing else. Implement the decorating `Wrap(inner, ...)` overload too if the engine should work when `ServerConfig::proactor_threads_` selects completion ports; the readiness-only overload is not enough there.
- **Layered**: the returned transport may itself wrap another one, which is how a recording, compressing or rate-limiting transport is built. Built-in OpenSSL/Schannel server engines implement only the readiness overload: under IOCP they reject with `ErrorCode::TLS` rather than serve the connection unencrypted.

`Wrap` returns a **`Promise` handle**, not a bare `Promise`: an interface cannot let a caller `co_await` a coroutine body, so the body stays inside the engine.

The core library depends on no third-party TLS library and `NullTlsEngine` stays the default, so a build using only it links no TLS library. Optional backends are enabled when found: `OpenSslTlsEngine` / `OpenSslClientTlsEngine` when OpenSSL is available and `JSPRONET_TLS` is on (default), and on Windows `SchannelTlsEngine` / `SchannelClientTlsEngine` with `JSPRONET_SCHANNEL` (default on) using the OS provider - see [Built-in TLS](#built-in-tls-openssl-and-schannel). Otherwise terminate TLS at a reverse proxy, or implement the engine seam against the library you already trust and test it there. The seam remains the place for mbedTLS, wolfSSL or a custom stack.

#### Writing the transport behind the engine

`Wrap` returns an `ITransport`, so the TLS work lives there: decrypt on read, encrypt on write, and keep the deadline logic in the inner plain transport.

```cpp
class MyTlsTransport final : public transport::ITransport {
public:
	MyTlsTransport(std::shared_ptr<transport::ITransport> inner, MySslSession session);

	transport::Promise<std::size_t> Read(std::span<char> buffer) override { /* SSL_read */ }
	transport::Promise<std::string> ReadString() override { /* same, into a reused buffer */ }
	transport::Promise<void>        Write(std::span<char const> data) override { /* SSL_write */ }
	void                             Stop() noexcept override { /* SSL_shutdown, then inner->Stop() */ }
	bool                             Stopped() const noexcept override { /* ... */ }
};

// The layer above cannot tell the difference.
auto socket = transport::AsyncSocket::Wrap(
  std::make_shared<MyTlsTransport>(transport::PlainTransport::Adopt(readiness, handle), session),
  handle
);
```

Two properties make this practical:

- **`ReadString` is on the interface**, so a TLS transport decides the read size and returns *decrypted plaintext*: the HTTP layer never sees a record boundary. That is why the buffer is owned per transport instead of passed in by the caller.
- **Deadlines stay in the transport**, so a stalled handshake, read or write is bounded by the same `Timeouts` machinery as plain TCP. Map `SSL_ERROR_WANT_READ`/`WANT_WRITE` (or Schannel's equivalent) onto readiness waits with a deadline rather than blocking. `SetReadDeadline` is the hook `HttpRequestReader` uses for overall read bounds; a decorator that does not override it keeps only its own per-read timeout. The built-in TLS transports implement the deadline and readiness handling themselves.

For `https://` and `wss://` at the edge, terminating TLS in a reverse proxy is still the simplest deployment; the decorator above is for when you need it in-process.

## Limits

Every limit is **runtime configuration** through `Limits`, not a compile-time constant, so a deployment can tune them without rebuilding:

| `Limits` field | Default | Exceeded → |
| --- | --- | --- |
| `header_bytes_` | 8 KiB | `TransportError`, `ErrorCode::TOO_LARGE`, `HTTP request headers exceed the size limit` |
| `body_bytes_` | 1 MiB | `TransportError`, `ErrorCode::TOO_LARGE`, `HTTP request body exceeds the size limit` |
| `trailer_bytes_` | 8 KiB | `TransportError`, `ErrorCode::TOO_LARGE`, `HTTP request trailers exceed the size limit` |
| `ws_message_bytes_` | 16 MiB | Incoming wire message: close code 1009 and `Read` resolves with `std::nullopt`. Incoming compressed message inflated past the limit: `Read` rejects with `WebSocket decompressed message is too large`. Outgoing `WriteText`/`WriteBinary`: rejects with `WebSocket message exceeds limit` before framing. For `WebSocketProtocol` zero selects the default; `WebSocketStream` skips its own outbound size check when zero, while the protocol still applies its incoming default |
| `ws_output_bytes_` | 2 MiB queued and in flight | `WriteText`/`WriteBinary` rejects with `WebSocket output queue limit exceeded`; zero means 2 MiB for `WebSocketStream` |
| `read_buffer_bytes_` | 16 KiB | Not an error: how much one `PlainTransport::Read`/`ReadString` asks for at a time |

`Limits::Default()` holds the values above; `Limits::Local()` is a smaller profile for a loopback add-on (same header cap, 256 KiB bodies, 4 KiB trailers, 4 MiB incoming WebSocket messages, 1 MiB WebSocket output and 8 KiB read buffers). Pass them to the `Server`, or to `HttpRequestParser`/`PlainTransport` directly:

```cpp
transport::Limits limits{};
limits.header_bytes_ = 4 * 1024;

// Per request, when using the parser directly.
transport::HttpRequestParser parser{limits};

// Per connection, through the facade.
config.limits_ = limits;
```

`Server` passes `config.limits_` to the reader, so the header, body and trailer limits apply to HTTP/1.1 requests served through the facade. A `Content-Length` beyond `body_bytes_` is refused before a single body byte is read or buffered (with `413`/`TOO_LARGE` on the wire); a chunked body is cut off as it crosses the limit. Streaming handlers use the same `body_bytes_` cap. HTTP/2 enforces the header and body limits per stream and rejects an oversized stream with the matching 4xx status. WebSocket limits are a property of the stream, not of the listener: `WebSocketStream::Accept` defaults to `Limits::Default()` unless the handler forwards `request.ConfiguredLimits()`, as the examples above do. `WebSocketClientOptions` defaults to `Limits::Local()`.

### Deadlines

`Timeouts` bounds each phase **as a whole**, which is what makes a slow or hostile peer harmless. A per-stall timeout alone is not enough: a client that trickles one header byte per interval keeps every `recv` alive and resets the wait. `HttpRequestReader::Read` therefore arms `AsyncSocket::SetReadDeadline` (forwarded to `ITransport::SetReadDeadline`) with what is left of the phase on every read, and the transport rejects the read even when bytes are ready once the absolute deadline has passed:

| `Timeouts` field | Default | Bounds |
| --- | --- | --- |
| `header_` | 10 s | From the first byte of a request to a complete header block, per request |
| `body_` | 30 s | From a complete header block to a complete body |
| `write_stall_` | 30 s | A write that makes no progress (per stall, not per write) |
| `idle_` | 60 s | The wait for the first byte of the next request on a keep-alive connection |
| `request_` | 120 s | From the first byte of a request to a complete body, capping both phases |

`Timeouts::Relaxed()` multiplies every deadline by ten, for debugging sessions where a breakpoint must not close the connection. A zero duration disables that deadline. The `Server` facade passes its `Limits` and `Timeouts` to `HttpRequestReader::Read`; a caller driving the reader directly should pass them too, or only the transport's per-stall bound applies. A request deadline expiry rejects with a `TransportError` whose code is `TIMEOUT`: `Request phase exceeded its deadline` for the header/body phase, `Request exceeded its overall deadline` for `request_`, and `Request body exceeded its deadline` from `RequestStream`; the transport itself can report `Read exceeded its deadline`. `write_stall_` is also used by the plain and TLS transports as their per-write-stall bound and `header_` as the TLS handshake budget when nonzero (otherwise the built-in TLS transports use 30 s). The per-phase request deadlines are enforced on the HTTP/1.1 path; on HTTP/2 connections the transport's per-stall timeout applies, because multiplexed streams share one connection and are not read by `HttpRequestReader`.

### Connection policy

`ConnectionPolicy` controls admission: `max_connections_` (default 10 000), `max_per_peer_` (100), `accept_backoff_` (1 s, the ceiling for the exponential back-off), `accept_backoff_initial_` (5 ms, where the back-off starts and returns after an accept or empty queue), `shed_with_503_` (answer an over-limit connection with 503 instead of closing it outright; default `true`), `max_pending_refusals_` (256, how many over-limit connections may be receiving that 503 at once; beyond it they are dropped without a response, zero is unlimited) and `keep_alive_` (default `true`). Over-limit sockets are drained from the kernel backlog so other clients are not starved. A TLS listener cannot send a cleartext 503 to an over-limit peer, so it closes over-limit connections outright. Pipelined requests are always accepted - a peer may send several requests in one segment and each is answered in order - so there is no depth knob to tune.

## Lifetime and shutdown

The recommended order keeps the completion pool outliving every operation and stops the poller before tearing down its users:

1. Create the `Pool`, then `SocketReadiness`, then listeners and sockets.
2. To shut down, call `readiness.Stop()` first (for `Server`, call `Drain(deadline)` or `Stop()` and let the handle's destructor join its threads). Pending waits reject and later waits fail at once, so the accept loop and the sessions unwind.
3. Wait until the accept loop is `Done()`, so it cannot add any more sessions.
4. `Stop()` the sockets or streams that are still open, wait until every session has released its socket, then let the listener's `SocketPlatform::Socket` owner close it.
5. Let the objects go out of scope in reverse order, with the pool last.

[Basic usage](#basic-usage) puts these steps in a scope-bound shutdown guard. Two more rules:

- Destroying an unfinished `Promise` that was not detached waits for it to finish. Keep such handles and call `WaitDone()`, as `ServerShutdown` does with `accept`, or `Detach()` them.
- `AsyncSocket` and `WebSocketStream` keep themselves alive while operations are pending. `PlainTransport` (and `AsyncSocket::Adopt`, which builds one) holds a `SocketReadiness::Retained` lease, so it does not hold a dangling pointer if the `SocketReadiness` facade is destroyed first. The lease keeps the *state* alive while it finishes unwinding; it does not keep the poller running. Destroying the facade or calling `Stop()` stops the poller, and any new wait on a retained lease rejects (`Socket readiness poller is stopped`; an empty `Retained` rejects with `Socket readiness poller is not available`). The built-in TLS engines retain the poller the same way; `NullTlsEngine` and the built-in server engines retain it for the wrapped connection. A custom `ITransport` is responsible for retaining whatever it needs.
- The pool is not retained by the readiness service: it must stay alive until pending continuations have finished, because completions are dispatched onto it. `Server` owns its worker pools and joins them in its destructor after stopping its accept and connection pollers; in-flight sessions share ownership of the server state, so releasing the `Server` handle does not free state a handler is using. A retained transport still has to finish its operations before the pool is destroyed.

## Error reference

Errors arrive as promise rejections, except where the table says *throws*. `TransportError` derives from `std::runtime_error`; `Code()` returns the machine-readable `ErrorCode` and `Describe()` prefixes the message with its code name. Branch on `Code()` rather than on message text.

| Message | Type | Raised when |
| --- | --- | --- |
| `Socket readiness wait cancelled` | `std::runtime_error` | A pending wait is cancelled by `Cancel`, `Stop`, or by stopping its socket or stream |
| `Socket readiness poller is stopped` | `std::runtime_error` | `Wait` after `Stop` or after the `SocketReadiness` facade was destroyed |
| `Socket readiness poller is not available` | `std::runtime_error` | `Wait` on an empty `SocketReadiness::Retained` |
| `Invalid socket` | `std::invalid_argument` | `Wait` with an invalid handle; `AsyncSocket::Adopt` / `PlainTransport::Adopt` *throw* it |
| `Invalid socket readiness event` | `std::invalid_argument` | `Wait` with a value other than `Event::READ` or `Event::WRITE` |
| `Invalid polled socket` | `std::runtime_error` | The poller found the handle closed or invalid |
| `Socket readiness wait timed out` | `TransportError`, `TIMEOUT` | A readiness wait reached its deadline |
| `socket readiness poll: ...`, `socket readiness wake receive: ...` | `std::system_error` | `poll`/`epoll_wait` failed, or the poller could not drain its wake socket; pending and later waits receive the failure and the poller stops |
| `Socket is stopped` | `TransportError`, `STOPPED` (in transport I/O); plain `std::runtime_error` from `AsyncSocket`'s operation guard | Calling `Read`/`Write`/`WriteMany` after `AsyncSocket::Stop`, or a transport operation that was stopped. `TransportError` derives from `std::runtime_error`, so catching that still works |
| `A socket operation is already in progress` | `std::logic_error` thrown when the operation runs | A second concurrent `Read`/`Write`/`WriteMany` of the same direction on one socket; `co_await` on its promise rethrows it |
| `socket receive: ...`, `socket send: ...` | `std::system_error` | The operating system reported a socket error on the plain transport |
| `Read exceeded its deadline` | `TransportError`, `TIMEOUT` | A plain, IOCP or TLS read's armed deadline has passed |
| `Socket operation exceeded its deadline` | `TransportError`, `TIMEOUT` | An IOCP operation was aborted by its timer |
| `Socket send made no progress` | `TransportError`, `WRITE_STALLED` | A send returned 0 (plain or IOCP transport) |
| `EOF before HTTP request was complete` | `TransportError`, `END_OF_STREAM` | `HttpRequestReader::Read` or `RequestStream` reached EOF before finishing a request/head |
| `Incomplete HTTP request body` | `TransportError`, `INVALID_HTTP` | `RequestStream::Read` reached EOF before the body completed |
| `HPE_...` (for example `HPE_INVALID_METHOD`) | `TransportError`, `INVALID_HTTP` | Malformed request or response fed to llhttp; `what()` is llhttp's bare error name with no prefix |
| `HTTP request headers exceed the size limit`, `HTTP request body exceeds the size limit`, `HTTP request trailers exceed the size limit` | `TransportError`, `TOO_LARGE` | A limit from [Limits](#limits) was crossed; see also `HTTP parser made no progress`, `INVALID_HTTP` |
| `Request phase exceeded its deadline`, `Request exceeded its overall deadline`, `Request body exceeded its deadline` | `TransportError`, `TIMEOUT` | `HttpRequestReader`/`RequestStream` deadline accounting |
| `Expect: 100-continue was refused` | `TransportError`, `INVALID_HTTP` | The `ContinueHandler` returned false; the `417` response was already written |
| `HTTP request headers are incomplete` | `std::logic_error` | `HttpRequestParser::Headers` *throws* it before the header block is complete |
| `HTTP request is incomplete` | `std::logic_error` | `HttpRequestParser::Request` *throws* it before completion |
| `HTTP request is already complete` | `std::logic_error` | `HttpRequestParser::Feed` *throws* it after completion |
| `Invalid HTTP response header` | `std::invalid_argument` | `HttpResponse::Serialize` *throws* it for an invalid header name/value (empty name, `:` in a name, CR/LF) |
| `Invalid HTTP reason phrase` | `std::invalid_argument` | `HttpResponse::Serialize` *throws* it when `status_text_` contains CR or LF |
| `WebSocket upgrade requires HTTP/1.1 GET` | `TransportError`, `INVALID_UPGRADE` | Server handshake with another method or version |
| `Incomplete WebSocket upgrade` | `std::runtime_error`, thrown | Server handshake missing `Host`, `Upgrade: websocket`, `Connection: Upgrade`, version or key |
| `Invalid WebSocket Host header`, `Invalid WebSocket version`, `Invalid WebSocket key` | `std::runtime_error`, thrown | Server handshake with an empty/repeated `Host`, version other than 13 or repeated, key that is not Base64 of 16 bytes or repeated. The client request builder/validator report `TransportError` with `INVALID_UPGRADE` (`Invalid WebSocket Host`, `Invalid WebSocket target`, `Invalid WebSocket request header`, `WebSocket upgrade was rejected`, `Invalid WebSocket handshake response`, `Server selected an unsupported WebSocket extension`, `Invalid WebSocket extension response`) |
| `WebSocket message exceeds limit` | `std::runtime_error`, as a rejected promise | `WriteText`/`WriteBinary` payload exceeds `ws_message_bytes_` |
| `WebSocket output queue limit exceeded` | `std::runtime_error`, as a rejected promise | A write would push queued plus in-flight output past `ws_output_bytes_` (default 2 MiB) |
| `WebSocket is stopped` | `std::runtime_error`, as a rejected promise | A write queued when the stream stops, or a new write after `Stop`/a failed write |
| `WebSocket queue failed: ...`, `WebSocket receive failed: ...`, `WebSocket send failed: ...` | `std::runtime_error`: a rejected promise from `WebSocketStream` writes/reads, *thrown* by the corresponding `WebSocketProtocol` call | wslay framing failure, with a negative wslay code: for example `-302` when queueing after a completed close handshake, `-500` when the queue is closed. `WriteText`/`WriteBinary` turn the protocol call into a rejected promise; `QueueText`/`QueueBinary`/`Feed`/`TakeOutput` throw directly |
| `Invalid compressed WebSocket message`, `WebSocket decompressed message is too large`, `Compressed WebSocket message was not negotiated`, `Compressed WebSocket message received without compression support`, `WebSocket compression failed` | `std::runtime_error`: a rejected promise from `WebSocketStream::Read` or writes, or *thrown* by `WebSocketProtocol::Feed` | A receive/queue callback or compression/decompression failed; `Read` rejects rather than returning `std::nullopt` |
| `WebSocket output is too large` | `std::length_error` | wslay's output buffer limit was reached while producing frames |
| `WebSocket is not accepting input` | `std::logic_error`, thrown | `WebSocketProtocol::Feed` once `WantsInput()` is false (after a close or a fatal protocol error) |
| `WebSocket compression is not built in this configuration` | `std::logic_error`, thrown | `WebSocketProtocol::EnableDeflate` in a build without zlib |
| `TCP listener socket`, `TCP listener reuse address`, `TCP listener IPv6-only option`, `TCP listener bind`, `TCP listener listen`, `TCP accept` | `std::system_error`, thrown | `SocketPlatform::Listen` and `Accept`, followed by the system message; `reuse address` is POSIX-only |
| `Invalid listen address '...'` | `std::invalid_argument` | `SocketPlatform::Listen(port, address)` or `Server::Create` with an address that is not an IPv4 or IPv6 literal |
| `ioctlsocket: ...`, `fcntl: ...` | `std::system_error` | A socket cannot be made non-blocking: `Listen`, `AsyncSocket::Adopt` (for example with a closed handle) and the readiness constructor *throw* them |
| `WSAStartup: ...`, `wake socket: ...`, `wake bind: ...`, `wake address: ...`, `wake connect: ...`, `epoll_create1: ...` | `std::system_error` | Starting the platform runtime or a poller's backend failed: the poll backend's internal wake sockets or the epoll descriptor could not be created |

The built-in TLS engines reject with `TransportError` and `ErrorCode::TLS` (for example `TLS handshake failed: ...`, `TLS read failed: ...`, `TLS write failed: ...`, `Schannel server TLS handshake failed`, `Schannel TLS handshake failed: client certificate required`); a backend that was not compiled in rejects with `ErrorCode::UNSUPPORTED` (`... TLS backend is not built in this configuration`). Client failures use codes such as `INVALID_URL`, `DNS`, `CONNECT`, `TLS`, `TIMEOUT`, `TOO_LARGE`, `TOO_MANY_REDIRECTS`, `INVALID_UPGRADE`, `HTTP2`, `UNSUPPORTED` and `STOPPED`; examples include `URL scheme is not ws or wss`, `wss requires a client TLS engine`, `https requires a client TLS engine`, `HTTP client is stopped`, `TCP connect exceeded its deadline`, `HTTP redirect limit exceeded`, `HTTP/2 client is not enabled in this build` and `Invalid gzip response body` / `Invalid brotli response body` (decoder failures are `INVALID_HTTP`; a build without that decoder reports `UNSUPPORTED`).

Other WebSocket construction failures are `Unable to initialize WebSocket framing: ...`, `Unable to initialize WebSocket compression` and `Unable to initialize WebSocket decompression` (`std::runtime_error`). The handshake digest failure is `SHA-1 failed` (or `SHA-1 failed: <NTSTATUS>` on Windows BCrypt).

**Diagnostics** are not exceptions. The library reports its own warnings and errors through `ReportDiagnostic(level, message)` to the process-wide `LogSink` installed with `SetLogSink`; `Server::Create` / the server state constructor installs `ServerConfig::log_` (calling `SetLogSink(config_.log_)`). With no sink installed, diagnostics are printed to `std::cerr` as `[LEVEL] message`, so passing a null `log_` restores that default rather than silencing the library; to silence it, install a no-op `LogSink`. This is process-wide, not per server. Messages include `Socket readiness wake failed: ...` (a warning; nothing is rejected), `Socket readiness completion failed: ...` when the dispatcher throws `QueueStopped` (the affected waits are rejected with that exception), `Failed to name socket readiness thread: ...`, `Socket readiness poller stopped on an unknown failure`, `Socket cancellation on destruction failed: ...`, `TLS socket cancellation on destruction failed: ...`, `Socket readiness cancellation dispatch failed` / `Socket readiness cancellation failed`, and the message of a fatal poller failure (`socket readiness poll: ...`, `socket readiness wake receive: ...`) reported when the poller stops. `LogLevel` is `DBG`, `INFO`, `WARNING` or `ERR` (spelled `DBG`/`ERR` to avoid the Windows `DEBUG`/`ERROR` macros); `LogLevelName` renders them `DEBUG`, `INFO`, `WARNING`, `ERROR`. `ServerConfig::access_log_` is a separate per-exchange hook, not a diagnostic sink.

## Client (HTTP/1.1, WebSocket and HTTP/2)

The client layer is built on the same `SocketReadiness`, `ITransport` and `Promise` primitives as the server. Cleartext `http://` and `ws://` work with no TLS backend; `https://` and `wss://` go through the `IClientTlsEngine` seam, and the default `NullClientTlsEngine` refuses secure URLs with `ErrorCode::TLS` rather than falling back to plaintext. `OpenSslClientTlsEngine` is the built-in OpenSSL implementation when `JSPRONET_TLS` finds OpenSSL, and `SchannelClientTlsEngine` is the built-in Windows Schannel implementation. The client dials IPv4 and IPv6 addresses (iterating the resolved candidates) and resolves DNS on a detached background thread per lookup, not on a completion-pool worker; `TcpConnector::Connect(readiness, host, port, timeout)` is usable directly for outbound TCP, and its connect wait applies `timeout` per candidate with `TCP connect exceeded its deadline` on expiry. `WebSocketClientOptions::limits_` defaults to `Limits::Local()` rather than `Default()`.

```cpp
#include <jspronet/client/HttpClient.h>
#include <jspronet/client/Url.h>
#include <jspronet/client/WebSocketClient.h>
#include <jspronet/core/SocketReadiness.h>

Pool<true, 4>              pool{"my client"};
transport::SocketReadiness readiness{pool};

transport::HttpClientConfig config{};
// Optional: config.tls_ = std::make_shared<MyClientTlsEngine>(); for https/wss.
// Optional: config.prior_knowledge_http2_ = true; for cleartext h2c.
transport::HttpClient client{readiness, config};

auto response = co_await client.Get(transport::Url::Parse("https://example.com/api"));
// response.status_code_, response.status_, response.headers_, response.body_, response.final_url_,
// response.protocol_ ("http/1.1" or "h2"), response.redirect_count_

transport::WebSocketClientOptions ws_options{};
// ws_options.tls_ = your client TLS engine for wss://; ws_options.headers_ adds handshake headers.
auto stream = co_await transport::WebSocketClient::Connect(
  readiness, transport::Url::Parse("wss://example.com/chat"), ws_options
);
co_await stream->WriteText("hello");
auto message = co_await stream->Read();
```

- **`HttpClient`**: `Get`, `Post` and `Send(HttpClientRequest)`. `HttpClientRequest` carries `Method method_` (plus `method_raw_` for an `UNKNOWN`/custom token), an absolute HTTP/HTTPS `Url`, headers and a body. HTTP/1.1 connections are pooled per origin (`max_connections_per_origin_`, default 8 idle connections) with keep-alive, and retried only when an idle connection fails or answers `408` before a safe idempotent request is sent. Redirects (`301`/`302`/`303`/`307`/`308` with a `Location`) are followed by default (`follow_redirects_`) up to `max_redirects_` (default 10); cross-origin redirects strip `Authorization` and `Cookie`, `301`/`302` on `POST` and `303` on non-`HEAD` switch to `GET` and drop the body, while `307`/`308` preserve method and body. `response.final_url_`, `response.redirect_count_`, `response.status_` and `response.protocol_` describe the result. `Stop()` closes active and pooled connections and waits for HTTP/2 read loops to exit, so the poller can be torn down right after it returns.
- **HTTP/2**: when built with `JSPRONET_HTTP2=ON`, HTTPS requests offer ALPN `h2` followed by `http/1.1` by default (`enable_http2_`); if the TLS engine selects `h2`, concurrent requests multiplex over one `Http2ClientConnection` (nghttp2 handles HPACK, flow control and stream state). With `enable_http2_ = false`, HTTPS offers only `http/1.1` and stays on HTTP/1.1. Cleartext h2c uses prior knowledge through `HttpClientConfig::prior_knowledge_http2_` or `HttpClientRequest::prior_knowledge_http2_`; without HTTP/2 built in that fails with `ErrorCode::UNSUPPORTED`. Response headers and bodies obey `Limits`; a stream that exceeds them is rejected with `TOO_LARGE`. HTTP/2 over cleartext is also used for `http://` requests when prior knowledge is requested; `Upgrade: h2c` is not implemented.
- **`IClientTlsEngine`**: implement `Wrap(ClientTlsParams, inner, limits, timeouts)` to SNI/verify/negotiate TLS and return `ClientTlsResult{transport, negotiated_alpn}`. The engine receives `server_name_` (the URL hostname, for SNI and verification) and `alpn_protocols_` in preference order. `NullClientTlsEngine::Secured()` is false, and `Wrap` rejects with `ErrorCode::TLS` and `HTTPS/WSS requires a client TLS engine`. `HttpClient` and `WebSocketClient` reject a secure URL before dialling when the configured engine reports `Secured() == false` (`https requires a client TLS engine` / `wss requires a client TLS engine`). The WebSocket client offers only `http/1.1` through ALPN; HTTP/2 WebSockets are not supported.
- **Client WebSocket**: `WebSocketClient::Connect` dials `ws://` or `wss://`, generates a random `Sec-WebSocket-Key`, validates status `101`, `Upgrade`/`Connection` tokens and `Sec-WebSocket-Accept`, and returns a client-role `WebSocketStream`. A URL that is not a WebSocket URL is rejected with `ErrorCode::INVALID_URL` (`URL scheme is not ws or wss`); a non-101 answer is rejected with `ErrorCode::INVALID_UPGRADE` (`WebSocket upgrade was rejected`), and a malformed answer or wrong accept token with the same code (`Invalid WebSocket handshake response`). Client frames are masked, incoming messages preserve text/binary type, bytes arriving in the same segment as the `101` response are kept for the first `Read`. By default it offers `permessage-deflate` when the build supports it (`permessage_deflate_`); `headers_` adds handshake headers such as `Origin` or `Sec-WebSocket-Protocol`; `limits_` defaults to `Limits::Local()`, `timeouts_` to `Timeouts::Default()` and `connect_timeout_` to 30 s. `WebSocketStream::Connect(socket, host, target, extra_headers, limits, timeouts, permessage_deflate)` is available for callers that already have a socket; it sends `permessage-deflate` unless `extra_headers` already supplies `Sec-WebSocket-Extensions`.
- **Compression**: the client advertises `gzip`/`br` only when the corresponding decoder is compiled in (`enable_compression_` defaults to `true`), and transparently decodes `Content-Encoding: gzip`/`x-gzip`/`br` on responses, removing `Content-Encoding` and `Content-Length` from the returned headers. A `Content-Encoding` it does not recognise (for example `deflate`) is left untouched with its raw body.
- **Errors**: client failures use `TransportError` codes including `INVALID_URL`, `DNS`, `CONNECT`, `TLS`, `TIMEOUT`, `TOO_LARGE`, `TOO_MANY_REDIRECTS`, `INVALID_UPGRADE`, `HTTP2`, `UNSUPPORTED` and `STOPPED`. URLs are validated by `Url::Parse` (`INVALID_URL` with the specific reason, such as `URL requires a scheme` or `Unsupported URL scheme`); `WebSocketClient::Connect` accepts a `Url` value, so callers that need that validation apply `Url::Parse` first.

## Routing, streaming, cookies, sessions and TLS

These optional layers sit on top of the raw `Server` facade; the transport remains available unchanged.

### Routing and query strings

`Router` matches the method and path part of the target (the query string is ignored during routing). Literal segments, `:name` parameters (captured percent-decoded in `RouteParams`) and a final `*` wildcard are supported. `HEAD` falls back to a `GET` route, and a path that exists for another method answers `405` with an `Allow` header.

```cpp
#include <jspronet/http/Router.h>

transport::Router router;
router.Get("/users/:id", [](transport::Server::Request const& request, transport::RouteParams const& params) {
   auto const verbose = request.Query("verbose").value_or("no");   // decoded query parameter
   return transport::HttpResponse::Json(
     transport::Status::OK,
     R"({"id":")" + std::string{*params.Get("id")} + R"(","verbose":")" + verbose + R"("})"
   );
});
server->OnRequest(router.Handler());
```

`ParseQuery` / `QueryValue` and `PercentDecode` are also usable directly (`Request::Path()`, `Request::QueryString()`, `Request::Query(name)` expose the same view of the current target). Query parameter values decode `+` as a space and `%XX` escapes; malformed escapes are kept verbatim.

### Request body streaming

Register a `StreamingRequestHandler` with `Server::OnRequest` (an overload of the buffered `RequestHandler`): only the request head is parsed before the handler runs, and the handler reads the body incrementally from `RequestStream`. Fixed-length and chunked bodies are decoded; `Expect: 100-continue` is answered before the handler runs. Total body bytes still obey `Limits::body_bytes_`, and `Timeouts::body_` bounds the reads. If the handler answers without consuming the whole body, the connection is closed after the response (`Connection: close`).

```cpp
#include <jspronet/http/RequestStream.h>

server->OnRequest([](transport::Server::Request const&, transport::RequestStream& body) {
   return Promise<transport::HttpResponse>{
     [&body]() -> Promise<transport::HttpResponse> {
        std::uint64_t total = 0;
        while (auto chunk = co_await body.Read()) {   // chunk is std::string
           total += chunk->size();                    // process or hash it here
        }
        co_return transport::HttpResponse::Json(
          transport::Status::OK, R"({"bytes":)" + std::to_string(total) + "}"
        );
     }
   };
});
```

`RequestStream::ReadAll(max_bytes)` is a convenience for small bodies that throws `TOO_LARGE` beyond its cap. Streaming applies to HTTP/1.1 requests; HTTP/2 streams keep the buffered handler path.

### Cookies and sessions

`Cookie` serializes a `Set-Cookie` value with `Path`, `Domain`, `Max-Age`, `Secure`, `HttpOnly` and `SameSite` (`Strict`, `Lax`, `None`); `HttpResponse::AddCookie` appends it without replacing earlier cookies. `ParseCookies` / `FindCookie` read the `Cookie` request header, and `Server::Request::Cookie(name)` is a shortcut for it.

`SessionStore` keeps thread-safe in-memory sessions keyed by a random 256-bit identifier (`BCryptGenRandom` on Windows, `RAND_bytes` on POSIX) carried in an `HttpOnly` cookie with a sliding expiry; `Open` creates a session and sets the cookie when absent, `Save` persists changes, `Destroy` deletes it and expires the cookie. Sessions live in process memory only - use a shared store or a reverse proxy for multi-process deployments. The internet-facing `SecurityPolicy` has its own pluggable `ISessionStore` seam (`InMemorySessionStore` by default) so an application can back sessions with Redis, SQLite or another shared store; see [Security policy and internet exposure](#security-policy-and-internet-exposure).

```cpp
#include <jspronet/server/Session.h>

transport::SessionStore sessions{transport::SessionConfig{.cookie_name_ = "sid"}};
server->OnRequest([&sessions](transport::Server::Request const& request) {
   auto response = transport::HttpResponse::Text(transport::Status::OK, "");
   auto session  = sessions.Open(request.Cookie("sid").value_or(""), response);
   if (!session->Get("user")) {
      session->Set("user", "alice");
      sessions.Save(*session);
   }
   response.body_ = std::string{session->Get("user").value_or("")};
   return response;
});
```

### Built-in TLS (OpenSSL and Schannel)

When OpenSSL with `libssl` is available (the default on Linux; auto-detected on Windows), `JSPRONET_TLS=ON` enables `OpenSslTlsEngine` and `OpenSslClientTlsEngine` (the server also needs `OpenSSL::SSL`; on Linux libcrypto is linked regardless for SHA-1). On Windows, `JSPRONET_SCHANNEL=ON` (the default there) enables `SchannelTlsEngine` and `SchannelClientTlsEngine` backed by the native Windows Schannel provider, with no third-party TLS library to ship. On non-Windows platforms Schannel is not built. `NullTlsEngine` and `NullClientTlsEngine` stay the defaults, so nothing changes until you set `ServerConfig::tls_` / `HttpClientConfig::tls_` (or use `WebSocketClientOptions::tls_`). The server engines load a certificate chain and key (PEM for OpenSSL, PKCS#12 for Schannel), share the ready-made `ITransport` seam (the returned transport also exposes `NegotiatedProtocol()`), and HTTP/1.1, WebSocket and HTTP/2 work over TLS unchanged. Both server engines default to a minimum of TLS 1.2. The client engines verify the certificate chain and, by default, the hostname (`verify_peer_` defaults to `true`), send SNI from `ClientTlsParams::server_name_`, offer ALPN in the caller's order and return the negotiated protocol. The OpenSSL and Schannel server transports are driven by the readiness poller; neither implements completion-port decoration, so with `proactor_threads_ > 0` they reject the connection with `ErrorCode::TLS` (`This TLS engine cannot wrap a transport it did not build; ...`) instead of serving it unencrypted. Without the corresponding backend the factories reject with `ErrorCode::UNSUPPORTED` (`... TLS backend is not built in this configuration`); `OpenSslClientTlsEngine` and `SchannelClientTlsEngine` additionally require a `PlainTransport` created by the library as the inner transport.

The two server configurations differ:

| Setting | `OpenSslServerConfig` | `SchannelServerConfig` |
| --- | --- | --- |
| Certificate material | `certificate_chain_file_` (PEM chain) and `private_key_file_` (PEM key); both required | `pfx_file_` (PKCS#12 with chain and key) and `pfx_password_`; file required |
| Version policy | `min_version_` default `"1.2"` (accepts `"1.0"`, `"1.1"`, `"1.2"`, `"1.3"`); `max_version_` default empty = OpenSSL's maximum (normally TLS 1.3) | `min_protocol_` default `"1.2"`, `max_protocol_` default `"1.3"`; only the ranges `1.2..1.3`, `1.2..1.2` or `1.3..1.3` are accepted, anything else throws `ErrorCode::TLS` |
| Cipher policy | `cipher_list_` for TLS 1.2 and below and `ciphersuites_` for TLS 1.3; empty keeps OpenSSL defaults; an invalid list throws `ErrorCode::TLS` | none exposed (uses Schannel/OS defaults for the enabled protocols) |
| Client certificates (mTLS) | `client_ca_file_` enables client-certificate verification against that PEM CA bundle; `require_client_cert_` (default `false`) makes a client certificate mandatory; empty `client_ca_file_` means no client-certificate check | none exposed |
| ALPN | `alpn_protocols_`, default `{"http/1.1"}` | `alpn_protocols_`, default `{"http/1.1"}` |
| Reload | `Reload()` rebuilds the `SSL_CTX` from the configured files | `Reload()` re-imports the PKCS#12 file |

Set `alpn_protocols_ = {"h2", "http/1.1"}` to serve HTTP/2 over TLS: the server picks the first entry the client also offers, a connection whose handshake selects `h2` is handed to the HTTP/2 driver, and every other connection stays on HTTP/1.1. Advertising `"h2"` requires a build with `JSPRONET_HTTP2=ON`; without it the engine constructor rejects the list with `ErrorCode::TLS` rather than negotiating a protocol the server cannot speak, and the same validation rejects empty or over-long names and the cleartext-only `"h2c"` token. An empty list disables ALPN advertisement.

`ITlsEngine::Reload()` swaps in freshly loaded material while established connections keep the context/credentials they handshook with; a reload failure throws and leaves the previous material active. `SecurityPolicy::ReloadTls()` forwards to it for certificate rotation. On POSIX the OpenSSL transport uses a custom socket BIO built on `SocketPlatform::Send` (`MSG_NOSIGNAL`), so a peer reset surfaces as a TLS write error instead of `SIGPIPE`. Client tuning is engine-specific: `OpenSslClientConfig` has `ca_file_`, `ca_path_` (empty uses the system trust store), `verify_peer_`, and `client_certificate_file_` / `client_key_file_` for client mTLS; `SchannelClientConfig` has `ca_file_` (PEM or DER roots; empty uses the Windows system roots), `verify_peer_`, and `client_pfx_file_` / `client_pfx_password_` for client mTLS. OpenSSL and Schannel client transports require the inner transport to be a `PlainTransport`. The TLS integration tests generate self-signed certificates at run time and cover version policy, hot reload, mTLS and ALPN (`tests/TlsSecurityTest.cpp`), including end-to-end HTTP/2 over TLS and its HTTP/1.1 fallback on the engines when built with HTTP/2.

```cpp
#include <jspronet/server/OpenSslTls.h>
#include <jspronet/client/OpenSslClientTls.h>

transport::ServerConfig config{};
config.port_ = 8443;
config.tls_  = transport::MakeOpenSslTlsEngine(
  transport::OpenSslServerConfig{.certificate_chain_file_ = "server.crt", .private_key_file_ = "server.key"}
);

transport::HttpClientConfig client_config{};
client_config.tls_ = transport::MakeOpenSslClientTlsEngine(
  transport::OpenSslClientConfig{.ca_file_ = "ca.crt"}   // empty uses the system trust store
);
```

On Windows the same seams are implemented by Schannel using a PKCS#12 certificate for the server and Schannel's own chain/hostname verification for the client:

```cpp
#include <jspronet/server/SchannelTls.h>
#include <jspronet/client/SchannelClientTls.h>

transport::ServerConfig config{};
config.port_ = 8443;
config.tls_  = transport::MakeSchannelTlsEngine(
  transport::SchannelServerConfig{.pfx_file_ = "server.pfx", .pfx_password_ = "secret"}
);

transport::HttpClientConfig client_config{};
client_config.tls_ = transport::MakeSchannelClientTlsEngine(
  transport::SchannelClientConfig{.ca_file_ = "ca.crt"}   // empty uses the Windows system roots
);
```

## Security policy and internet exposure

`transport::Secure(config, options)` turns a default `ServerConfig` into a hardened listener for one of three exposure profiles and installs a `SecurityPolicy` behind the server hooks. The policy is the single place where admission, browser-origin checks, rate limits, response hardening and access logging live, so a handler cannot forget them. The full operational guide - reverse-proxy templates (Caddy, nginx, Traefik), direct TLS exposure, secret rotation, certificate reload and penetration-test checklists - is in [`docs/SECURITY_DEPLOYMENT.md`](docs/SECURITY_DEPLOYMENT.md).

```cpp
#include <jspronet/server/Security.h>

transport::ServerConfig config{};
auto policy = transport::Secure(config, transport::SecurityOptions{
   .exposure_      = transport::Exposure::REVERSE_PROXY,   // or DIRECT (TLS mandatory) / LOCAL
   .port_          = 8080,
   .allowed_hosts_ = {"vfrnav.example.com"},
   .shared_secret_ = secret,                               // >= 16 characters
});
// config.request_guard_, config.response_filter_ and config.access_log_ are installed.
// Keep `policy` alive to rotate secrets, revoke sessions or reload TLS certificates.
```

| Profile | Binding | Admission |
| --- | --- | --- |
| `Exposure::LOCAL` (default) | loopback only (`127.0.0.1` / `::1`) | Browser clients bootstrap a session cookie; originless native clients are admitted; `LocalToken()` is the ephemeral secret for native tools |
| `Exposure::REVERSE_PROXY` | loopback behind a TLS-terminating proxy | Shared secret required on every request and upgrade (`X-JSProNet-Auth` from a trusted proxy, `Authorization: Bearer`, `?token=`) or a valid session cookie; `X-Forwarded-For` honoured only from trusted loopback peers |
| `Exposure::DIRECT` | `0.0.0.0` by default | TLS mandatory (`Secure` refuses a non-`Secured()` engine), HSTS and `Secure` session cookies, forwarded headers never trusted, same shared-secret rules |

What the policy provides:

- **Authentication and sessions** - constant-time secret checks; `RotateSecret()` keeps the previous secret valid for rolling proxy/backend restarts; opaque 256-bit session identifiers with sliding TTL and an absolute cap; revoke one or all sessions; bootstrap cookies on successful local/secret-authenticated responses. Session storage goes through `ISessionStore`: the default `InMemorySessionStore` is bounded and process-local, while an application running several instances or needing sessions across restarts can supply a shared implementation (Redis, SQLite, ...) to `SecurityPolicy` / `Secure`.
- **Admission controls** - strict `Host` allow-list, `Origin` checks for WebSocket upgrades (with an explicit opt-out for originless native clients), per-client token-bucket rate limiting with separate buckets for normal requests and upgrades (defaults: 20 requests/s sustained, burst 40, up to 1024 tracked clients), temporary and automatic bans (threshold/window/duration; automatic bans are off by default because `auto_ban_threshold_` is `0`, set a positive failure count to enable them), and trusted-proxy hop counting for `X-Forwarded-For`.
- **Response hardening** - `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, configurable `Content-Security-Policy`, `Permissions-Policy`, cross-origin isolation headers, `Cache-Control: no-store`, `Strict-Transport-Security` over TLS, per-request correlation IDs (`X-Request-Id`) and `WWW-Authenticate`/`Retry-After` on refusals.
- **Access logging** - one JSON object per exchange (`LogAccess`) with tokens redacted from query strings; `SetAccessLogSink` accepts a custom sink, and `SecurityOptions::log_file_` installs a `RotatingLogSink` with size-based rotation and retention (`log_max_bytes_`, `log_max_files_`). Logging failures never throw into the request path.
- **Hardened defaults** - `Secure` applies `HardenedLimits()` (8 KiB headers, 64 KiB bodies, 1 MiB WebSocket messages, 8 KiB read buffers), `HardenedTimeouts()` (5 s header, 10 s body/write stall, 30 s idle, 60 s request) and `HardenedPolicy()` (256 connections, 64 per peer, 64 pending refusals, 503 shedding).
- **TLS lifecycle** - both `OpenSslServerConfig` and `SchannelServerConfig` expose minimum/maximum TLS version settings and ALPN protocols (set `alpn_protocols_ = {"h2", "http/1.1"}` for HTTP/2 over TLS; the default `{"http/1.1"}` serves HTTP/1.1 only). OpenSSL additionally exposes `cipher_list_` / `ciphersuites_` and `client_ca_file_` + `require_client_cert_` for mutual TLS; Schannel exposes neither (see [Built-in TLS](#built-in-tls-openssl-and-schannel)). `ReloadTls()` hot-reloads certificate/key material while keeping the listener and existing connections alive.

On top of the policy the transport exposes two deployment controls: `ServerConfig::proxy_protocol_` accepts a HAProxy PROXY protocol v1 header (`PROXY TCP4/TCP6 ...` or `PROXY UNKNOWN`) from a load balancer and uses that source address for policy and logging, and `ServerConfig::max_in_flight_requests_` caps simultaneous handler executions across HTTP/1.1, HTTP/2, streaming and upgrades, answering excess work with `503 Service Unavailable` and `Retry-After: 1`. The hardened verification suite (`tests/SecurityTest.cpp`, `tests/SecurityCoverageTest.cpp`, `tests/TlsSecurityTest.cpp`, `scripts/security_probes_secure.py`, `scripts/security-scan.sh`, `scripts/security-stress.sh`, `FuzzSecurityParsers`) is exercised by the `Security` workflow on every push and pull request; failures open or update a `security-regression` issue.

### JSON

`JSProNet` does not bundle a JSON parser or serializer. Parse and serialize request and response bodies with [alx-home/json](https://github.com/alx-home/json), the companion typed JSON library for C++20 with compile-time reflection (`js::Parse` / `js::Stringify` over `PROTOTYPE` structs), then pass the result to `HttpResponse::Json` or read it from a request body. [examples/rest_api.cpp](examples/rest_api.cpp) is a complete REST API built this way (typed request/response structs, validation, JSON error bodies) and [examples/README.md](examples/README.md) walks through it.

## Scope and non-goals

`JSProNet` is a transport library that also ships the convenience layers above:

- Clients cover HTTP/1.1, WebSocket (`ws`/`wss`) and, with `JSPRONET_HTTP2`, HTTP/2. HTTP/3 is not implemented; `Upgrade: h2c` is not supported (cleartext HTTP/2 uses prior knowledge), and WebSocket over HTTP/2 (RFC 8441) is not supported.
- The server speaks HTTP/1.1 and, with `JSPRONET_HTTP2=ON`, HTTP/2 over TLS through ALPN `h2` or in cleartext as `h2c`; no HTTP/3. The optional OpenSSL (built where OpenSSL `libssl` is found) and Schannel (Windows) backends secure HTTP/1.1, WebSocket and HTTP/2 over TLS; the defaults are `NullTlsEngine`/`NullClientTlsEngine`, and without a built backend or a custom engine no connection is encrypted (implement `ITlsEngine`/`IClientTlsEngine` yourself or terminate at a reverse proxy). Built-in engines work with the readiness poller, not with completion ports. WebSocket compression (`permessage-deflate`) is available when zlib is linked (`JSPRONET_WS_DEFLATE`, default on).
- `Router`, query parsing, cookies and in-memory sessions are provided as opt-in layers; `target_` and `headers_` remain raw on `HttpRequest`. The plain `SessionStore` is in-memory only; the hardened `SecurityPolicy` has a pluggable `ISessionStore` seam (default still in-memory). There is no template engine, form/multipart body parser, signed-cookie layer or built-in persistent session backend. JSON is not bundled: use [alx-home/json](https://github.com/alx-home/json).
- Buffered request bodies are retained up to `Limits::body_bytes_` (1 MiB by default) and delivered whole; use `Server::OnRequest(StreamingRequestHandler)` (HTTP/1.1) to read a body incrementally. Client requests and responses are whole-message. `StaticFiles` serves embedded or mapped bytes, not files read from disk.
- Keep-alive is managed by `Server` (per-request idle/phase timeouts, `Connection: close` when closing, `ServerConfig::keep_alive_`) and by `HttpClient` for pooled client connections. When using `HttpRequestReader` directly, the application decides when to close a connection, must pass any `remaining_` bytes as the next request's `prefix`, and must supply `Timeouts` if it wants phase deadlines.
- WebSocket has automatic pong replies and close-frame handling in wslay, but no public API to initiate application pings, no subprotocol negotiation on the server and no close frame on `Stop()`. `permessage-deflate` is supported on both client and server when built in; other extensions are ignored. Text and binary messages are both supported in both directions.
- The server listens on the address in `ServerConfig::listen_address_` (default `127.0.0.1`; IPv4 dotted quad or IPv6 literal). `0.0.0.0` binds every IPv4 interface, `::` is dual-stack where the OS supports it, and a specific IPv6 address is IPv6-only. The client resolves and dials IPv4 and IPv6 candidates.
- One poller thread per `SocketReadiness`, and `ServerConfig::pollers_` defaults to `1`. On Linux the default backend is `epoll` (O(ready) syscall, O(n) registration diff in userspace); `poll` is the portable backend and `WSAPoll` is the O(n) Windows one. `Server` also runs a separate accept thread and accept poller; connections are distributed round-robin over the `pollers_` shards. On Windows `ServerConfig::proactor_threads_ > 0` switches connection I/O to an I/O completion port ([completion ports](#completion-ports)), and `pollers_` is then unused. Sharding multiplies the poller ceiling by its count. See the measured ceiling in [Performance](#performance).
- Writes are coalesced per call, not buffered across calls: `WriteMany` and `WebSocketStream` gather what is already queued (up to 16 frames per gathered send in the stream), but there is no output buffer a caller can append to and flush later, and no write behind an `AsyncSocket` operation that is already in flight. Server response compression and WebSocket compression are separate opt-ins; the latter uses zlib when available.

## I/O backends

The poller waits through an `IIoBackend`, chosen per poller. The reactor above it is identical either way, so switching is one argument:

```cpp
#include <jspronet/core/IoBackend.h>

// Portable: poll / WSAPoll. O(n) per call, everywhere.
auto readiness = transport::SocketReadiness{dispatcher, metrics, transport::MakePollBackend()};

// Linux: epoll. The syscall costs O(ready) instead of O(n).
auto readiness = transport::SocketReadiness{dispatcher, metrics, transport::MakeEpollBackend()};

// Whatever this platform does best: epoll on Linux, otherwise poll.
auto readiness = transport::SocketReadiness{dispatcher, metrics, transport::MakeDefaultIoBackend()};

readiness.BackendName();   // "poll" or "epoll"
```

`IIoBackend` is deliberately one call wide - hand it the descriptors you care about and a timeout, get back how many are ready:

```cpp
int Wait(std::span<SocketPlatform::PollDescriptor> descriptors, std::chrono::milliseconds timeout);
void Wake() const;
void Drain() const;
NativeSocket WakeSocket() const;
```

- **`PollBackend`** forwards to `poll`/`WSAPoll`. It is the pre-2.0 behaviour behind the seam, so nothing changes for existing users.
- **`EpollBackend`** keeps a registration set, diffs it against the descriptors it is handed each cycle (`EPOLL_CTL_ADD`/`MOD`/`DEL`), and calls `epoll_wait`. The userspace diff is O(n), but the **syscall** is O(ready): unlike `poll`, `epoll_wait` does not copy the descriptor array in either direction, and `WSAPoll` on Windows is considerably slower than either.
- `MakeEpollBackend()` only exists where epoll does. `JSPRONET_HAS_EPOLL` is `1` on Linux and `0` everywhere else, and off Linux the factory is **not declared at all**, so a platform mistake is a compile error rather than a runtime exception nobody catches in time.

Windows has a second, completion-based path ([completion ports](#completion-ports)) for when the O(n) scan itself becomes the cost.

**What is not here:** there is no IOCP *readiness* backend, because completion ports are not readiness-based - they are a separate I/O path, described next.

### Completion ports (Windows)

`ServerConfig::proactor_threads_` replaces the poller with an I/O completion port, which is a different model rather than another backend:

```cpp
auto config = transport::ServerConfig{};
config.proactor_threads_ = 4;   // 0 keeps the poller
auto server = transport::Server::Create(config);
```

`IIoBackend` is a *reactor* seam: wait until a socket is ready, then call `recv`. A completion port is a *proactor*: hand the kernel a buffer, and a completion arrives later. There is no way to ask a port "is this readable", so `PlainTransport`, its readiness waits and its write-coalescing loop have a sibling in `TransportIocp.cpp` - `WSARecv`/`WSASend` posted directly, with the waiting coroutine resumed on the thread that received the completion.

What that changes:

- **No linear scan.** `WSAPoll` re-scans every descriptor per call; a port reports only what finished, so cost tracks work done rather than socket count.
- **No cross-thread hand-off.** The reactor wakes, returns from `poll`, then dispatches the continuation to a worker pool. Here the coroutine resumes where the completion landed.
- Accepting still goes through `Acceptor`: `AcceptEx` would need a second lifecycle for the listener, and accepting is one syscall per connection rather than a per-request cost. For the same reason `pollers_` is unused in this mode.

Two details of the design are worth knowing:

- **Completions are settled one at a time per connection.** `AsyncSocket` allows one read and one write in flight, and their completions can land on two port threads simultaneously. Resuming both concurrently would re-enter state that is written for a single caller, so settlement is serialized per connection with a recursive mutex - a fraction of the cost of the dispatch this path removes.
- **A deadline is registered before its operation is posted, and cancelled when it completes.** Registering it afterwards leaves the entry queued for its full duration when an operation finishes immediately, so pending timers would scale with the request rate rather than with what is in flight.

**When it is faster, and when it is not.** A completion port cannot complete inline: even when the bytes are already in the socket buffer, `WSARecv` has to post an operation and a port thread has to pick the completion up. The reactor can skip that entirely - a `recv` on a socket with buffered data returns immediately, which is the `read, data already buffered` row in [Performance](#performance) and the common case for a keep-alive connection under steady load. Measured over loopback with a saturating client, the poller therefore wins on small-request throughput:

| Connections | Poller | Completion port |
| --- | --- | --- |
| 100 | **118 800 req/s** | 98 100 req/s |
| 500 | **112 900 req/s** | 94 100 req/s |
| 2000 | **90 700 req/s** | 77 000 req/s |
| 4000 | **80 100 req/s** | 70 500 req/s |

So choose the completion port for the problem it actually solves - the O(n) scan when many connections are registered but only a few are busy - not as a blanket speed-up for request throughput. Because every operation must round-trip through the port, a hybrid that tries `recv`/`send` first and posts only on `WSAEWOULDBLOCK` is the obvious next step; it is not implemented here. The same measurement applies to the reactor's own ceiling: at these sizes neither path is limited by the poll scan, they are limited by the per-request work above the transport.

`NullTlsEngine` composes with it: the port builds the transport and `ITlsEngine::Wrap(std::shared_ptr<ITransport>, ...)` returns it unchanged. A TLS engine needs to override that decorating overload to compose with completion ports; an engine that only implements the readiness overload rejects the connection with `ErrorCode::TLS` instead of serving it unencrypted. Neither built-in server engine (`OpenSslTlsEngine`, `SchannelTlsEngine`) overrides it, so with `proactor_threads_ > 0` and either of them every TLS connection fails with `ErrorCode::TLS`; use the readiness poller for TLS or supply an engine implementing the decorating overload. The client-side OpenSSL engines likewise require a library-built `PlainTransport` inner transport.

### Sharding

`ServerConfig::pollers_` starts N poller threads, each with its own `SocketReadiness` and its own backend instance, and hands each accepted connection to the next one round-robin:

```cpp
auto config      = transport::ServerConfig{};
config.pollers_  = 4;                     // one per core you want doing I/O
auto server      = transport::Server::Create(config);
server->Pollers();                        // 4 - clamped to at least 1
```

- **What it buys**: readiness work and the dispatch it causes spread over cores. One poller is one thread, and a busy server reaches 100 % of that thread long before it reaches the machine's capacity.
- **What it does not do**: accepting does not use any of the shards. `Server` owns a separate single-thread accept pool with its own `SocketReadiness` just for the listener; the accepted connection is handed to the next shard round-robin. One listener needs no `SO_REUSEPORT` and has one backlog, so the connection ceiling and backlog behaviour stay simple.
- **What stays global**: the connection ceiling (`ConnectionPolicy::max_connections_`), the metrics counters (relaxed atomics, so every shard increments the same numbers) and shutdown. `Drain()` and `Stop()` close connections whichever poller owns them.
- **What it costs**: one thread per poller and one wake pair per poller, plus the accept thread and its wake pair. `pollers_ = 1` is the single-connection-poller behaviour and the default; `proactor_threads_ > 0` on Windows bypasses the connection pollers for connection I/O (accepting still uses the accept poller).
## Observability

A server you cannot see into is not operable. `Metrics` counters are cheap relaxed atomics maintained by the poller and server paths that update them; a sink only observes changes. Not every enum member is wired into a server path yet (see the table below).

```cpp
#include <jspronet/core/Observability.h>

class MySink final : public transport::Metrics::Sink {
public:
	void Observe(transport::Metric metric, std::uint64_t value) noexcept override {
		// On the hot path: publish to a queue or a lock-free buffer. Never block here.
		export_gauge(transport::MetricName(metric), value);
	}
};

auto config      = transport::ServerConfig{};
config.metrics_  = std::make_shared<transport::Metrics>(std::make_shared<MySink>());
config.log_      = my_logger;   // optional; installs a process-wide diagnostic sink (null -> stderr)
```

The counters are cheap relaxed atomics; a `Metrics::Sink` receives `Observe(metric, value)` after each `Add`/`Set` on the thread that changed it. Not every enum member is updated by every server path yet; this table reflects where each is actually changed in the current implementation:

| Counter | Updated by | Meaning |
| --- | --- | --- |
| `connections_open` | `Server` after transport setup and when a session ends | Gauge: live accounted connections |
| `connections_accepted` | `Server` for each connection whose transport opened or was admitted into a refusal, including over-limit ones that are then shed or dropped | Connections accepted for serving or refusal since start |
| `connections_shed` | `Server` for each over-limit connection, both those answered with 503 and those dropped outright | Refused past the connection policy |
| `connections_dropped` | `Server` when an over-limit connection is closed without a response (a TLS listener, or `max_pending_refusals_` reached) | Over-limit connections dropped outright |
| `connections_closed` | `Server` at the end of every session | Sessions ended (peer, error, timeout or shutdown) |
| `requests_total` | `Server::WriteResponseBody` (buffered and streaming HTTP/1.1 responses, including POST reads; also HEAD) | HTTP/1.1 requests answered |
| `bytes_out` | `Server::WriteResponseBody` for non-HEAD responses | Serialized response bytes written on HTTP/1.1 |
| `waits_completed` | `SocketReadiness` (when constructed with shared metrics) | Readiness waits that fired in the poll cycle |
| `waits_expired` | `SocketReadiness` | Readiness waits rejected at their deadline |
| `requests_rejected`, `bytes_in`, `accept_exhausted` | Reserved enum values; not incremented by the current server code | Do not rely on them for dashboards yet |

HTTP/2 streams are not included in `requests_total`/`bytes_out` (the server's `HandleHttp2` path only applies the in-flight budget and handler; the HTTP/2 driver applies compression and reports through the access log).

Names come from `MetricName()`, which is a stable contract: dashboards can key on them.

- **`LogSink`** receives the library's own diagnostics - thread naming, poller failures, completion dispatch, socket cancellation, wake failures - through `ReportDiagnostic`. `ServerConfig::log_` installs it with `SetLogSink` (process-wide, not per server); leaving it null restores the default, which prints to `std::cerr` as `[LEVEL] message`. A no-op `LogSink` is how you silence diagnostics. `LogLevel` is `DBG`/`INFO`/`WARNING`/`ERR` - spelled that way because `DEBUG` and `ERROR` are Windows macros; `LogLevelName` returns `DEBUG`/`INFO`/`WARNING`/`ERROR`.
- **`Clock`** is the time source for deadlines, wired through `ServerConfig::clock_` into the accept poller and every connection poller, and read by the transports attached to them (`PlainTransport::SetReadDeadline`, writes and TLS reads derive deadlines from the poller's clock). Injecting a fake clock expires a timeout without sleeping.
- Reading without a sink works too: `metrics.Get(Metric::REQUESTS_TOTAL)` from anywhere, and `Add`/`Set` work without a sink.
- `ServerConfig::access_log_` is the per-exchange hook (`ExchangeResult{status_, bytes_, keep_alive_, peer_}`, request) called before the response is written; `SecurityPolicy::SetAccessLogSink` is a separate JSON access-log sink, not `LogSink`.

## Compression

A server facing clients directly has no proxy to encode its responses, so content coding is built in. It is off only when the build links no coder:

```powershell
cmake -S . -B build -DJSPRONET_COMPRESSION=zlib-ng -DJSPRONET_BROTLI=ON
```

- **`JSPRONET_COMPRESSION`**: `none` (default, zero new dependencies), `zlib` or `zlib-ng`. `zlib-ng` is ABI-compatible with zlib and faster at the same level, which is why nginx ships it.
- **`JSPRONET_BROTLI`**: adds `br`. Browsers prefer it via `Accept-Encoding`, and it is 15-25 % smaller than gzip on text at equal CPU.

When the surrounding build already provides zlib - a parent project that fetches it, or a dependency that ran `find_package(ZLIB)` - that one is used and the choice is reported at configure time. zlib-ng's compatibility mode creates a target named `zlib`, so fetching it into such a build would fail the configure with a duplicate target; one deflate implementation per binary is also the right outcome. A static target is preferred when the provider defines one, because linking a shared zlib from a static library makes every consumer require the DLL at run time. Nothing is written into the parent's cache with `FORCE` either way.

The server negotiates per request through `HttpResponse`:

```cpp
auto config = transport::ServerConfig{};
config.compression_ = transport::CompressionPolicy::Default();  // 1 KiB threshold, gzip 6, br 5
// or, for a CPU-bound server:
config.compression_ = transport::CompressionPolicy::Fast();
```

What it does, and what it deliberately does not:

- **Negotiation follows RFC 9110 12.5.3.** `q=0` is a refusal, unlisted codings need a `*` wildcard, and the stronger accepted coding of the two wins. An absent or empty `Accept-Encoding` gets identity.
- **Only worth it.** Bodies under `threshold_bytes_` are left alone: compressing 200 bytes costs more CPU than it saves, and a tiny gzip can be larger than its input.
- **Never twice, never for nothing.** A response that already carries a non-empty `Content-Encoding` other than `identity` is untouched, and an encoding that did not shrink the body is discarded. One coding per response; the server only produces `gzip` and `br` when those coders are compiled in. Empty bodies and bodyless statuses (`204`, `304`, etc.) are never encoded.
- **Already-compressed media are skipped** by `IsCompressible`: `image/jpeg`, `image/png`, `image/gif`, `image/webp`, `image/avif`, `image/x-icon`, every `video/*` and `audio/*`, `font/woff`, `font/woff2`, `application/zip`, `application/gzip`, `application/x-gzip`, `application/zstd`, `application/x-brotli`, `application/pdf` and `application/octet-stream`. Text, JSON, JavaScript, CSS, WASM, `image/svg+xml`, other image types, other fonts and an absent `Content-Type` are treated as compressible.
- **`Vary: Accept-Encoding` is added whenever compression is possible for an eligible response**, not only when applied: an already-present `Vary` is extended rather than duplicated. That includes responses under `threshold_bytes_` or with no `Accept-Encoding`: this stops a shared cache handing a compressed body to a client that cannot decode it. Ineligible responses (no body, bodyless status, already encoded, incompressible type) get no `Vary`. A build with no coder linked makes `ApplyCompression` a no-op that adds neither header.
- Server compression is applied to both HTTP/1.1 (buffered and streaming responses, including refusals written through `WriteResponse`) and HTTP/2 handler responses. `CompressionPolicy::Fast()` uses a 2 KiB threshold, gzip level 3, brotli quality 3 and window 18. The client decodes `gzip`/`br` only when those decoders are built in, and advertises only what it can decode.

Measured on Release, 100 KiB of repetitive HTML, over six clean runs (a seventh was discarded when the counter self-check tripped): **gzip 72-174 us (median 154), brotli 196-224 us (median 216)**. The gzip spread is real and bimodal rather than noise - the same binary lands near 72 us or near 170 us depending on whether the OS schedules it on a performance or an efficiency core - so treat it as a range; brotli is stable within about 15 %. The ratio is unrealistically good (0.4 % and 0.1 %) because the body is one repeated string; realistic mixed markup lands at 10-20 %. The `CompressionTest` suite covers the negotiation corner cases, the skip rules, double-encoding and the bodyless-status case.

## Static files

A server that embeds a web UI has to serve a bundle, and the obvious version of that is wrong in one specific, silent way: a production build emits a separate `.css`, browsers apply strict MIME checking to a stylesheet, and a `.css` answered as `text/html` is **refused** — so the app renders unstyled and the console blames a file that is fine. `StaticFiles.h` is that handler, written once:

```cpp
#include <jspronet/server/Server.h>
#include <jspronet/http/StaticFiles.h>

// Usually a generated table: path -> bytes, so nothing is read from disk at run time.
extern std::map<std::string, std::string, std::less<>> const& WEB_BUNDLE;

auto server = transport::Server::Create(config);
server->OnRequest(transport::StaticFiles(
  WEB_BUNDLE,
  transport::StaticFilesConfig{
    .mount_  = "/ui",                              // strip this prefix before the lookup
    .index_  = "index.html",
    .fallback_ = transport::SpaFallback::INDEX,    // unknown extensionless path -> index.html
    .cache_control_ = "public, max-age=31536000, immutable",
  }
));
server->OnUpgrade(...);  // your WebSocket relay, mounted outside /ui
```

What it decides for you, and why:

- **`Content-Type` from the extension**, with the four that matter spelled correctly: `text/javascript` (not the older `application/javascript`, per RFC 9239), `text/css`, `text/html`, `font/woff2`. The embedded table covers `html`, `htm`, `js`, `mjs`, `css`, `json`, `map`, `svg`, `png`, `jpg`, `jpeg`, `gif`, `webp`, `avif`, `ico`, `woff`, `woff2`, `ttf`, `otf`, `txt`, `md`, `xml`, `wasm`, `pdf` and `webmanifest`; `MimeType()` exposes the same lookup. Extensions are matched case-insensitively (only the part after the last `.`), and anything unknown or without an extension becomes `application/octet-stream` so the browser downloads it instead of guessing.
- **A missing file stays a 404 even with the SPA fallback on.** This is the rule that is usually wrong: answering `index.html` for a missing `.js` makes the browser parse HTML as JavaScript and report a syntax error in a file that is not the one at fault. The fallback applies to extensionless paths only — which is exactly what a client-side router produces. `SpaFallback::NONE` disables it.
- **The mount point is stripped**, so `/ui` and `/ui/` both resolve to the index, `/ui/assets/app.css` resolves to `assets/app.css`, and `/uix/...` is correctly *not* matched. A request outside the mount is answered `404 Not Found`.
- **The query and fragment are removed** before the lookup, so `app.js?v=abc` finds `app.js` instead of 404-ing.
- **`Cache-Control` applies to matches only** — a 404 must not be cached, or the browser remembers the failure after you deploy the fix. `honour_head_` (default `true`) is reserved for direct callers and does not strip the body itself; `Server` removes the body for `HEAD`.
- **Folder and resource lookups are a seam**: a `std::map` by reference (it must outlive the server; the `ResourceLookup` overload copies the callable), or your own `ResourceLookup` over a memory-mapped archive. Nothing is read from disk. Empty resource bytes are treated as missing, so a missing entry and an empty one both produce 404 (or the SPA fallback).
- **`HEAD` on a static file** is answered like `GET`: the handler still builds the full response with its `Content-Length` and the bytes in `body_`; `Server` removes the body from the serialized response, and a direct caller can inspect the request method or `honour_head_`. Extensionless paths missing from the bundle return `index.html` with status `200` and the index's MIME type, not the original extensionless name.

The bodies are copied into the response, because `HttpResponse` owns its bytes once compression may rewrite them. For a bundle of a few hundred kilobytes that is one copy per request; `ETag`/`Last-Modified` is not generated, which is the next step if it ever shows in a profile. The returned handler is `std::function<HttpResponse(HttpRequest const&)>`, which converts directly to `Server::OnRequest(RequestHandler)`.

## HTTP/2

`JSPRONET_HTTP2=ON` adds HTTP/2 in two forms, both served by the same listener and the same `OnRequest` handler as HTTP/1.1:

```powershell
cmake -S . -B build -DJSPRONET_HTTP2=ON
```

- **HTTP/2 over TLS through ALPN.** Install a server TLS engine whose `alpn_protocols_` advertises `"h2"` in preference order, for example `{"h2", "http/1.1"}` on `OpenSslServerConfig` or `SchannelServerConfig`. After the handshake, `Server` reads the negotiated protocol from the transport: `h2` routes the connection to the HTTP/2 driver, `http/1.1` or no ALPN result keeps it on HTTP/1.1. This is independent of `ServerConfig::http2_`, and a TLS connection that did not select `h2` is never sniffed for the cleartext preface (RFC 9113 3.2 requires ALPN for HTTP/2 over TLS). The default `alpn_protocols_` is `{"http/1.1"}`, so HTTP/2 over TLS is opt-in per engine; the engines reject `"h2"` at construction when the build has `JSPRONET_HTTP2=OFF`, and reject `"h2c"` always because that token is cleartext-only.
- **Cleartext `h2c` with prior knowledge.** On connections without TLS, `ServerConfig::http2_` (default `true`) serves a client that opens with the HTTP/2 preface as `h2c`; every other connection stays HTTP/1.1. Direct-facing deployments want this: with no TLS there is no ALPN, so prior knowledge is the only negotiation available, and browsers do not use `h2c` on plain `http://` URLs anyway. `Secure()` sets `http2_` to `false` for every exposure profile, so hardened listeners speak HTTP/2 only over TLS through ALPN; a plain listener behind a TLS-terminating proxy can set `http2_` back to `true` if it wants prior-knowledge `h2c`.
- **nghttp2 owns the protocol.** HPACK, stream state, flow control, `CONTINUATION` and the settings handshake are its code; this library owns the socket, the handler seam and the access log. A hand-written state machine is how a server acquires a request-smuggling bug, which is why this is a dependency rather than code.
- **One decision chooses the protocol.** Over TLS it is the ALPN result; without TLS the HTTP/2 preface is not a valid HTTP/1.1 request line, so `Server` reads once before parsing: a buffer starting with `PRI * HTTP/2.0` goes to `ServeHttp2`, and anything else is handed to the HTTP/1.1 parser unchanged.
- **The same handler answers both.** `OnRequest` is called for a multiplexed stream exactly as for a request on its own connection, and `Head`/`Date`/compression are applied on both paths from the same objects - a client should not be able to tell which protocol it got.
- **Limits apply per stream.** The `SETTINGS` frame advertises two values: `MAX_CONCURRENT_STREAMS` = 128 and `MAX_FRAME_SIZE` = 16384 (16 KiB). `Limits::header_bytes_` (8 KiB default) and `Limits::body_bytes_` (1 MiB default) are local limits, not `SETTINGS` values: they are enforced per stream in nghttp2 callbacks as headers and DATA arrive, not after the handler returns. An oversized header block or body rejects that stream outright with `431` or `413` rather than buffering it. `ServerConfig::limits_` is shared by all connections; it is not per-stream tuning.
- **Flow control is released as it is consumed.** Credits are returned for DATA as it arrives (`nghttp2_session_consume`), so one request's upload does not stall the connection behind it.
- **Streams run in parallel.** Each completed request is dispatched to the handler pool as its own task, so multiplexed streams of one connection execute concurrently and a slow handler does not delay the others; responses are submitted as they complete. The same `ServerConfig::max_in_flight_requests_` budget applies to each stream. HTTP/2 uses the buffered `RequestHandler`/`Request` path: `StreamingRequestHandler` (and `RequestStream`) is HTTP/1.1-only, and an `OnUpgrade` WebSocket handler is HTTP/1.1-only too. Responses use the same `response_filter_`, `HttpDate()` and compression policy as HTTP/1.1; `Date` is added unless supplied, `HEAD` gets headers with `Content-Length` and no DATA, and `Content-Length` describes the encoded body. HTTP/2 responses are built as nghttp2 header blocks rather than through `HttpResponse::Serialize()`.
- **Framing checks stay ahead of nghttp2 where it is permissive.** The library scans frame headers before nghttp2 sees bytes and rejects a `HEADERS` stream identifier that goes backwards with `GOAWAY(PROTOCOL_ERROR)`, even though nghttp2 would ignore it. Out-of-order/closed-stream frames are handled by nghttp2; nghttp2's defaults govern the rest of the settings handshake.

What it does not do: no `Upgrade: h2c` from an HTTP/1.1 request, no server push, no request trailers surfaced on the handler request (a trailing `HEADERS` frame is not treated as a new request, and request trailers are ignored), no priority scheduling of its own, no `SETTINGS` tuning beyond the stream and frame-size settings above, no HTTP/2 over TLS without ALPN selecting `h2`, no WebSocket over HTTP/2, and no HTTP/3.

`Http2Test` drives a real nghttp2 **client** session against a loopback server - HPACK-encoded headers in, response frames out - and asserts on what a client observes: status, body, `Date`, `content-length`, gzip when asked for it, a HEAD response with no `DATA` frame, three streams multiplexed over one connection, parallel execution on workers, per-stream header/body limits and an HTTP/1.1 request still being answered on the same server.

## Performance

JSProNet is designed so the hot paths do the minimum: a request is validated in one pass, a response is written with one allocation, writes are gathered (`SendVectored` for the 16-part gathered-send path), readiness waits are batched through each `SocketReadiness` poller (one poll cycle completes every ready waiter, dispatched as one task per cycle), and promise operations allocate only what they need. The benchmark rows below measure the reactor path; on Linux the default backend is `epoll`, while `transport_benchmark` can be built and run as described below.

### Benchmark automation

The numbers in this section are **not hand-maintained**. On every push to `master` the [Benchmark workflow](.github/workflows/benchmark.yml) builds `transport_benchmark` and `transport_peer_benchmark` in Release on `ubuntu-24.04` with GCC 14, runs five independent passes of each, takes the median of every metric and (when a significant change is detected) rewrites the block between the markers below via [`scripts/update_benchmark_readme.py`](scripts/update_benchmark_readme.py). Because `master` is protected against direct pushes and requires verified signatures, the result is committed through GitHub's `createCommitOnBranch` GraphQL mutation (which signs it server-side) onto the `automation/benchmark-refresh` branch (reset to the current `master` head on each run) and proposed as a pull request by `github-actions[bot]`; the commit carries `[skip ci]` so merging it does not retrigger the workflow.

The comparison is **relative to the hardware and to widely used peer libraries**, not to a stored absolute baseline and not to a previous commit of this repository. GitHub-hosted runners vary too much between instances (CPU model, memory bandwidth, scheduler noise) for timings from two runs to be compared directly, and the harness's calibrated `cycles` column only removes the clock-frequency part of the difference. `transport_peer_benchmark` therefore compiles JSProNet and the peers into one executable and measures them back-to-back on the same inputs, in the same process, on the same pinned core:

- **HTTP parsing**: a 2 KiB WebSocket upgrade request as a whole and trickled in 64 B chunks - JSProNet (llhttp) against Boost.Beast `request_parser`, Drogon `HttpRequestParser`, uWebSockets `HttpParser` and picohttpparser.
- **HTTP response serialization**: a 4 KiB JSON body - JSProNet `HttpResponse::Serialize` against Boost.Beast `http::write`, Drogon `HttpResponseImpl::renderToBuffer` and the cpp-httplib response writer.
- **WebSocket handshake**: the `Sec-WebSocket-Accept` SHA-1 + Base64 token - JSProNet against Boost.Beast, Drogon's trantor SHA-1 + Base64 path and uWebSockets `WebSocketHandshake::generate`.
- **WebSocket framing**: receiving one 1 KiB masked client text frame (JSProNet against Boost.Beast, Drogon and uWebSockets server parsers) and producing one 1 KiB unmasked server text frame (JSProNet, Boost.Beast, Drogon and uWebSockets).
- **Compression**: the same 100 KiB HTML body with gzip level 6 (JSProNet, zlib, Drogon, libdeflate) and Brotli quality 5 (JSProNet, Drogon, Brotli).

Every row is validated inside the executable before timing (parsed method/path/host, response size, accept token, decoded payload bytes, gzip header, non-empty Brotli output), so a mis-wired peer fails the run instead of publishing a bogus comparison. cpp-httplib is only compared on response serialization: its request parser and `write_response_core` are private, and calling through `process_request` would mix routing and response writing into the parse timing. Peer rows use the same payload and the same server role for every library; JSProNet's own `transport_benchmark` keeps its separate socket, readiness and promise rows.

For each metric the script computes the **same-process ratio** `JSProNet wall / peer wall` per pass (`peer-comparison.md` in the `jspronet-benchmark-report` artifact lists every metric and library) and publishes the median of those ratios in the generated block: below 1.00x means JSProNet is faster than that peer on the runner instance that produced the table. Because numerator and denominator are measured in the same process, runner CPU model, memory bandwidth and load affect both alike. Inside one pass every row is measured over five rounds of 80 ms of process CPU time, with the row order rotated each round so no library is systematically first (warm cache) or last; each round reports the fastest batch of that row (a minimum is immune to transient deschedules on the shared runner) and a row's pass value is the median of its round values. A round cut short by the wall-time cap (the process was descheduled on the shared runner) is dropped, and a pass with fewer than four usable rounds reports `PASS|unstable` and is excluded by `scripts/update_benchmark_readme.py` rather than tugging the median.

**Build time: the comparison executable is reused, not rebuilt.** The peers are fetched at pinned commits recorded in [`cmake/PeerBenchmarkDependencies.cmake`](cmake/PeerBenchmarkDependencies.cmake), linked statically (Drogon, trantor, jsoncpp, libdeflate, picohttpparser, Brotli, zlib, OpenSSL, uuid; Boost.Beast is header-only), and compiled into a single `transport_peer_benchmark` executable. [`scripts/benchmark_peer_cache_key.py`](scripts/benchmark_peer_cache_key.py) hashes every effective input - `tests/PeerBenchmark.cpp`, `CMakeLists.txt`, the peer pin manifest, JSProNet's `include/` and `src/`, the pinned JSProCpp revision, the compiler version, the configure flags and the `ubuntu-24.04` x86_64 platform - and the workflow restores a prebuilt executable from the GitHub Actions cache under that key. On an exact cache hit no peer package is installed, no peer source is fetched and nothing is compiled for the comparison: the executable already built on GitHub by an earlier run is executed as is (it depends only on the C/C++ runtime of the base image, which the job verifies with `ldd`). The cache misses and rebuilds only when the key changes, i.e. when code or pins compiled into the executable change; documentation, workflow or README edits do not. If GitHub evicts the cache entry the next run rebuilds once and saves it again.

The README block is only refreshed when the measurement shows a **significant change** since the ratios currently published in it (kept as machine-readable comments in the generated block): a metric's ratio against the fastest peer (the **JSProNet / best peer** column) moving beyond 20 % and at least 0.05x in either direction (the absolute floor keeps a far-ahead ratio such as 0.09x -> 0.13x from churning the table), or a change in a promise operation's allocation count or bytes. Gating on the fastest peer per metric rather than on every peer keeps microarchitectural noise on rows where JSProNet is many times faster than one particular library (for example Boost.Beast response serialization, where the published ratio is already ~0.1x) from churning the table; every peer ratio is still recorded in the block and reported in `peer-comparison.md`. In that case the block between the markers below is rewritten from this run (stamped with this commit and run link) and proposed through the `automation/benchmark-refresh` pull request; JSProNet losing ground against a peer beyond tolerance also opens or updates the `performance-regression` issue. When the ratios are within tolerance, README.md is left byte-for-byte unchanged and no pull request is opened, so host-to-host noise never churns the published table. There is no stored baseline to refresh and no base commit is checked out or built.

<!-- benchmark:start -->
<!-- Generated by scripts/update_benchmark_readme.py; refreshed by the Benchmark workflow. -->
_Measured on GitHub Actions ubuntu-24.04 (GCC 14, Release) at commit `04cf06e` (2026-12-28 19:00 UTC). Values are medians across the workflow's passes; peer ratios are JSProNet wall time divided by the peer's wall time measured in the same process on the same runner (below 1.00x means JSProNet is faster)._

Run log: https://github.com/alx-home/JSProNet/actions/runs/52363153401

| Benchmark | Wall | CPU | Cycles | Ops/core-s |
| --- | ---: | ---: | ---: | ---: |
| `HttpRequestParser::Feed, 2 KiB request` | 1.98 us | 1.98 us | 8,387 | 504,155 |
| `HttpRequestParser::Feed, 64 B chunks` | 3.92 us | 3.92 us | 16,613 | 254,901 |
| `WebSocketHandshake::Accept` | 878.3 ns | 878.2 ns | 3,674 | 1,138,672 |
| `WebSocketProtocol::Feed, 1 KiB frame` | 2.41 us | 2.41 us | 10,274 | 415,264 |
| `WebSocketProtocol::QueueText, 1 KiB` | 449.2 ns | 448.5 ns | 1,880 | 2,229,615 |
| `HttpResponse::Serialize, 4 KiB body` | 369.7 ns | 369.7 ns | 1,554 | 2,705,211 |
| `memcpy, 4 KiB (bandwidth reference)` | 54.10 ns | 54.10 ns | 232 | 18,481,342 |
| `Compress 100 KiB HTML, gzip` | 175.75 us | 175.75 us | 748,091 | 5,690 |
| `Compress 100 KiB HTML, br` | 28.90 us | 28.90 us | 123,541 | 34,605 |
| `AsyncSocket round trip, 64 B echo` | 20.03 us | 20.03 us | 85,873 | 49,918 |
| `AsyncSocket round trip, 16 KiB echo` | 23.55 us | 23.46 us | 99,920 | 42,622 |
| `Send, 16 parts one call each` | 26.69 us | 26.68 us | 113,169 | 37,477 |
| `SendVectored, 16 parts one call` | 8.94 us | 8.94 us | 37,806 | 111,831 |
| `AsyncSocket read, data already buffered` | 11.21 us | 11.21 us | 47,597 | 89,224 |
| `AsyncSocket read, poller wake` | 37.97 us | 37.89 us | 160,490 | 26,391 |
| `SocketReadiness batch, 64 sockets` | 20.76 us | 20.75 us | 88,094 | 48,184 |

| Promise operation | Wall | CPU | Cycles | Allocs | Bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `Create + resolve, no waiter` | 481.9 ns | 481.9 ns | 2,032 | 2 | 416 |
| `Promise<int>::Resolve(RESOLVED_VALUE)` | 556.2 ns | 556.2 ns | 2,357 | 2 | 416 |
| `Create + co_await + resolve (one wait)` | 1.51 us | 1.51 us | 6,373 | 8 | 1,096 |
| `co_await a pre-resolved promise` | 1.03 us | 1.03 us | 4,336 | 7 | 1,048 |
| `Then hop on a pre-resolved promise` | 714.3 ns | 714.3 ns | 3,028 | 2 | 416 |
| `Promise copy of a pre-resolved promise` | 118.1 ns | 117.7 ns | 499 | 0 | 0 |

`Serialize` is 6.83x a plain `memcpy` of the same 4 KiB in this run. CPU time is process-wide; `cpu/wall` is close to 1.0 for CPU-bound rows and above 1.0 when a completion wakes another thread.

### Compared with widely used libraries

Each peer is compiled into the same benchmark executable and measured on the same inputs, in the same process, on the same core. Values are nanoseconds per operation (median across passes); **JSProNet / best peer** is the same-run wall-time ratio, so below 1.00x means JSProNet is faster on that row. Rows the peer does not implement are marked with a dash.

| Benchmark | JSProNet | Boost.Beast | Brotli | Drogon | cpp-httplib | libdeflate | picohttpparser | uWebSockets | zlib | JSProNet / best peer |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `HTTP request parse, 2 KiB` | 1.36 us | 1.77 us | - | 1.69 us | - | - | 440.4 ns | 404.5 ns | - | 0.77x |
| `HTTP request parse, 64 B chunks` | 2.35 us | 4.97 us | - | 5.78 us | - | - | 1.12 us | 6.97 us | - | 0.34x |
| `HTTP response serialize, 4 KiB body` | 143.4 ns | 1.53 us | - | 283.9 ns | 334.1 ns | - | - | - | - | 0.09x |
| `WebSocket accept key, SHA-1 + Base64` | 334.2 ns | 793.4 ns | - | 299.4 ns | - | - | - | 202.4 ns | - | 0.42x |
| `WebSocket receive, 1 KiB text frame` | 2.43 us | 256.8 ns | - | 457.4 ns | - | - | - | 61.35 ns | - | 5.29x |
| `WebSocket send, 1 KiB text payload` | 112.9 ns | 198.6 ns | - | 74.05 ns | - | - | - | 39.75 ns | - | 0.56x |
| `Compress 100 KiB HTML, gzip` | 175.41 us | - | - | 175.97 us | - | 119.29 us | - | - | 175.58 us | 1.00x |
| `Compress 100 KiB HTML, brotli` | 30.95 us | - | 30.18 us | 30.89 us | - | - | - | - | - | 1.00x |

Peer versions: Boost.Beast 1.83, Drogon 1.9.14, uWebSockets 20.81.0, picohttpparser 1.5, cpp-httplib 0.20.0 (response writer only: its request parser is private), libdeflate 1.27, Brotli 1.1.0, zlib 1.3. Every peer row runs the same payload as the JSProNet row in a single server role: the WebSocket receive rows decode a masked 1 KiB client text frame, and the send rows produce an unmasked 1 KiB server text frame.

<!-- peer-ratios:start -->
<!-- peer-ratio|Compress 100 KiB HTML, brotli|Brotli|1.025613 -->
<!-- peer-ratio|Compress 100 KiB HTML, brotli|Drogon|0.999955 -->
<!-- peer-ratio|Compress 100 KiB HTML, gzip|Drogon|0.996720 -->
<!-- peer-ratio|Compress 100 KiB HTML, gzip|libdeflate|1.466138 -->
<!-- peer-ratio|Compress 100 KiB HTML, gzip|zlib|0.998879 -->
<!-- peer-ratio|HTTP request parse, 2 KiB|Boost.Beast|0.768503 -->
<!-- peer-ratio|HTTP request parse, 2 KiB|Drogon|0.807784 -->
<!-- peer-ratio|HTTP request parse, 2 KiB|picohttpparser|3.116568 -->
<!-- peer-ratio|HTTP request parse, 2 KiB|uWebSockets|3.349059 -->
<!-- peer-ratio|HTTP request parse, 64 B chunks|Boost.Beast|0.472705 -->
<!-- peer-ratio|HTTP request parse, 64 B chunks|Drogon|0.403961 -->
<!-- peer-ratio|HTTP request parse, 64 B chunks|picohttpparser|2.092578 -->
<!-- peer-ratio|HTTP request parse, 64 B chunks|uWebSockets|0.338699 -->
<!-- peer-ratio|HTTP response serialize, 4 KiB body|Boost.Beast|0.093253 -->
<!-- peer-ratio|HTTP response serialize, 4 KiB body|Drogon|0.511630 -->
<!-- peer-ratio|HTTP response serialize, 4 KiB body|cpp-httplib|0.429258 -->
<!-- peer-ratio|WebSocket accept key, SHA-1 + Base64|Boost.Beast|0.421903 -->
<!-- peer-ratio|WebSocket accept key, SHA-1 + Base64|Drogon|1.110192 -->
<!-- peer-ratio|WebSocket accept key, SHA-1 + Base64|uWebSockets|1.650551 -->
<!-- peer-ratio|WebSocket receive, 1 KiB text frame|Boost.Beast|9.474039 -->
<!-- peer-ratio|WebSocket receive, 1 KiB text frame|Drogon|5.290845 -->
<!-- peer-ratio|WebSocket receive, 1 KiB text frame|uWebSockets|39.643880 -->
<!-- peer-ratio|WebSocket send, 1 KiB text payload|Boost.Beast|0.558949 -->
<!-- peer-ratio|WebSocket send, 1 KiB text payload|Drogon|1.494362 -->
<!-- peer-ratio|WebSocket send, 1 KiB text payload|uWebSockets|2.823499 -->
<!-- peer-ratios:end -->
<!-- benchmark:end -->

The harness measures both wall time and the CPU time the operating system charges the process, and calibrates the effective core frequency in-process with a dependent multiply-add chain. `cycles` is `wall ns x measured GHz`, which makes CPU-bound rows comparable across turbo states and runner types. The `[cpu]` tables use pinned measurement threads (a performance core on Windows, the highest-`cpu_capacity` CPU on Linux); the promise table records heap allocations and bytes per operation through replaced global allocation operators and validates the counter before reporting. Socket rows include loopback, poller wake-up and cross-thread completion costs, so they are noisier than the in-memory rows - the regression tolerance is wider for them for that reason.

How to reproduce locally (the benchmark target is built with the tests but deliberately not registered with CTest, so it never lengthens a normal run):

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DJSPRONET_BUILD_TESTS=ON -DJSPRONET_COMPRESSION=zlib
cmake --build build --target transport_benchmark
./build/transport_benchmark --benchmark-samples 10 --benchmark-resamples 100   # all tables
./build/transport_benchmark "[cpu]"                                            # CPU time, cycles, memcpy reference
./build/transport_benchmark "[promise]"                                        # promise layer and allocations
```

The peer comparison executable is built separately (Linux/GCC, needs `libboost-dev libbrotli-dev uuid-dev zlib1g-dev libssl-dev` and fetches the peers at their pinned commits on first configure):

```bash
cmake -S . -B build-peers -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DJSPRONET_BUILD_TESTS=OFF -DJSPRONET_COMPRESSION=zlib -DJSPRONET_BROTLI=ON \
  -DJSPRONET_BUILD_PEER_BENCHMARK=ON
cmake --build build-peers --target transport_peer_benchmark
./build-peers/transport_peer_benchmark    # readable table plus PEER|... lines parsed by the workflow
python3 scripts/benchmark_peer_cache_key.py --root .   # cache key used by the Benchmark workflow
```

### Promise layer allocations

JSProNet pins a JSProCpp revision with a reduced-allocation promise core, so the `Allocs` and `Bytes` columns above reflect only what each operation actually needs:

- **Shared resolver control block.** `Resolver<T>::Create()` builds a single `details::ResolverBlock<T>` holding the resolver and its `Resolve<T>` / `Reject` handles; the returned `shared_ptr`s alias that block, and the handles keep a non-owning back-reference instead of a second owning pointer.
- **Inline value storage.** Resolved values live in a `std::optional<T>` inside the resolver, and a coroutine's pending return value is stored inline in its promise type instead of a separate heap allocation.
- **Allocation-free condition variable.** Promise waits use a small atomic-wait condition variable instead of `std::condition_variable_any`, shrinking each promise state.
- **Lazy wait cycles.** `CVPromise` and `StatePromise` create their promise/resolver cycles on the first waiter; `Notify()`, `Reject()`, `Ready()` and `Done()` allocate nothing when no wait cycle exists, and `Reset()` only replaces cycles that already exist.
- **Contended-only mutex waiters.** `promise::Mutex::Lock()` allocates its queued waiter only when the lock is already held; an uncontended acquisition only allocates the returned promise.

Copying a promise handle remains allocation-free (`Promise copy of a pre-resolved promise` reports 0 allocs and 0 bytes). The generated benchmark table is refreshed by the [Benchmark workflow](.github/workflows/benchmark.yml) from the pinned JSProCpp revision.

### What the numbers mean

- **In-memory rows** (`HttpRequestParser::Feed`, `WebSocketHandshake::Accept`, `WebSocketProtocol::Feed`/`QueueText`, `HttpResponse::Serialize`, `memcpy`) are pure CPU loops; `wall` and `CPU` should be nearly equal. HTTP parsing and response serialization are essentially memory-bound: the parser never copies the request, and `Serialize()` performs a single exactly-sized allocation. The `Serialize` line compares it with a plain `memcpy` of the same 4 KiB in the same process, which is the roofline reference that generalises across machines.
- **WebSocket rows** are bounded on the receive path by `wslay` unmasking frames byte by byte; `QueueText` is a single masked copy and is the number that matters for fan-out.
- **Socket rows** (`AsyncSocket round trip`, `AsyncSocket read`, `SocketReadiness batch`, `Send`/`SendVectored`) include kernel and scheduler costs. A read of already-buffered data resolves inline (one syscall and one coroutine resume); a read that has to wait includes the poller wake and the completion hand-off to a worker thread, which is why the polling-wake row is several times slower and shows `cpu/wall` above 1 when a second thread runs. The 64-socket batch row is divided per socket: one poll cycle serves all 64.
- **Gathered sends** (`SendVectored`) send 16 small parts in one syscall instead of 16; the same 1 KiB on the wire shows the cost of syscall batching rather than of copying.
- **The promise layer** reports per-operation wall/CPU time, cycles, allocation count and bytes. Creating and resolving a resolver-backed promise costs two allocations (the promise state and the shared resolver/handle block); copying a handle costs none, and a full `co_await` adds one coroutine frame. At socket latencies the promise layer is a small fraction of a round trip.
- **Tolerance and notifications.** The workflow measures JSProNet and the peer libraries in the same process on the same runner (five passes; each pass measures both sides over five rotated rounds and reports the median of the per-round wall-time ratios `JSProNet / peer`; unstable passes report `PASS|unstable` and are excluded). A metric's ratio against the fastest peer moving beyond 20 % in either direction since the ratios published in the table above, or a change in a promise operation's allocation count/bytes, refreshes the README block; a move in the unfavourable direction beyond tolerance also opens or updates the `performance-regression` issue. A run where nothing significant changed leaves README.md byte-for-byte untouched. Absolute numbers in the table still depend on the runner instance of the run that last refreshed it, which is why they are never compared across runs; the peer ratios are the hardware-normalised figure. The `performance-regression` issue and `peer-comparison.md` in the report artifact contain the full metric-by-library table and ratios.

## Testing and coverage

The tests use Catch2 v3 through CTest. The core transport suites are `socket_readiness_test`, `http_request_parser_test`, `http_request_reader_test`, `http_response_test`, `types_test`, `robustness_test`, `websocket_protocol_test`, `transport_integration_test`, `compression_test`, `static_files_test`, `features_test`, `client_unit_test`, `transport_behavior_test` (including retained-readiness lifetime behavior), `http_client_test` and `websocket_client_test`. `http2_test` and `http2_client_test` exist only when `JSPRONET_HTTP2=ON`, and `iocp_transport_test` only on Windows. There is no `http_response_parser_test` target; response parsing is covered by the client and integration suites. Security-specific coverage lives in `security_test` (profiles, sessions, rotations, bans, header/request-ID hardening, proxy headers, PROXY protocol, in-flight budget and browser bootstrap), `security_coverage_test` (helper edge cases, option validation, rotating logs, session-store failure containment, rate-limit eviction) and `tls_security_test` (OpenSSL/Schannel HTTPS, TLS version policy, certificate hot reload, mTLS, ALPN HTTP/2 and the custom socket BIO), plus `features_test` and `deep_coverage_test` for WebSocket compression/extension behavior. On Linux, `socket_fault_test` and `coverage_fault_test` exercise error paths with linker-wrapped socket, WebSocket and OpenSSL calls; `coverage_fault_test` also covers zlib/brotli failures. `deep_coverage_test` and `gap_test` cover the remaining client, streaming, WebSocket and parser branches. The socket tests use real loopback TCP connections. Run them as shown in [Quick start](#quick-start). Benchmarks live in `transport_benchmark` and are described in [Performance](#performance).

Three further harnesses exist because their failures only appear over time, at scale or against hostile input, and none is registered with CTest:

### Fuzzing

```powershell
cmake -S . -B build-fuzz -DJSPRONET_BUILD_FUZZERS=ON -DCMAKE_CXX_COMPILER=clang++
cmake --build build-fuzz --target FuzzHttpRequestParser FuzzWebSocketHandshake FuzzWebSocketProtocol FuzzSecurityParsers
.\build-fuzz\FuzzHttpRequestParser -max_total_time=120 fuzz\corpus
```

`JSPRONET_BUILD_FUZZERS` is only honoured if `-fsanitize=fuzzer` actually links. On Windows with an MSVC target the runtime resolves against the Visual Studio sanitizer libraries and fails to link, so configure prints a status line and skips the targets rather than emitting binaries that cannot run - use Clang on Linux or macOS. Each target is built with `-fsanitize=fuzzer,address,undefined`.

- **`FuzzHttpRequestParser`** covers this library's glue rather than llhttp, which is fuzzed upstream: limit accounting, the `Expect: 100-continue` window, the retained body, and the header getters. The first input byte selects whether the payload arrives in one read, in fixed chunks, or a byte at a time.
- **`FuzzWebSocketHandshake`** asserts protocol invariants, not just absence of faults: an accepted handshake always carries exactly one `Sec-WebSocket-Accept`, that value is always 28 Base64 characters (a 20-byte SHA-1 digest), and hashing the same request twice gives the same answer.
- **`FuzzWebSocketProtocol`** checks both directions: the decoder never produces more message bytes than it was fed, and queueing a text message always yields at least a two-byte header plus the payload.
- **`FuzzSecurityParsers`** exercises the parsers introduced for internet-facing hardening: percent-decoding/query/cookie extraction, `Host`/`Origin` validation, PROXY protocol v1 headers, client-key normalization and `SecurityPolicy` admission decisions, checking invariants rather than only crash freedom.

`fuzz/corpus` holds seed inputs - well-formed requests, handshakes and frames - so mutations start from a valid parse. The `stress.yml` workflow runs all four targets daily for five minutes each and weekly for 5 h 50 min each, in parallel, and caches the work directories between runs so inputs discovered by one run are starting mutations for the next.

### Load and soak

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DJSPRONET_BUILD_TESTS=ON -DJSPRONET_HTTP2=ON
cmake --build build --target transport_load
.\build\transport_load --connections 1000 --duration 60               # HTTP/1.1, keep-alive
.\build\transport_load --connections 500  --duration 60 --ws          # WebSocket echo
.\build\transport_load --connections 500  --duration 60 --h2          # HTTP/2 cleartext, one stream at a time
.\build\transport_load --connections 200  --duration 60 --body 65536  # HTTP/1.1, 64 KiB responses
.\build\transport_load --connections 200  --duration 60 --churn       # HTTP/1.1, Connection: close and reconnect
.\build\transport_load --connections 1000 --duration 60 --iocp        # completion ports (Windows)
```

It runs a real server and a non-blocking client fleet against loopback, then asserts on numbers rather than return values:

- every connection is served, and the server's own metric agrees with what the client observed,
- resident memory stabilises once the fleet is established: growth after warm-up fails the run once it exceeds 4 MiB plus 24 KiB for every second measured, so the budget scales with the duration and a slow leak cannot hide in a long run,
- descriptors return to their baseline once the fleet is closed,
- `Drain()` reports nothing left and the run loop returns.

Exit code is 0 on success, 1 on an assertion failure, 2 on a usage error. `--body` and `--churn` apply to HTTP/1.1; `--h2` needs a build with `JSPRONET_HTTP2=ON`. `stress.yml` runs every profile as its own parallel job - HTTP/1.1 keep-alive, WebSocket echo, HTTP/2, 64 KiB responses and connection churn - in two cadences: a daily quick pass of five minutes per profile, and a weekly long run of 5 h 45 min (Linux) or 5 h 40 min (Windows IOCP and ASan) so it finishes under GitHub's six-hour job ceiling, build time included. Both cadences also run a Windows IOCP soak (HTTP and WebSocket) and an AddressSanitizer + UBSan soak at reduced fleet sizes, where resident growth is not asserted because the sanitizer quarantine inflates it - LeakSanitizer at exit and the descriptor and drain checks still apply. A manual dispatch picks a `profile`: `quick` (the daily five-minute pass), `long` (the weekly run) or `custom`, which uses the `fuzz_seconds` / `soak_seconds` fields for a duration in between.

### External security stress

The unit tests check this library against itself. `scripts/security-stress.sh` checks it against other people's implementations of the protocols: it starts `security_server` - a target built from `tests/SecurityServer.cpp` with the hardened configuration (strict `Host` allow-list, same-origin WebSocket upgrades, 2 s header, 3 s body, 5 s idle deadlines, 64 KiB body and WebSocket message limits, 8 KiB headers, 200 connections / 100 per peer, HTTP/2 and compression when built in) - and points third-party tools at it:

| Tool | What it exercises |
| --- | --- |
| `h2spec` | HTTP/2 conformance (RFC 9113): framing, stream states, HPACK, compression, flow control |
| `h2load` | HTTP/2 stress: 5 000 requests over 25 connections with 20 concurrent streams each |
| `slowhttptest` | Slow headers (Slowloris), slow body (R-U-Dead-Yet), Range header and slow-read attacks |
| `websocat` | WebSocket client: same-origin echo accepted, foreign or missing `Origin` refused with 403 |
| `nikto` | Generic web server scanner: banner, headers, known-file probes |
| `nmap` | Service fingerprint and the `http-*` NSE scripts |
| `curl` | Baseline responses, the JavaScript MIME type and the `Host` check |
| `python3` (`scripts/security_probes.py`) | Raw sockets: request smuggling (`Transfer-Encoding` + `Content-Length`, duplicate lengths), path traversal, oversized headers and bodies, origin checks, WebSocket handshake digest, oversized messages, and deterministic trickle/idle deadline probes |

```bash
# Ubuntu / WSL: the apt packages plus two release binaries
sudo apt-get install -y cmake ninja-build g++ zlib1g-dev nghttp2-client slowhttptest nikto nmap python3 curl
mkdir -p ~/.local/bin && cd ~/.local/bin
curl -sSL https://github.com/summerwind/h2spec/releases/download/v2.6.0/h2spec_linux_amd64.tar.gz | tar xz h2spec
curl -sSL -o websocat https://github.com/vi/websocat/releases/download/v1.13.0/websocat.x86_64-unknown-linux-musl && chmod +x websocat

cmake -S . -B build-security -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DJSPRONET_BUILD_TESTS=ON -DJSPRONET_HTTP2=ON -DJSPRONET_COMPRESSION=zlib
cmake --build build-security --target security_server
scripts/security-stress.sh --server build-security/security_server
```

The script writes `report.md`, the raw output of every tool and the server log to `security-stress-report/<stamp>/`, and exits non-zero if any check fails. `security.yml` runs it on pull requests, pushes and on demand. It is a real security tool rather than a smoke test: the first run against this code found that

- a peer trickling one header byte per interval held a connection indefinitely, because the header deadline was applied per stall instead of per request (`SetReadDeadline` and the `HttpRequestReader` phase accounting above are the fix),
- `body_`, `idle_` and `request_` were declared and documented but never enforced on the HTTP/1.1 server path,
- `Server` parsed HTTP/1.1 requests with `Limits::Default()` rather than `config.limits_`, so a server configured with a smaller body limit accepted bodies up to 1 MiB,
- an announced `Content-Length` beyond the limit was only refused after the body started arriving,
- an HTTP/2 `HEADERS` frame with a stream identifier smaller than a previous stream's was ignored instead of failing the connection with `GOAWAY(PROTOCOL_ERROR)` (h2spec 5.1.1 #2).

`h2spec` passes 145 of 146 cases. The exception is deliberate: it sends the bytes `INVALID CONNECTION PREFACE` and expects `GOAWAY` or a bare close, but the server serves HTTP/1.1 and h2c on the same port and cannot know which protocol a malformed byte string was meant to be, so it answers the malformed HTTP/1.1 request with `400 Bad Request` and closes - conformant HTTP/1.1, and not a protocol error. The harness allow-lists exactly that case and fails on any other. `nikto` completes with no error findings; its informational header notes (for example a missing `X-Frame-Options`, which a transport library deliberately leaves to the application) are copied into the report for triage rather than gating the build.

The hardened policy target `tests/SecurityServerSecure.cpp` (`security_server_secure`) is built on `transport::Secure` and exposes the `REVERSE_PROXY` profile, the TLS `DIRECT` profile (OpenSSL or Schannel) and the TLS/PFX/secret/rate options used by the probes. `scripts/security_probes_secure.py` sends raw HTTP/WebSocket/TLS probes (authentication, headers, CSP/HSTS, origin checks, rate limiting, ban behaviour, TLS version/cipher policy, oversized inputs and liveness), with `--tls` and `--tls-ca` for the TLS edition. `scripts/security-scan.sh` runs the external scanner pass (TLS configuration, `nmap` NSE scripts, `nuclei`, `httpx`, and optional `sslscan`/`testssl.sh`/`nikto`) against the hardened target. The [Security workflow](.github/workflows/security.yml) runs the external stress suite (h2spec/h2load/slowhttptest/websocat/nikto/nmap plus the hardened probes) on every pull request, push and schedule, and a weekly `external-scanners` job on `master`; any failure opens or updates a `security-regression` issue. Dependabot keeps the pinned Actions and dependencies current. The full deployment and verification runbook, including free-tool and independent penetration-test checklists, is [`docs/SECURITY_DEPLOYMENT.md`](docs/SECURITY_DEPLOYMENT.md).

The benchmark tables in [Performance](#performance) are themselves automated: the [Benchmark workflow](.github/workflows/benchmark.yml) runs `transport_benchmark` and `transport_peer_benchmark` in Release on every push to `master`, compares JSProNet with widely used peer libraries measured in the same process on the same runner, proposes an updated README block in a pull request from `automation/benchmark-refresh` only when the peer ratios or promise allocations change significantly, and files a `performance-regression` issue when JSProNet loses ground against a peer beyond tolerance. The peer comparison executable is cached on GitHub and only rebuilt when code or pins compiled into it change (see [Benchmark automation](#benchmark-automation)).

Coverage runs in GitHub Actions on Ubuntu, with GCC 14, `--coverage` and gcovr:

- `build.yml` runs on pushes to `master`, on tags and on demand. It builds and tests with coverage, uploads the report to [Codecov](https://codecov.io/gh/alx-home/JSProNet) and [SonarQube](https://sonarqube.alex-home.fr/dashboard?id=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d), and builds Release libraries with GCC 14, Clang 20, clang-cl and MSVC.
- `pr-tests.yml` runs on pull requests to `master` and on demand: the same tests and Release builds, and enforces the coverage floors (95 % line and 55 % branch in the workflow's environment). For pull requests from this repository (not from forks), it also uploads to Codecov and publishes an HTML coverage report to GitHub Pages, linked in a pull request comment.
- `stress.yml` runs daily at 03:17 UTC as a quick regression pass (five minutes per fuzz target and per soak profile), and weekly on Saturday at 04:17 UTC as the long run of about six hours: the four fuzz targets (`FuzzHttpRequestParser`, `FuzzWebSocketHandshake`, `FuzzWebSocketProtocol`, `FuzzSecurityParsers`) for 5 h 50 min each under libFuzzer with ASan and UBSan (corpus cached between runs), and soaks for up to 5 h 45 min in parallel jobs - HTTP/1.1 at 1000 connections, WebSocket at 500, HTTP/2 at 500, 64 KiB responses and connection churn at 200, each as its own job so it fits under GitHub's six-hour limit. Windows IOCP (HTTP and WebSocket) and ASan + UBSan soaks run alongside at reduced fleet sizes at both cadences. A manual dispatch chooses a `profile` - `quick` (default), `long`, or `custom` with your own `fuzz_seconds` and `soak_seconds`. Fuzz reproducers are uploaded as per-target artifacts.
- `security.yml` runs the hardened unit, TLS (OpenSSL self-signed certificate integration: version policy, certificate hot reload, mTLS, ALPN HTTP/2 and the `SIGPIPE`-free socket BIO), coverage and integration suites, the external stress tools against `security_server` and `security_server_secure`, the hardened TLS probes, and the external scanners; failures open or update a `security-regression` issue.
- `benchmark.yml` runs `transport_benchmark` and `transport_peer_benchmark` in Release on every push to `master`. `transport_peer_benchmark` measures JSProNet and the pinned peer libraries (Boost.Beast, Drogon, uWebSockets, picohttpparser, cpp-httplib, libdeflate, zlib, Brotli) in the same process on the same runner; the ratio of each metric to its fastest peer is compared against the ratios published in README.md (20 % tolerance, plus promise allocation count/bytes); passes the benchmark itself marks `PASS|unstable` are excluded. The executable is restored prebuilt from the GitHub Actions cache keyed by `scripts/benchmark_peer_cache_key.py` (benchmark source, JSProNet include/src, CMake wiring, peer pins, compiler, flags, platform) and only rebuilt, with its peer sources and packages, when that key changes. Only when the comparison shows a significant change does the job refresh the generated [Performance](#performance) tables, commit them as a GitHub-signed (verified) commit on the `automation/benchmark-refresh` branch, open or update the pull request proposing them, and open or update a `performance-regression` issue on a real degradation; the refreshed commit uses `[skip ci]`.

The Linux jobs also run locally with [act](https://github.com/nektos/act) and Docker. For example, the pull request tests and the coverage check:

```powershell
act workflow_dispatch -W .github/workflows/pr-tests.yml -j enforce-coverage -P ubuntu-24.04=catthehacker/ubuntu:act-24.04 -P ubuntu-latest=catthehacker/ubuntu:act-24.04 --artifact-server-path "$env:TEMP\act-artifacts"
```

Under act, the Windows jobs are skipped and nothing is uploaded to Codecov. The SonarQube scan in `build.yml` needs the `SONAR_TOKEN` and `SONAR_HOST_URL` secrets, for example from act's `--secret-file`.

## Build

From this folder, to build only the library:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DJSPRONET_BUILD_TESTS=OFF
cmake --build build --target JSProNet
```

Client sources are always compiled into `JSProNet`; add `-DJSPRONET_HTTP2=ON` for the HTTP/2 client/server driver, `-DJSPRONET_COMPRESSION=zlib` (or `zlib-ng`) for gzip decoding/encoding, and `-DJSPRONET_BROTLI=ON` for brotli. Public headers are organised under `include/jspronet/core/`, `include/jspronet/http/`, `include/jspronet/websocket/`, `include/jspronet/client/` and `include/jspronet/server/`.

To build the runnable examples as well, add `-DJSPRONET_BUILD_EXAMPLES=ON` (and `--target jspronet_example_rest_api jspronet_example_websocket_client`); [examples/README.md](examples/README.md) shows the full five-minute walkthrough and the standalone build.

## License

`JSProNet` is released under the [MIT License](LICENSE).
