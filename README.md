<p align="center">
    <a style="text-decoration: none; display: inline-block;" href="https://github.com/alx-home/JSProNet/actions/workflows/build.yml">
        <img alt="Build" src="https://github.com/alx-home/JSProNet/actions/workflows/build.yml/badge.svg">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://github.com/alx-home/JSProNet/actions/workflows/pr-tests.yml">
        <img alt="PR Tests" src="https://github.com/alx-home/JSProNet/actions/workflows/pr-tests.yml/badge.svg">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://github.com/alx-home/JSProNet/actions/workflows/stress.yml">
        <img alt="Stress" src="https://github.com/alx-home/JSProNet/actions/workflows/stress.yml/badge.svg">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://github.com/alx-home/JSProNet/actions/workflows/security.yml">
        <img alt="Security" src="https://github.com/alx-home/JSProNet/actions/workflows/security.yml/badge.svg">
    </a>
</p>
<p align="center">
    <a style="text-decoration: none; display: inline-block;" href="https://codecov.io/gh/alx-home/JSProNet">
        <img alt="Codecov" src="https://codecov.io/gh/alx-home/JSProNet/graph/badge.svg">
    </a>
    <a style="text-decoration: none; display: inline-block;" href="https://sonarqube.alex-home.fr/dashboard?id=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d">
        <img alt="Quality Gate Status" src="https://sonarqube.alex-home.fr/api/project_badges/measure?project=alx-home_JSProNet_1c9b4e5f-bf69-4723-8fca-940794c19e7d&metric=alert_status">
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
    <strong>HTTP/1.1 &middot; HTTP/2 &middot; WebSocket &middot; TLS &mdash; a coroutine-native C++23 server &amp; client library.<br>
    Powered by JSProCpp promises. Boost-free.</strong>
</p>

<p align="center">
    <a href="https://github.com/alx-home/JSProNet/wiki"><strong>Documentation wiki</strong></a> &middot;
    <a href="https://github.com/alx-home/JSProNet/wiki/Getting-Started"><strong>Quick start</strong></a> &middot;
    <a href="docs/PERFORMANCE.md"><strong>Benchmarks</strong></a> &middot;
    <a href="examples/README.md"><strong>Examples</strong></a>
</p>

<p align="center">
    <code>C++23</code> &middot; <code>Windows</code> &middot; <code>Linux</code> &middot; <code>epoll / IOCP / poll</code> &middot; <code>MIT</code>
</p>

**One server. Every protocol. Zero Boost.** Write network services that read like JavaScript and compile to native C++: `co_await` a request, return an `HttpResponse`, upgrade the same port to a `WebSocketStream`, and let `Server` own the listener, worker pool, keep-alive, limits, deadlines, connection caps and graceful drain.

## A whole server in 25 lines

```cpp
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <memory>
#include <string>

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

That is the whole server: HTTP and WebSocket on one port, a worker pool, keep-alive, deadlines, runtime limits, connection caps and a clean `Drain()` / `Stop()` path. No executor algebra, no strand bookkeeping, no Boost.

## Why it stands out

| Spotlight | What you get |
| --- | --- |
| **One-call `Server`** | Listener, worker pool, keep-alive, per-phase deadlines, size limits, connection caps, `Expect: 100-continue`, in-flight budget and graceful `Drain()` in one object. |
| **Coroutine-native I/O** | Every accept wait, read, write, upgrade and client call is a JSProCpp `Promise` you can `co_await` or chain. On Linux the poller uses `epoll`; on Windows it uses `WSAPoll` or I/O completion ports. |
| **Security in one call** | `transport::Secure` turns a default config into a hardened `LOCAL`, `LAN`, `REVERSE_PROXY` or `DIRECT` listener: authentication, sessions, `Host`/`Origin` checks, rate limiting, CSP/HSTS headers and JSON access logs. |
| **Full protocol stack** | HTTP/1.1, HTTP/2 (`h2` over ALPN and cleartext `h2c`), WebSocket with `permessage-deflate` - plus first-class HTTP/1.1, HTTP/2 and WebSocket clients. |
| **Native TLS** | OpenSSL engines on Linux and Windows, Schannel engines on Windows; ALPN, certificate hot reload, configurable TLS versions, and mutual TLS / cipher policy on OpenSSL. |
| **Lean by design** | [llhttp](https://github.com/nodejs/llhttp), [wslay](https://github.com/tatsuhiro-t/wslay) and [JSProCpp](https://github.com/alx-home/JSProCpp) do the heavy lifting. TLS, Brotli, compression and HTTP/2 are optional pieces, linked only when enabled. |
| **Production plumbing included** | Routing (`/users/:id`, wildcards), streaming request bodies, cookies and sessions, gzip/Brotli, static files with SPA fallback, rotating access logs, PROXY protocol, metrics, `503` shedding and graceful drain. |
| **Obsessive testing** | CI enforces 95 % line / 85 % branch coverage floors, runs libFuzzer targets and multi-hour soak tests (1000 HTTP/1.1 connections, WebSockets, HTTP/2, churn), and drives external scanners - `h2spec` passes 145 of 146 cases, the last one by deliberate design. |

## Security in one call

```cpp
#include <jspronet/server/Security.h>

transport::ServerConfig    config{};
transport::SecurityOptions options{};
options.exposure_      = transport::Exposure::REVERSE_PROXY;  // or DIRECT with TLS, LAN, or LOCAL
options.port_          = 8080;
options.allowed_hosts_ = {"api.example.com"};
options.shared_secret_ = secret;                               // 16+ characters

auto policy = transport::Secure(config, options);  // guards, headers and JSON access logs installed
auto server = transport::Server::Create(config);   // keep `policy` alive to rotate secrets / revoke sessions
```

For trusted private networks, `Exposure::LAN` binds all interfaces, discovers `LocalAllowedHosts()` for the `Host` and same-origin checks, and lets same-origin browser pages open WebSockets without a shared secret. Shared-secret, bearer-token and session authentication use constant-time comparisons. Per-client token buckets rate-limit requests and upgrades, optional auto-ban is one setting, TLS certificates hot-reload, and `ISessionStore` lets sessions live in Redis, SQLite or memory. Details: [Security wiki page](https://github.com/alx-home/JSProNet/wiki/Security) and the [security deployment runbook](docs/SECURITY_DEPLOYMENT.md).

## Route like a modern web framework

```cpp
#include <jspronet/http/Router.h>

transport::Router router;
router.Get("/health", [](transport::Server::Request const&, transport::RouteParams const&) {
   return transport::HttpResponse::Json(transport::Status::OK, R"({"status":"ok"})");
});
router.Get("/users/:id", [](transport::Server::Request const&, transport::RouteParams const& params) {
   return transport::HttpResponse::Text(transport::Status::OK, "user " + std::string{*params.Get("id")});
});
server->OnRequest(router.Handler());
```

`Router` matches methods, literals, `:name` parameters and trailing `*` wildcards, answers `405` with `Allow`, falls back from `HEAD` to `GET`, and percent-decodes captures. Stream HTTP/1.1 fixed-length or chunked bodies with `RequestStream`, or serialize typed JSON bodies with [alx-home/json](https://github.com/alx-home/json).

For large uploads, don't buffer the body at all - stream it as it arrives:

```cpp
server->OnRequest([](transport::Server::Request const&, transport::RequestStream& body) -> Promise<transport::HttpResponse> {
   std::size_t total = 0;
   while (auto chunk = co_await body.Read()) {
      total += chunk->size();  // hash / write / forward each fragment; limits and deadlines stay enforced
   }
   co_return transport::HttpResponse::Text(transport::Status::OK, "received " + std::to_string(total) + " bytes\n");
});
```

## A first-class native client, too

Inside a JSProCpp coroutine:

```cpp
#include <jspronet/client/HttpClient.h>
#include <jspronet/client/Url.h>
#include <jspronet/client/WebSocketClient.h>

Pool<true, 4>              pool{"client"};
transport::SocketReadiness readiness{pool};
transport::HttpClient      http{readiness};  // configure HttpClientConfig::tls_ for https://

auto response = co_await http.Get(transport::Url::Parse("http://example.com/api"));
// response.status_, response.headers_, response.body_, response.protocol_ ("http/1.1" or "h2")

auto ws = co_await transport::WebSocketClient::Connect(
   readiness, transport::Url::Parse("ws://example.com/chat")
);
co_await ws->WriteText("hello");
auto message = co_await ws->Read();
```

HTTP/1.1 connection pooling with redirects and gzip/Brotli decoding, HTTP/2 multiplexing over `h2` ALPN or prior-knowledge `h2c`, and a WebSocket client with masking and `permessage-deflate` - all on the same promise runtime as the server. More in the [Clients wiki page](https://github.com/alx-home/JSProNet/wiki/Client).

## Performance

JSProNet sweats the hot paths: requests are validated in one pass, `HttpResponse::Serialize` writes a response in one allocation, writes are gathered (`SendVectored`), readiness waits are batched (one poll cycle serves 64 sockets), and promise handles share a single control block.

Benchmarks run in Release on GitHub Actions `ubuntu-24.04` (GCC 14) against pinned peer libraries **in the same process, on the same runner**, so hardware and load affect every candidate alike. From the [live benchmark report](docs/PERFORMANCE.md):

- **HTTP response serialization, 4 KiB**: **143 ns** - the fastest in the field: ~2.0x faster than Drogon, ~2.3x faster than cpp-httplib and ~10.7x faster than Boost.Beast (the standalone `transport_benchmark` row reports **370 ns** and **2.7 M ops/core-s** for `HttpResponse::Serialize`).
- **HTTP request parsing**: **1.36 us** for a 2 KiB request and **2.35 us** for the same request trickled in 64 B chunks - faster than both Boost.Beast (1.77 us / 4.97 us) and Drogon (1.69 us / 5.78 us).
- **Compression, 100 KiB HTML**: gzip **175 us**, on par with zlib and Drogon; Brotli **31.0 us**, within 3 % of the Brotli reference encoder. (Dedicated compressors still win some rows - libdeflate compresses gzip in 119 us.)
- **Promise layer**: copying a resolved promise is **0 allocations / 0 bytes**; create + resolve is 2 allocations / 416 bytes.

The full table - including the rows where peers lead (uWebSockets, picohttpparser, libdeflate) - lives in [docs/PERFORMANCE.md](docs/PERFORMANCE.md). It is refreshed automatically by the [Benchmark workflow](.github/workflows/benchmark.yml) only when peer-relative ratios move beyond tolerance.

## Start building

GCC 14+, Clang 20+, MSVC or clang-cl, CMake 3.20+, Windows or Linux.

```bash
git clone https://github.com/alx-home/JSProNet.git
cd JSProNet
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DJSPRONET_BUILD_TESTS=OFF
cmake --build build --target JSProNet
```

Or drop it into your project with `FetchContent` - the [Getting started](https://github.com/alx-home/JSProNet/wiki/Getting-Started) wiki page has both install options, requirements, the low-level API tour and the quick card.

```cmake
include(FetchContent)
FetchContent_Declare(jspronet
    GIT_REPOSITORY https://github.com/alx-home/JSProNet.git
    GIT_TAG        master)   # pin a commit hash or tag for reproducible builds
FetchContent_MakeAvailable(jspronet)
target_link_libraries(your_target PRIVATE alx-home::jspronet)
```

## Documentation lives in the wiki

Everything beyond this showcase - installation, configuration, every API and extension seam - is in the **[JSProNet wiki](https://github.com/alx-home/JSProNet/wiki)**.

| Wiki page | What you will find |
| --- | --- |
| [Home](https://github.com/alx-home/JSProNet/wiki) | Overview, feature map and how to read the wiki |
| [Getting started](https://github.com/alx-home/JSProNet/wiki/Getting-Started) | Requirements, install, quick start, low-level API, quick card, thread safety |
| [Server](https://github.com/alx-home/JSProNet/wiki/Server) | `Server` facade and configuration, routing, streaming, cookies/sessions, TLS |
| [HTTP, WebSocket and transport](https://github.com/alx-home/JSProNet/wiki/Protocols-and-Transport) | Protocol building blocks, limits, I/O backends, observability, compression, static files, HTTP/2, JSON |
| [Clients](https://github.com/alx-home/JSProNet/wiki/Client) | HTTP/1.1, HTTP/2 and WebSocket clients, client TLS |
| [Security](https://github.com/alx-home/JSProNet/wiki/Security) | Exposure profiles, authentication, rate limiting, headers, logs |
| [Testing and coverage](https://github.com/alx-home/JSProNet/wiki/Testing-and-Coverage) | Unit tests, fuzzing, soak tests, external security stress, CI |
| [Build](https://github.com/alx-home/JSProNet/wiki/Build) | CMake targets, cache variables, public header layout |
| [License](https://github.com/alx-home/JSProNet/wiki/License) | MIT license text |
| [Performance](docs/PERFORMANCE.md) | Live benchmark tables, peer comparisons and methodology |

**See it in action:** [REST API with typed JSON and WebSocket echo](examples/rest_api.cpp) ([walkthrough](examples/README.md)), [native WebSocket client](examples/websocket_client.cpp), and [reverse-proxy templates](examples/reverse-proxy/) for Caddy, nginx and Traefik.

## License

MIT - see [LICENSE](LICENSE). Documentation: [wiki](https://github.com/alx-home/JSProNet/wiki).
