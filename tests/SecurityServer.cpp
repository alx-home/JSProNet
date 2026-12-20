/*
MIT License

Copyright (c) 2026 Alexandre GARCIN

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

/**
 * @file SecurityServer.cpp
 * @brief Target server for the external security-stress suite: `security_server`.
 *
 * This binary is not a test: it is the server the external tools (h2spec, h2load, slowhttptest,
 * websocat, nikto, nmap and raw probes) are pointed at. It is deliberately configured the way a
 * direct-facing control-plane server should be, so what the tools exercise is the hardened shape
 * of the library rather than its defaults:
 *
 * - strict `Host` allow-list and same-origin WebSocket upgrades (DNS rebinding / CSWSH),
 * - short header, body, write-stall and idle deadlines (slowloris, slow POST, slow read),
 * - small body, header and WebSocket message limits (resource exhaustion),
 * - a connection ceiling and a per-peer ceiling (connection flooding),
 * - cleartext HTTP/2 when the library is built with nghttp2, so h2spec can test the protocol
 *   engine and its glue end to end,
 * - compression when the library is built with a coder.
 *
 * Usage: security_server [--port N] [--quiet]
 * Prints `listening <port>` on stdout once bound and serves until the process is terminated.
 */

#include <jspronet/server/Server.h>
#include <jspronet/http/StaticFiles.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace {

using namespace std::chrono_literals;

constexpr std::uint16_t       DEFAULT_PORT       = 18080;
constexpr int                 DECIMAL_BASE       = 10;
constexpr std::size_t         KIB                = 1024;
constexpr std::size_t         HEADER_BYTES_LIMIT = 8 * KIB;
constexpr std::size_t         BODY_BYTES_LIMIT   = 64 * KIB;
constexpr std::size_t         WS_MESSAGE_LIMIT   = 64 * KIB;
constexpr std::size_t         WS_OUTPUT_LIMIT    = 256 * KIB;
constexpr transport::Duration HEADER_TIMEOUT{2'000};
constexpr transport::Duration BODY_TIMEOUT{3'000};
constexpr transport::Duration WRITE_STALL_TIMEOUT{3'000};
constexpr transport::Duration IDLE_TIMEOUT{5'000};
constexpr transport::Duration REQUEST_TIMEOUT{15'000};
constexpr transport::Duration ACCEPT_BACKOFF{250};
constexpr std::size_t         MAX_CONNECTIONS = 200;
constexpr std::size_t         MAX_PER_PEER    = 100;

/** @brief In-memory web assets served by the target, small on purpose so scanners stay quick. */
std::map<std::string, std::string, std::less<>> const&
Resources() {
   static std::map<std::string, std::string, std::less<>> const ASSETS = {
     {"index.html",
      "<!doctype html><html><head><title>JSProNet security target</title>"
      "<link rel=\"stylesheet\" href=\"/style.css\"></head>"
      "<body><h1>ok</h1><script src=\"/app.js\"></script></body></html>\n"},
     {"app.js", "console.log('jspronet');\n"},
     {"style.css", "body { font-family: sans-serif; }\n"},
   };
   return ASSETS;
}

/** @brief Response to every health probe: the suite checks this after every hostile stage. */
transport::HttpResponse
Health(transport::Server::Request const& request) {
   if (request.Method() != transport::Method::GET && request.Method() != transport::Method::HEAD) {
      auto response = transport::HttpResponse::Json(
        transport::Status::METHOD_NOT_ALLOWED, R"({"error":"method not allowed"})"
      );
      response.SetHeader("Allow", "GET, HEAD");
      return response;
   }

   return transport::HttpResponse::Json(transport::Status::OK, R"({"status":"ok"})");
}

/** @brief Build the request handler: API on `/health` and `/api`, static assets for the rest. */
transport::Server::RequestHandler
MakeHandler() {
   auto const static_files = transport::StaticFiles(
     Resources(),
     transport::StaticFilesConfig{
       .fallback_      = transport::SpaFallback::NONE,
       .cache_control_ = "no-store",
     }
   );

   return [static_files](transport::Server::Request const& request) -> transport::HttpResponse {
      auto const target = request.Target();
      if (target == "/health" || target.starts_with("/health?")) {
         return Health(request);
      }

      if (target == "/api/data" || target.starts_with("/api/data?")) {
         return transport::HttpResponse::Json(transport::Status::OK, R"({"items":[1,2,3,4,5]})");
      }

      return static_files(request.Raw());
   };
}

/** @brief Command-line argument at @p index, which the caller bounds-checks through @p args. */
char*
ArgAt(std::span<char*> args, std::size_t index) {
   return args.subspan(index).front();
}

/** @brief Parse `--port N` and `--quiet`; returns false on a usage error. */
bool
Parse(std::span<char*> args, std::uint16_t& port, bool& quiet) {
   for (std::size_t i = 1; i < args.size(); ++i) {
      auto const flag = std::string_view{ArgAt(args, i)};
      if (flag == "--port" && i + 1 < args.size()) {
         port = static_cast<std::uint16_t>(std::strtoul(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--quiet") {
         quiet = true;
      } else {
         std::cerr << "usage: security_server [--port N] [--quiet]\n";
         return false;
      }
   }

   return true;
}

}  // namespace

/** @brief Run the security target; exceptions are contained by `main`. */
int
Run(std::span<char*> args) {
   std::uint16_t port  = DEFAULT_PORT;
   bool          quiet = false;
   if (!Parse(args, port, quiet)) {
      return 2;
   }

   transport::ServerConfig config{};
   config.port_                     = port;
   config.limits_.header_bytes_     = HEADER_BYTES_LIMIT;
   config.limits_.body_bytes_       = BODY_BYTES_LIMIT;
   config.limits_.ws_message_bytes_ = WS_MESSAGE_LIMIT;
   config.limits_.ws_output_bytes_  = WS_OUTPUT_LIMIT;
   config.timeouts_.header_         = HEADER_TIMEOUT;
   config.timeouts_.body_           = BODY_TIMEOUT;
   config.timeouts_.write_stall_    = WRITE_STALL_TIMEOUT;
   config.timeouts_.idle_           = IDLE_TIMEOUT;
   config.timeouts_.request_        = REQUEST_TIMEOUT;
   config.policy_.max_connections_  = MAX_CONNECTIONS;
   config.policy_.max_per_peer_     = MAX_PER_PEER;
   config.policy_.accept_backoff_   = ACCEPT_BACKOFF;
   config.policy_.shed_with_503_    = true;
   config.allowed_hosts_            = {"localhost", "127.0.0.1"};
   config.require_same_origin_      = true;

   // The origin carries the configured port unless the caller asked for an ephemeral one, in
   // which case the bound port is read after Create and cannot be in the list; the tests that
   // need an exact origin pass --port explicitly.
   if (port != 0) {
      config.allowed_origins_ = {
        "http://localhost:" + std::to_string(port),
        "http://127.0.0.1:" + std::to_string(port),
      };
   }

   auto server = transport::Server::Create(config);
   server->OnRequest(MakeHandler());

   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        auto body = [raw = request.Raw(), socket]() -> Promise<void> {
           auto stream = co_await transport::WebSocketStream::Accept(socket, raw);
           while (auto message = co_await stream->Read()) {
              if (stream->LastMessageWasBinary()) {
                 co_await stream->WriteBinary(*message);
              } else {
                 co_await stream->WriteText(*message);
              }
           }
        };

        return Promise<void>{std::move(body)};
     }
   );

   auto const bound = server->Port();
   if (bound == 0) {
      std::cerr << "server did not bind\n";
      return 1;
   }

   std::cout << "listening " << bound
#if JSPRONET_HAS_HTTP2
             << " http2=on"
#else
             << " http2=off"
#endif
#if JSPRONET_HAS_COMPRESSION
             << " compression=on"
#else
             << " compression=off"
#endif
             << std::endl;

   if (!quiet) {
      std::cerr << "security_server: port=" << bound << " header_timeout=2000ms "
                << "hosts=localhost,127.0.0.1 max_connections=200 max_per_peer=100\n";
   }

   auto running = server->Run();
   running.WaitDone();
   return 0;
}

int
main(int argc, char** argv) {
   try {
      return Run(std::span{argv, static_cast<std::size_t>(argc)});
   } catch (std::exception const& error) {
      // `fputs` cannot throw where a stream insertion could allocate, keeping the handler itself
      // exception-free.
      static_cast<void>(std::fputs("security_server: fatal error: ", stderr));
      static_cast<void>(std::fputs(error.what(), stderr));
      static_cast<void>(std::fputc('\n', stderr));
      return 1;
   } catch (...) {
      static_cast<void>(std::fputs("security_server: fatal error\n", stderr));
      return 1;
   }
}
