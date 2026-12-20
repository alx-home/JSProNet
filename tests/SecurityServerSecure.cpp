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
 * @file SecurityServerSecure.cpp
 * @brief Target server for the external security suite built on `transport::Secure`.
 *
 * Unlike `security_server`, which hand-configures individual `ServerConfig` fields, this binary
 * goes through `transport::Secure` with the `REVERSE_PROXY` profile so the external probes exercise
 * the hardened policy layer itself: shared-secret admission, origin checks, security headers,
 * request identifiers, session bootstrap, rate limiting and the configured WebSocket limits.
 *
 * Usage: security_server_secure [--port N] [--secret S] [--quiet]
 * Prints `listening <port>` on stdout once bound and serves until terminated.
 */

#include <jspronet/server/Security.h>
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <string_view>

namespace {

std::string const DEFAULT_SECRET = "0123456789abcdef-security-target-secret";

std::map<std::string, std::string, std::less<>> const RESOURCES = {
  {"index.html",
   "<!doctype html><html><head><title>JSProNet hardened target</title></head>"
   "<body><h1>ok</h1></body></html>\n"},
};

bool
Parse(
  int            argc,
  char**         argv,
  std::uint16_t& port,
  std::string&   secret,
  bool&          quiet,
  std::uint32_t& requests_per_second,
  std::uint32_t& request_burst
) {
   for (int i = 1; i < argc; ++i) {
      auto const flag = std::string_view{argv[i]};
      if (flag == "--port" && i + 1 < argc) {
         port = static_cast<std::uint16_t>(std::strtoul(argv[++i], nullptr, 10));
      } else if (flag == "--secret" && i + 1 < argc) {
         secret = argv[++i];
      } else if (flag == "--rps" && i + 1 < argc) {
         requests_per_second = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
      } else if (flag == "--burst" && i + 1 < argc) {
         request_burst = static_cast<std::uint32_t>(std::strtoul(argv[++i], nullptr, 10));
      } else if (flag == "--quiet") {
         quiet = true;
      } else {
         std::cerr << "usage: security_server_secure [--port N] [--secret S] [--rps N] "
                      "[--burst N] [--quiet]\n";
         return false;
      }
   }

   return true;
}

}  // namespace

int
main(int argc, char** argv) {
   std::uint16_t port                = 18081;
   std::string   secret              = DEFAULT_SECRET;
   bool          quiet               = false;
   std::uint32_t requests_per_second = 20;
   std::uint32_t request_burst       = 40;
   if (!Parse(argc, argv, port, secret, quiet, requests_per_second, request_burst)) {
      return 2;
   }

   transport::ServerConfig config{};
   // The shared secret is handed over before the listener is created; allowed_hosts_ carries
   // the authorities this target answers to.
   transport::SecurityOptions options{};
   options.exposure_            = transport::Exposure::REVERSE_PROXY;
   options.port_                = port;
   options.allowed_hosts_       = {"localhost", "127.0.0.1"};
   options.shared_secret_       = secret;
   options.auto_ban_threshold_  = 50;
   options.auto_ban_duration_   = std::chrono::seconds{30};
   options.requests_per_second_ = requests_per_second;
   options.request_burst_       = request_burst;

   std::shared_ptr<transport::SecurityPolicy> policy{};
   try {
      policy = transport::Secure(config, options);
   } catch (std::exception const& e) {
      std::cerr << "security_server_secure: " << e.what() << std::endl;
      return 1;
   }

   auto server = transport::Server::Create(config);

   server->OnRequest([](transport::Server::Request const& request) -> transport::HttpResponse {
      auto const target = std::string{request.Target()};
      if (target == "/health" || target.starts_with("/health?")) {
         return transport::HttpResponse::Json(transport::Status::OK, R"({"status":"ok"})");
      }

      if (target == "/api/data" || target.starts_with("/api/data?")) {
         return transport::HttpResponse::Json(transport::Status::OK, R"({"items":[1,2,3,4,5]})");
      }

      auto const resource = RESOURCES.find("index.html");
      return transport::HttpResponse::With(
        transport::Status::OK, resource->second, "text/html; charset=utf-8"
      );
   });

   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        auto body =
          [raw = request.Raw(), socket, limits = request.ConfiguredLimits()]() -> Promise<void> {
           auto stream = co_await transport::WebSocketStream::Accept(socket, raw, limits);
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

   std::cout << "listening " << bound << std::endl;

   if (!quiet) {
      std::cerr << "security_server_secure: port=" << bound << " exposure=proxy mode=reverse-proxy"
                << " ws_message_bytes=" << config.limits_.ws_message_bytes_
                << " secrets=" << policy->ActiveSecretCount() << '\n';
   }

   auto running = server->Run();
   running.WaitDone();
   return 0;
}
